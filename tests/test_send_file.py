import datetime
import io
import os
import pathlib
import sqlite3
import subprocess
import sys
import threading

import pytest

from werkzeug.exceptions import NotFound
from werkzeug.exceptions import RequestedRangeNotSatisfiable
from werkzeug.http import http_date
from werkzeug.test import Client
from werkzeug.test import EnvironBuilder
from werkzeug.utils import DeliveryLedger
from werkzeug.utils import send_file
from werkzeug.utils import send_from_directory

res_path = pathlib.Path(__file__).parent / "res"
html_path = res_path / "index.html"
txt_path = res_path / "test.txt"

environ = EnvironBuilder().get_environ()


def _start_response(status, headers, exc_info=None):
    return lambda data: None


def _consume(response, environ):
    """Drive a send_file response as a WSGI app and return its body."""
    app_iter = response(environ, _start_response)
    try:
        return b"".join(app_iter)
    finally:
        close = getattr(app_iter, "close", None)
        if close is not None:
            close()
        response.close()


def _make_file(
    tmp_path: pathlib.Path, name: str, size: int, seed: int = 7
) -> pathlib.Path:
    path = tmp_path / name
    path.write_bytes(bytes((i * seed + 3) % 256 for i in range(size)))
    return path


def _delivery_app(ledger: DeliveryLedger, path: pathlib.Path, key: str, tag: str):
    def app(environ, start_response):
        response = send_file(path, environ, etag=tag, delivery=(ledger, key))
        return response(environ, start_response)

    return app


@pytest.mark.parametrize("path", [html_path, str(html_path)])
def test_path(path):
    rv = send_file(path, environ)
    assert rv.mimetype == "text/html"
    assert rv.direct_passthrough
    rv.direct_passthrough = False
    assert rv.data == html_path.read_bytes()
    rv.close()


def test_x_sendfile():
    rv = send_file(html_path, environ, use_x_sendfile=True)
    assert rv.headers["x-sendfile"] == str(html_path)
    assert rv.data == b""
    rv.close()


def test_last_modified():
    last_modified = datetime.datetime(1999, 1, 1, tzinfo=datetime.timezone.utc)
    rv = send_file(txt_path, environ, last_modified=last_modified)
    assert rv.last_modified == last_modified
    rv.close()


@pytest.mark.parametrize(
    "file_factory", [lambda: txt_path.open("rb"), lambda: io.BytesIO(b"test")]
)
def test_object(file_factory):
    rv = send_file(file_factory(), environ, mimetype="text/plain", use_x_sendfile=True)
    rv.direct_passthrough = False
    assert rv.data
    assert rv.mimetype == "text/plain"
    assert "x-sendfile" not in rv.headers
    rv.close()


def test_object_without_mimetype():
    with pytest.raises(TypeError, match="detect the MIME type"):
        send_file(io.BytesIO(b"test"), environ)


def test_object_mimetype_from_name():
    rv = send_file(io.BytesIO(b"test"), environ, download_name="test.txt")
    assert rv.mimetype == "text/plain"
    rv.close()


@pytest.mark.parametrize(
    "file_factory", [lambda: txt_path.open(), lambda: io.StringIO("test")]
)
def test_text_mode_fails(file_factory):
    with file_factory() as f, pytest.raises(ValueError, match="binary mode"):
        send_file(f, environ, mimetype="text/plain")


@pytest.mark.parametrize(
    ("as_attachment", "value"), [(False, "inline"), (True, "attachment")]
)
def test_disposition_name(as_attachment, value):
    rv = send_file(txt_path, environ, as_attachment=as_attachment)
    assert rv.headers["Content-Disposition"] == f"{value}; filename=test.txt"
    rv.close()


def test_object_attachment_requires_name():
    with pytest.raises(TypeError, match="attachment"):
        send_file(
            io.BytesIO(b"test"), environ, mimetype="text/plain", as_attachment=True
        )

    rv = send_file(
        io.BytesIO(b"test"), environ, as_attachment=True, download_name="test.txt"
    )
    assert rv.headers["Content-Disposition"] == "attachment; filename=test.txt"
    rv.close()


@pytest.mark.parametrize(
    ("name", "ascii", "utf8"),
    (
        ("index.html", "index.html", None),
        (
            "Ñandú／pingüino.txt",
            '"Nandu/pinguino.txt"',
            "%C3%91and%C3%BA%EF%BC%8Fping%C3%BCino.txt",
        ),
        # latin-1 isn't ascii, should be quoted
        ("Vögel.txt", "Vogel.txt", "V%C3%B6gel.txt"),
        # ":/" are not safe in filename* value
        ("те:/ст", '":/"', "%D1%82%D0%B5%3A%2F%D1%81%D1%82"),
        # general test of extended parameter (non-quoted)
        ("(тест.txt", '"(.txt"', "%28%D1%82%D0%B5%D1%81%D1%82.txt"),
        ("(test.txt", '"(test.txt"', None),
    ),
)
def test_non_ascii_name(name, ascii, utf8):
    rv = send_file(html_path, environ, as_attachment=True, download_name=name)
    rv.close()
    content_disposition = rv.headers["Content-Disposition"]
    assert f"filename={ascii}" in content_disposition

    if utf8:
        assert f"filename*=UTF-8''{utf8}" in content_disposition
    else:
        assert "filename*=UTF-8''" not in content_disposition


def test_no_cache_conditional_default():
    rv = send_file(
        txt_path,
        EnvironBuilder(
            headers={"If-Modified-Since": http_date(datetime.datetime(2020, 7, 12))}
        ).get_environ(),
        last_modified=datetime.datetime(2020, 7, 11),
    )
    rv.close()
    assert "no-cache" in rv.headers["Cache-Control"]
    assert not rv.cache_control.public
    assert not rv.cache_control.max_age
    assert not rv.expires
    assert rv.status_code == 304


@pytest.mark.parametrize(("value", "public"), [(0, False), (60, True)])
def test_max_age(value, public):
    rv = send_file(txt_path, environ, max_age=value)
    rv.close()
    assert ("no-cache" in rv.headers["Cache-Control"]) != public
    assert rv.cache_control.public == public
    assert rv.cache_control.max_age == value
    assert rv.expires
    assert rv.status_code == 200


def test_etag():
    rv = send_file(txt_path, environ)
    rv.close()
    assert rv.headers["ETag"].count("-") == 2
    rv = send_file(txt_path, environ, etag=False)
    rv.close()
    assert "ETag" not in rv.headers
    rv = send_file(txt_path, environ, etag="unique")
    rv.close()
    assert rv.headers["ETag"] == '"unique"'


@pytest.mark.parametrize("as_attachment", (True, False))
def test_content_encoding(as_attachment):
    rv = send_file(
        txt_path, environ, download_name="logo.svgz", as_attachment=as_attachment
    )
    rv.close()
    assert rv.mimetype == "image/svg+xml"
    assert rv.content_encoding == ("gzip" if not as_attachment else None)


@pytest.mark.parametrize(
    ("directory", "path"),
    [(str(res_path), "test.txt"), (res_path, pathlib.Path("test.txt"))],
)
def test_from_directory(directory, path):
    rv = send_from_directory(directory, path, environ)
    rv.direct_passthrough = False
    assert rv.data.strip() == b"FOUND"
    rv.close()


@pytest.mark.parametrize("path", ["../res/test.txt", "nothing.txt", "null\x00.txt"])
def test_from_directory_not_found(path):
    with pytest.raises(NotFound):
        send_from_directory(res_path, path, environ)


def test_root_path(tmp_path):
    # This is a private API, it should only be used by Flask.
    d = tmp_path / "d"
    d.mkdir()
    (d / "test.txt").write_bytes(b"test")
    rv = send_file("d/test.txt", environ, _root_path=tmp_path)
    rv.direct_passthrough = False
    assert rv.data == b"test"
    rv.close()
    rv = send_from_directory("d", "test.txt", environ, _root_path=tmp_path)
    rv.direct_passthrough = False
    assert rv.data == b"test"
    rv.close()


def test_max_age_callable():
    # This is a private API, it should only be used by Flask.
    rv = send_file(txt_path, environ, max_age=lambda p: 10)
    rv.close()
    assert rv.cache_control.max_age == 10


# ---------------------------------------------------------------------------
# DeliveryLedger accounting
# ---------------------------------------------------------------------------


def test_delivery_disabled_by_default():
    # No delivery argument: behavior is unchanged and no ledger is involved.
    rv = send_file(txt_path, environ)
    rv.direct_passthrough = False
    assert rv.data == txt_path.read_bytes()
    rv.close()

    # Explicitly passing None is equivalent to omitting the argument.
    rv = send_file(txt_path, environ, delivery=None)
    rv.direct_passthrough = False
    assert rv.data == txt_path.read_bytes()
    rv.close()


def test_delivery_full_get_counts_from_zero(tmp_path):
    ledger = DeliveryLedger(tmp_path / "ledger.db")
    try:
        # The repository fixture is a 6-byte file, so a single chunk covers
        # the whole file and creates revision 1.
        rv = send_file(txt_path, environ, etag="txttag", delivery=(ledger, "txtkey"))
        assert rv.status_code == 200
        assert rv.headers["ETag"] == '"txttag"'
        body = _consume(rv, environ)
        assert body == txt_path.read_bytes()

        assert ledger.coverage("txtkey", "txttag") == (1, 6, 6)
        assert ledger.coverage("txtkey", "txttag", revision=1) == (1, 6, 6)
        assert ledger.coverage("txtkey", "txttag", revision=2) is None
        assert ledger.coverage("missing", "txttag") is None
        assert ledger.coverage("txtkey", "missing") is None
    finally:
        ledger.close()


def test_delivery_multiple_chunks_increment_revision(tmp_path):
    path = _make_file(tmp_path, "big.bin", 20000)
    data = path.read_bytes()
    ledger = DeliveryLedger(tmp_path / "ledger.db")
    try:
        request_environ = EnvironBuilder().get_environ()
        rv = send_file(path, request_environ, etag="tag1", delivery=(ledger, "key1"))
        body = _consume(rv, request_environ)
        assert body == data

        # 20000 bytes arrive as 8192 + 8192 + 3616, each extending coverage.
        assert ledger.coverage("key1", "tag1") == (3, 20000, 20000)
        assert ledger.coverage("key1", "tag1", revision=1) == (1, 8192, 20000)
        assert ledger.coverage("key1", "tag1", revision=2) == (2, 16384, 20000)
        assert ledger.coverage("key1", "tag1", revision=3) == (3, 20000, 20000)
    finally:
        ledger.close()


def test_delivery_range_206_starts_at_content_range(tmp_path):
    path = _make_file(tmp_path, "range.bin", 20000)
    data = path.read_bytes()
    ledger = DeliveryLedger(tmp_path / "ledger.db")
    try:
        range_environ = EnvironBuilder(
            headers={"Range": "bytes=1000-1999"}
        ).get_environ()
        rv = send_file(path, range_environ, etag="rtag", delivery=(ledger, "rkey"))
        assert rv.status_code == 206
        assert rv.headers["Content-Range"] == "bytes 1000-1999/20000"
        body = _consume(rv, range_environ)
        # Interval is inclusive of the start and exclusive of the stop.
        assert body == data[1000:2000]
        assert ledger.coverage("rkey", "rtag") == (1, 1000, 20000)

        # A second range extends the union by [1500, 2500).
        range_environ = EnvironBuilder(
            headers={"Range": "bytes=1500-2499"}
        ).get_environ()
        rv = send_file(path, range_environ, etag="rtag", delivery=(ledger, "rkey"))
        assert rv.status_code == 206
        assert _consume(rv, range_environ) == data[1500:2500]
        assert ledger.coverage("rkey", "rtag") == (2, 1500, 20000)
        # Old revisions remain queryable.
        assert ledger.coverage("rkey", "rtag", revision=1) == (1, 1000, 20000)

        # A fully overlapping block is returned but does not add a revision.
        overlap_environ = EnvironBuilder(
            headers={"Range": "bytes=1100-1199"}
        ).get_environ()
        rv = send_file(path, overlap_environ, etag="rtag", delivery=(ledger, "rkey"))
        assert rv.status_code == 206
        assert _consume(rv, overlap_environ) == data[1100:1200]
        assert ledger.coverage("rkey", "rtag") == (2, 1500, 20000)
        assert ledger.coverage("rkey", "rtag", revision=2) == (2, 1500, 20000)
    finally:
        ledger.close()


def test_delivery_different_tags_are_accounted_separately(tmp_path):
    path = _make_file(tmp_path, "tags.bin", 5000)
    ledger = DeliveryLedger(tmp_path / "ledger.db")
    try:
        for tag, start, stop in [("alpha", 0, 1000), ("beta", 0, 2000)]:
            request_environ = EnvironBuilder(
                headers={"Range": f"bytes={start}-{stop - 1}"}
            ).get_environ()
            rv = send_file(path, request_environ, etag=tag, delivery=(ledger, "k"))
            assert _consume(rv, request_environ) == path.read_bytes()[start:stop]

        assert ledger.coverage("k", "alpha") == (1, 1000, 5000)
        assert ledger.coverage("k", "beta") == (1, 2000, 5000)
    finally:
        ledger.close()


def test_delivery_head_does_not_account(tmp_path):
    ledger = DeliveryLedger(tmp_path / "ledger.db")
    try:
        head_environ = EnvironBuilder(method="HEAD").get_environ()
        rv = send_file(txt_path, head_environ, etag="headtag", delivery=(ledger, "k"))
        assert rv.status_code == 200
        app_iter = rv(head_environ, _start_response)
        assert list(app_iter) == []
        close = getattr(app_iter, "close", None)
        if close is not None:
            close()
        rv.close()
        assert ledger.coverage("k", "headtag") is None
    finally:
        ledger.close()


def test_delivery_304_does_not_account(tmp_path):
    ledger = DeliveryLedger(tmp_path / "ledger.db")
    try:
        # First account a full response for the combo.
        rv = send_file(txt_path, environ, etag="condtag", delivery=(ledger, "k"))
        assert _consume(rv, environ) == txt_path.read_bytes()
        assert ledger.coverage("k", "condtag") == (1, 6, 6)

        not_modified = EnvironBuilder(
            headers={"If-None-Match": '"condtag"'}
        ).get_environ()
        rv = send_file(txt_path, not_modified, etag="condtag", delivery=(ledger, "k"))
        assert rv.status_code == 304
        app_iter = rv(not_modified, _start_response)
        assert list(app_iter) == []
        close = getattr(app_iter, "close", None)
        if close is not None:
            close()
        rv.close()
        # The 304 must not add a chunk or revision.
        assert ledger.coverage("k", "condtag") == (1, 6, 6)
    finally:
        ledger.close()


def test_delivery_416_does_not_account(tmp_path):
    ledger = DeliveryLedger(tmp_path / "ledger.db")
    try:
        bad_range = EnvironBuilder(headers={"Range": "bytes=99999-"}).get_environ()
        with pytest.raises(RequestedRangeNotSatisfiable):
            send_file(txt_path, bad_range, etag="416tag", delivery=(ledger, "k"))
        assert ledger.coverage("k", "416tag") is None
    finally:
        ledger.close()


def test_delivery_attribute_access_and_bare_iterator_do_not_account(tmp_path):
    ledger = DeliveryLedger(tmp_path / "ledger.db")
    try:
        request_environ = EnvironBuilder().get_environ()
        rv = send_file(
            txt_path, request_environ, etag="attrtag", delivery=(ledger, "attrkey")
        )
        # Reading response attributes and headers must not touch the ledger.
        assert rv.status_code == 200
        assert rv.headers["ETag"] == '"attrtag"'
        assert rv.content_length == 6
        assert rv.content_range.start is None

        # Merely obtaining the WSGI iterator must not account either.
        app_iter = rv(request_environ, _start_response)
        assert ledger.coverage("attrkey", "attrtag") is None
        close = getattr(app_iter, "close", None)
        if close is not None:
            close()
        rv.close()
        assert ledger.coverage("attrkey", "attrtag") is None
    finally:
        ledger.close()


def test_delivery_response_data_consumption_accounts(tmp_path):
    # Mirrors the repository's send_file fixture style: flip direct
    # passthrough off and read the Response data, which drives the iterator.
    ledger = DeliveryLedger(tmp_path / "ledger.db")
    try:
        rv = send_file(txt_path, environ, etag="datatag", delivery=(ledger, "datakey"))
        rv.direct_passthrough = False
        assert rv.data == txt_path.read_bytes()
        rv.close()
        assert ledger.coverage("datakey", "datatag") == (1, 6, 6)
    finally:
        ledger.close()


@pytest.mark.parametrize(
    "delivery,etag",
    [
        ((None, "k"), "tag"),
        ((object(), "k"), "tag"),
        (("not-a-ledger", "k"), "tag"),
        ((DeliveryLedger,), "tag"),
        ((None, "k", "extra"), "tag"),
        ((None, "k"), "bad-tag"),
        ((None, "k"), ""),
        ((None, "k"), "tag with space"),
        ((None, "k"), "täg"),
        ((None, "k"), True),
        ((None, "k"), 123),
    ],
)
def test_delivery_invalid_arguments(delivery, etag):
    with pytest.raises(ValueError):
        send_file(
            txt_path,
            EnvironBuilder().get_environ(),
            etag=etag,
            delivery=delivery,
        )


def test_delivery_invalid_key_and_xsendfile(tmp_path):
    ledger = DeliveryLedger(tmp_path / "ledger.db")
    try:
        for key in ["", "bad key", "k!", "k_1", "clé", 123]:
            with pytest.raises(ValueError):
                send_file(
                    txt_path,
                    EnvironBuilder().get_environ(),
                    etag="tag",
                    delivery=(ledger, key),
                )

        with pytest.raises(ValueError):
            send_file(
                txt_path,
                EnvironBuilder().get_environ(),
                etag="tag",
                delivery=(ledger, "k"),
                use_x_sendfile=True,
            )
    finally:
        ledger.close()


def test_delivery_requires_nonempty_regular_file(tmp_path):
    ledger = DeliveryLedger(tmp_path / "ledger.db")
    empty = tmp_path / "empty.bin"
    empty.write_bytes(b"")
    directory = tmp_path / "adir"
    directory.mkdir()
    missing = tmp_path / "missing.bin"

    try:
        for bad_path in [empty, directory, missing]:
            with pytest.raises(ValueError):
                send_file(
                    bad_path,
                    EnvironBuilder().get_environ(),
                    etag="tag",
                    delivery=(ledger, "k"),
                )

        with txt_path.open("rb") as file_obj:
            with pytest.raises(ValueError):
                send_file(
                    file_obj,
                    EnvironBuilder().get_environ(),
                    mimetype="text/plain",
                    etag="tag",
                    delivery=(ledger, "k"),
                )

        # use_x_sendfile is rejected even for a valid path.
        with pytest.raises(ValueError):
            send_file(
                txt_path,
                EnvironBuilder().get_environ(),
                etag="tag",
                delivery=(ledger, "k"),
                use_x_sendfile=True,
            )
    finally:
        ledger.close()


def test_delivery_size_mismatch_raises_when_chunk_taken(tmp_path):
    first = _make_file(tmp_path, "first.bin", 100, seed=1)
    second = _make_file(tmp_path, "second.bin", 200, seed=2)
    ledger = DeliveryLedger(tmp_path / "ledger.db")
    try:
        env = EnvironBuilder().get_environ()

        rv = send_file(first, env, etag="sametag", delivery=(ledger, "samekey"))
        assert _consume(rv, env) == first.read_bytes()
        assert ledger.coverage("samekey", "sametag") == (1, 100, 100)

        # Same (key, tag), but the recorded file length differs. The error is
        # raised while taking the first chunk, not when building the response.
        rv = send_file(second, env, etag="sametag", delivery=(ledger, "samekey"))
        assert rv.status_code == 200
        app_iter = rv(env, _start_response)
        with pytest.raises(ValueError, match="length"):
            next(app_iter)

        close = getattr(app_iter, "close", None)
        if close is not None:
            close()
        rv.close()

        # The failed chunk was neither recorded nor returned; history is intact.
        assert ledger.coverage("samekey", "sametag") == (1, 100, 100)
    finally:
        ledger.close()


def test_delivery_database_error_propagates_and_chunk_not_returned(tmp_path):
    db_path = tmp_path / "broken.db"
    ledger = DeliveryLedger(db_path)
    ledger.close()  # Closing the connection makes every write fail.

    env = EnvironBuilder().get_environ()
    rv = send_file(txt_path, env, etag="failtag", delivery=(ledger, "failkey"))
    app_iter = rv(env, _start_response)
    try:
        with pytest.raises(sqlite3.Error):
            next(app_iter)
    finally:
        close = getattr(app_iter, "close", None)
        if close is not None:
            close()
        rv.close()


def test_delivery_early_close_preserves_committed_progress(tmp_path):
    path = _make_file(tmp_path, "resume.bin", 20000)
    db_path = tmp_path / "ledger.db"
    ledger = DeliveryLedger(db_path)
    try:
        env = EnvironBuilder().get_environ()
        rv = send_file(path, env, etag="resumetag", delivery=(ledger, "resumekey"))
        app_iter = rv(env, _start_response)
        first_chunk = next(app_iter)
        assert len(first_chunk) == 8192
        assert ledger.coverage("resumekey", "resumetag") == (1, 8192, 20000)

        # The client goes away after the first block; close without draining.
        app_iter.close()
        rv.close()
    finally:
        ledger.close()

    # Committed progress is visible after reopening the SQLite file, as it
    # would be from another process.
    reopened = DeliveryLedger(db_path)
    try:
        assert reopened.coverage("resumekey", "resumetag") == (1, 8192, 20000)
    finally:
        reopened.close()


def test_delivery_concurrent_accounting_is_linearizable(tmp_path):
    path = _make_file(tmp_path, "concurrent.bin", 50000)
    data = path.read_bytes()
    ledger = DeliveryLedger(tmp_path / "concurrent.db")
    errors: list[BaseException] = []

    def worker() -> None:
        try:
            client = Client(_delivery_app(ledger, path, "ckey", "ctag"))
            response = client.get("/")
            try:
                assert response.status_code == 200
                assert response.data == data
            finally:
                response.close()
            # Queries run concurrently with other accounting.
            assert ledger.coverage("ckey", "ctag") is not None
        except BaseException as exc:  # pragma: no cover - reported by main thread
            errors.append(exc)

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert errors == []
    # The file has seven canonical chunks; each distinct chunk extends the
    # union exactly once no matter how the threads interleave.
    assert ledger.coverage("ckey", "ctag") == (7, 50000, 50000)

    previous_covered = 0
    for revision in range(1, 8):
        record = ledger.coverage("ckey", "ctag", revision=revision)
        assert record is not None
        rev, covered, total = record
        assert rev == revision
        assert total == 50000
        assert covered > previous_covered
        previous_covered = covered
    ledger.close()


def test_delivery_cross_process_reopen_queries_committed_revisions(tmp_path):
    path = _make_file(tmp_path, "cross.bin", 20000)
    db_path = tmp_path / "cross.db"
    ledger = DeliveryLedger(db_path)
    try:
        env = EnvironBuilder().get_environ()
        rv = send_file(path, env, etag="crosstag", delivery=(ledger, "crosskey"))
        assert _consume(rv, env) == path.read_bytes()
        assert ledger.coverage("crosskey", "crosstag") == (3, 20000, 20000)
    finally:
        ledger.close()

    checker = tmp_path / "check_ledger.py"
    checker.write_text(
        "import sys\n"
        "from werkzeug.utils import DeliveryLedger\n"
        "ledger = DeliveryLedger(sys.argv[1])\n"
        "print('LATEST', ledger.coverage(sys.argv[2], sys.argv[3]))\n"
        "print('REV1', ledger.coverage(sys.argv[2], sys.argv[3], revision=1))\n"
        "ledger.close()\n"
    )
    src = pathlib.Path(__file__).resolve().parents[1] / "src"
    env = {
        **os.environ,
        "PYTHONPATH": str(src) + os.pathsep + os.environ.get("PYTHONPATH", ""),
    }
    result = subprocess.run(
        [sys.executable, str(checker), str(db_path), "crosskey", "crosstag"],
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
    )
    assert result.returncode == 0, result.stderr
    assert "LATEST (3, 20000, 20000)" in result.stdout
    assert "REV1 (1, 8192, 20000)" in result.stdout


def test_delivery_coverage_validation(tmp_path):
    ledger = DeliveryLedger(tmp_path / "coverage.db")
    try:
        assert ledger.coverage("k", "t") is None

        assert ledger.record_chunk("k", "t", 0, 100, 1000) == (1, 100)
        assert ledger.record_chunk("k", "t", 50, 150, 1000) == (2, 150)
        # Fully overlapping chunk: revision unchanged.
        assert ledger.record_chunk("k", "t", 0, 100, 1000) == (2, 150)
        assert ledger.record_chunk("k", "t", 900, 1000, 1000) == (3, 250)

        assert ledger.coverage("k", "t") == (3, 250, 1000)
        assert ledger.coverage("k", "t", revision=1) == (1, 100, 1000)
        assert ledger.coverage("k", "t", revision=2) == (2, 150, 1000)
        assert ledger.coverage("k", "t", revision=3) == (3, 250, 1000)
        assert ledger.coverage("k", "t", revision=4) is None

        for bad_revision in [0, -1, 1.5, "1", True, False]:
            with pytest.raises(ValueError):
                ledger.coverage("k", "t", revision=bad_revision)

        for bad_key in ["", "k!", "k x", "é"]:
            with pytest.raises(ValueError):
                ledger.coverage(bad_key, "t")
            with pytest.raises(ValueError):
                ledger.record_chunk(bad_key, "t", 0, 1, 10)

        with pytest.raises(ValueError):
            ledger.record_chunk("k", "t", 10, 5, 100)
        with pytest.raises(ValueError):
            ledger.record_chunk("k", "t", 0, 101, 100)
    finally:
        ledger.close()


def test_delivery_with_test_client_usage(tmp_path):
    # End-to-end usage pattern: a WSGI app uses send_file with a shared
    # DeliveryLedger and the test client drives the iterator.
    path = _make_file(tmp_path, "app.bin", 12000)
    data = path.read_bytes()
    ledger = DeliveryLedger(tmp_path / "app.db")
    try:
        client = Client(_delivery_app(ledger, path, "appkey", "apptag"))

        response = client.get("/download")
        assert response.status_code == 200
        assert response.headers["ETag"] == '"apptag"'
        assert response.data == data
        response.close()
        assert ledger.coverage("appkey", "apptag") == (2, 12000, 12000)

        response = client.get("/download", headers={"Range": "bytes=100-199"})
        assert response.status_code == 206
        assert response.headers["Content-Range"] == "bytes 100-199/12000"
        assert response.data == data[100:200]
        response.close()
        # [100, 200) is fully inside the already covered first 8192-byte
        # chunk, so the overlapping range changes neither coverage nor rev.
        assert ledger.coverage("appkey", "apptag") == (2, 12000, 12000)
    finally:
        ledger.close()


def test_delivery_with_send_from_directory(tmp_path):
    # delivery is forwarded through send_from_directory's **kwargs.
    ledger = DeliveryLedger(tmp_path / "dir.db")
    try:
        rv = send_from_directory(
            res_path,
            "test.txt",
            environ,
            etag="dirtag",
            delivery=(ledger, "dirkey"),
        )
        assert rv.status_code == 200
        assert _consume(rv, environ) == txt_path.read_bytes()
        assert ledger.coverage("dirkey", "dirtag") == (1, 6, 6)
    finally:
        ledger.close()
