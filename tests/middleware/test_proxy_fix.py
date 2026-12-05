import threading

import pytest

from werkzeug.middleware.dispatcher import DispatcherMiddleware
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.routing import Map
from werkzeug.routing import RequestRedirect
from werkzeug.routing import Rule
from werkzeug.test import Client
from werkzeug.test import create_environ
from werkzeug.test import run_wsgi_app
from werkzeug.utils import redirect
from werkzeug.wrappers import Request
from werkzeug.wrappers import Response


@pytest.mark.parametrize(
    ("kwargs", "base", "url_root"),
    (
        pytest.param(
            {},
            {
                "REMOTE_ADDR": "192.168.0.2",
                "HTTP_HOST": "spam",
                "HTTP_X_FORWARDED_FOR": "192.168.0.1",
                "HTTP_X_FORWARDED_PROTO": "https",
            },
            "https://spam/",
            id="for",
        ),
        pytest.param(
            {"x_proto": 1},
            {"HTTP_HOST": "spam", "HTTP_X_FORWARDED_PROTO": "https"},
            "https://spam/",
            id="proto",
        ),
        pytest.param(
            {"x_host": 1},
            {"HTTP_HOST": "spam", "HTTP_X_FORWARDED_HOST": "eggs"},
            "http://eggs/",
            id="host",
        ),
        pytest.param(
            {"x_port": 1},
            {"HTTP_HOST": "spam", "HTTP_X_FORWARDED_PORT": "8080"},
            "http://spam:8080/",
            id="port, host without port",
        ),
        pytest.param(
            {"x_port": 1},
            {"HTTP_HOST": "spam:9000", "HTTP_X_FORWARDED_PORT": "8080"},
            "http://spam:8080/",
            id="port, host with port",
        ),
        pytest.param(
            {"x_port": 1},
            {
                "SERVER_NAME": "spam",
                "SERVER_PORT": "9000",
                "HTTP_X_FORWARDED_PORT": "8080",
            },
            "http://spam:8080/",
            id="port, name",
        ),
        pytest.param(
            {"x_prefix": 1},
            {"HTTP_HOST": "spam", "HTTP_X_FORWARDED_PREFIX": "/eggs"},
            "http://spam/eggs/",
            id="prefix",
        ),
        pytest.param(
            {"x_for": 1, "x_proto": 1, "x_host": 1, "x_port": 1, "x_prefix": 1},
            {
                "REMOTE_ADDR": "192.168.0.2",
                "HTTP_HOST": "spam:9000",
                "HTTP_X_FORWARDED_FOR": "192.168.0.1",
                "HTTP_X_FORWARDED_PROTO": "https",
                "HTTP_X_FORWARDED_HOST": "eggs",
                "HTTP_X_FORWARDED_PORT": "443",
                "HTTP_X_FORWARDED_PREFIX": "/ham",
            },
            "https://eggs/ham/",
            id="all",
        ),
        pytest.param(
            {"x_for": 2},
            {
                "REMOTE_ADDR": "192.168.0.3",
                "HTTP_HOST": "spam",
                "HTTP_X_FORWARDED_FOR": "192.168.0.1, 192.168.0.2",
            },
            "http://spam/",
            id="multiple for",
        ),
        pytest.param(
            {"x_for": 0},
            {
                "REMOTE_ADDR": "192.168.0.1",
                "HTTP_HOST": "spam",
                "HTTP_X_FORWARDED_FOR": "192.168.0.2",
            },
            "http://spam/",
            id="ignore 0",
        ),
        pytest.param(
            {"x_for": 3},
            {
                "REMOTE_ADDR": "192.168.0.1",
                "HTTP_HOST": "spam",
                "HTTP_X_FORWARDED_FOR": "192.168.0.3, 192.168.0.2",
            },
            "http://spam/",
            id="ignore len < trusted",
        ),
        pytest.param(
            {},
            {
                "REMOTE_ADDR": "192.168.0.2",
                "HTTP_HOST": "spam",
                "HTTP_X_FORWARDED_FOR": "192.168.0.3, 192.168.0.1",
            },
            "http://spam/",
            id="ignore untrusted",
        ),
        pytest.param(
            {"x_for": 2},
            {
                "REMOTE_ADDR": "192.168.0.1",
                "HTTP_HOST": "spam",
                "HTTP_X_FORWARDED_FOR": ", 192.168.0.3",
            },
            "http://spam/",
            id="ignore empty",
        ),
        pytest.param(
            {"x_for": 2, "x_prefix": 1},
            {
                "REMOTE_ADDR": "192.168.0.2",
                "HTTP_HOST": "spam",
                "HTTP_X_FORWARDED_FOR": "192.168.0.1, 192.168.0.3",
                "HTTP_X_FORWARDED_PREFIX": "/ham, /eggs",
            },
            "http://spam/eggs/",
            id="prefix < for",
        ),
        pytest.param(
            {"x_host": 1},
            {"HTTP_HOST": "spam", "HTTP_X_FORWARDED_HOST": "[2001:db8::a]"},
            "http://[2001:db8::a]/",
            id="ipv6 host",
        ),
        pytest.param(
            {"x_port": 1},
            {"HTTP_HOST": "[2001:db8::a]", "HTTP_X_FORWARDED_PORT": "8080"},
            "http://[2001:db8::a]:8080/",
            id="ipv6 port, host without port",
        ),
        pytest.param(
            {"x_port": 1},
            {"HTTP_HOST": "[2001:db8::a]:9000", "HTTP_X_FORWARDED_PORT": "8080"},
            "http://[2001:db8::a]:8080/",
            id="ipv6 - port, host with port",
        ),
    ),
)
def test_proxy_fix(monkeypatch, kwargs, base, url_root):
    monkeypatch.setattr(Response, "autocorrect_location_header", True)

    @Request.application
    def app(request):
        # for header
        assert request.remote_addr == "192.168.0.1"
        # proto, host, port, prefix headers
        assert request.url_root == url_root

        urls = url_map.bind_to_environ(request.environ)
        parrot_url = urls.build("parrot")
        # build includes prefix
        assert urls.build("parrot") == "/".join((request.script_root, "parrot"))
        # match doesn't include prefix
        assert urls.match("/parrot")[0] == "parrot"

        # With autocorrect_location_header enabled, location header will
        # start with url_root
        return redirect(parrot_url)

    url_map = Map([Rule("/parrot", endpoint="parrot")])
    app = ProxyFix(app, **kwargs)

    base.setdefault("REMOTE_ADDR", "192.168.0.1")
    environ = create_environ(environ_overrides=base)

    # host is always added, remove it if the test doesn't set it
    if "HTTP_HOST" not in base:
        del environ["HTTP_HOST"]

    response = Client(app).open(Request(environ))
    assert response.location == f"{url_root}parrot"


# ---------------------------------------------------------------------------
# Strict CIDR hop-chain mode (trusted_hops)
# ---------------------------------------------------------------------------

#: Two trusted networks, ordered nearest to the application first.
HOP_CHAIN_V4 = ["10.0.0.0/8", "172.16.0.0/12"]

#: A valid two-hop chain. The nearest proxy is REMOTE_ADDR in 10/8; the
#: rightmost For item is the next proxy in 172.16/12; the first For item
#: is the original client.
HOP_CHAIN_BASE = {
    "REMOTE_ADDR": "10.1.2.3",
    "HTTP_HOST": "inner-proxy",
    "HTTP_X_FORWARDED_FOR": "203.0.113.7, 172.16.4.5",
    "HTTP_X_FORWARDED_PROTO": "https, http",
    "HTTP_X_FORWARDED_HOST": "external.example, inner-proxy:8080",
}


def hop_environ(path="/", overrides=None):
    base = dict(HOP_CHAIN_BASE)
    if overrides:
        base.update(overrides)
    return create_environ(path, environ_overrides=base)


def one_hop_environ(
    remote_addr="10.1.1.1",
    client="203.0.113.1",
    proto="https",
    host="external.example",
):
    """Build an environ for a single trusted hop (one item per header)."""
    return create_environ(
        "/",
        environ_overrides={
            "REMOTE_ADDR": remote_addr,
            "HTTP_HOST": "inner-proxy",
            "HTTP_X_FORWARDED_FOR": client,
            "HTTP_X_FORWARDED_PROTO": proto,
            "HTTP_X_FORWARDED_HOST": host,
        },
    )


def test_trusted_hops_chain_sets_verified_identity(monkeypatch):
    monkeypatch.setattr(Response, "autocorrect_location_header", True)
    seen = {}

    @Request.application
    def app(request):
        seen["remote_addr"] = request.remote_addr
        seen["access_route"] = list(request.access_route)
        seen["scheme"] = request.scheme
        seen["host"] = request.host
        seen["url"] = request.url
        seen["url_root"] = request.url_root

        assert request.remote_addr == "203.0.113.7"
        assert request.access_route == ["203.0.113.7", "172.16.4.5"]
        assert request.scheme == "https"
        assert request.host == "external.example"
        assert request.url == "https://external.example/"
        assert request.url_root == "https://external.example/"
        assert request.environ["SERVER_NAME"] == "external.example"
        assert request.environ["SERVER_PORT"] == "443"

        urls = url_map.bind_to_environ(request.environ)
        assert urls.build("parrot") == "/parrot"
        return redirect(urls.build("parrot"))

    url_map = Map([Rule("/parrot", endpoint="parrot")])
    fix = ProxyFix(app, trusted_hops=HOP_CHAIN_V4)

    response = Client(fix).open(Request(hop_environ()))

    assert response.status_code == 302
    assert response.location == "https://external.example/parrot"
    assert seen == {
        "remote_addr": "203.0.113.7",
        "access_route": ["203.0.113.7", "172.16.4.5"],
        "scheme": "https",
        "host": "external.example",
        "url": "https://external.example/",
        "url_root": "https://external.example/",
    }


@pytest.mark.parametrize(
    ("host_item", "proto_first", "expected_url", "expected_port"),
    (
        pytest.param(
            "external.example:8443",
            "https",
            "https://external.example:8443/",
            "8443",
            id="non-standard port",
        ),
        pytest.param(
            "external.example:443",
            "https",
            "https://external.example/",
            "443",
            id="default https port omitted from url",
        ),
        pytest.param(
            "external.example:80",
            "http",
            "http://external.example/",
            "80",
            id="default http port omitted from url",
        ),
        pytest.param(
            "api.example.com",
            "http",
            "http://api.example.com/",
            "80",
            id="bare host with http",
        ),
        pytest.param(
            "a-b.c-d.example.co.uk:9000",
            "https",
            "https://a-b.c-d.example.co.uk:9000/",
            "9000",
            id="labels with hyphens and port",
        ),
    ),
)
def test_trusted_hops_external_host_and_port(
    host_item, proto_first, expected_url, expected_port
):
    @Request.application
    def app(request):
        assert request.url == expected_url
        assert request.environ["HTTP_HOST"] == host_item
        assert request.environ["SERVER_NAME"] == host_item.rsplit(":", 1)[0]
        assert request.environ["SERVER_PORT"] == expected_port
        return Response(request.url)

    environ = hop_environ(
        overrides={
            "HTTP_X_FORWARDED_PROTO": f"{proto_first}, http",
            "HTTP_X_FORWARDED_HOST": f"{host_item}, inner-proxy:8080",
        }
    )
    response = Client(ProxyFix(app, trusted_hops=HOP_CHAIN_V4)).open(Request(environ))
    assert response.status_code == 200
    assert response.data.decode() == expected_url


def test_trusted_hops_ipv6_chain():
    hops = ["2001:db8:1::/64", "2001:db8:2::/64"]

    @Request.application
    def app(request):
        assert request.remote_addr == "2001:db8:9::9"
        assert request.access_route == ["2001:db8:9::9", "2001:db8:2::2"]
        assert request.scheme == "https"
        assert request.url == "https://external.example/"
        return Response("ok")

    environ = hop_environ(
        overrides={
            "REMOTE_ADDR": "2001:db8:1::1",
            "HTTP_X_FORWARDED_FOR": "2001:db8:9::9, 2001:db8:2::2",
            "HTTP_X_FORWARDED_PROTO": "https, https",
            "HTTP_X_FORWARDED_HOST": "external.example, proxy.example",
        }
    )
    response = Client(ProxyFix(app, trusted_hops=hops)).open(Request(environ))
    assert response.status_code == 200
    assert response.data == b"ok"


def test_trusted_hops_trims_spaces_and_tabs():
    @Request.application
    def app(request):
        assert request.remote_addr == "203.0.113.7"
        assert request.access_route == ["203.0.113.7", "172.16.4.5"]
        assert request.scheme == "https"
        assert request.host == "external.example"
        return Response("ok")

    environ = hop_environ(
        overrides={
            "HTTP_X_FORWARDED_FOR": " \t203.0.113.7 \t,\t 172.16.4.5 \t",
            "HTTP_X_FORWARDED_PROTO": "\thttps \t,\thttp\t ",
            "HTTP_X_FORWARDED_HOST": "\texternal.example\t ,\tinner.example\t",
        }
    )
    response = Client(ProxyFix(app, trusted_hops=HOP_CHAIN_V4)).open(Request(environ))
    assert response.status_code == 200


@pytest.mark.parametrize(
    ("overrides", "delete"),
    (
        pytest.param(
            {"HTTP_X_FORWARDED_FOR": "203.0.113.7"}, [], id="for too few items"
        ),
        pytest.param(
            {"HTTP_X_FORWARDED_FOR": "203.0.113.7, 172.16.4.5, 10.1.2.3"},
            [],
            id="for too many items",
        ),
        pytest.param({"HTTP_X_FORWARDED_PROTO": "https"}, [], id="proto too few items"),
        pytest.param(
            {"HTTP_X_FORWARDED_PROTO": "https, http, https"},
            [],
            id="proto too many items",
        ),
        pytest.param(
            {"HTTP_X_FORWARDED_HOST": "external.example"}, [], id="host too few items"
        ),
        pytest.param(
            {"HTTP_X_FORWARDED_HOST": "external.example, inner, extra"},
            [],
            id="host too many items",
        ),
        pytest.param({}, ["HTTP_X_FORWARDED_FOR"], id="missing for header"),
        pytest.param({}, ["HTTP_X_FORWARDED_PROTO"], id="missing proto header"),
        pytest.param({}, ["HTTP_X_FORWARDED_HOST"], id="missing host header"),
        pytest.param({}, ["REMOTE_ADDR"], id="missing remote addr"),
        pytest.param({"HTTP_X_FORWARDED_FOR": ""}, [], id="empty for header"),
        pytest.param({"HTTP_X_FORWARDED_PROTO": ""}, [], id="empty proto header"),
        pytest.param({"HTTP_X_FORWARDED_HOST": ""}, [], id="empty host header"),
        pytest.param(
            {"REMOTE_ADDR": "192.168.9.9"}, [], id="remote outside nearest cidr"
        ),
        pytest.param({"REMOTE_ADDR": "not-an-ip"}, [], id="remote malformed"),
        pytest.param({"REMOTE_ADDR": "10.1.2.3:1234"}, [], id="remote with port"),
        pytest.param(
            {"HTTP_X_FORWARDED_FOR": "203.0.113.7, 8.8.8.8"},
            [],
            id="rightmost for outside far cidr",
        ),
        pytest.param(
            {"HTTP_X_FORWARDED_FOR": "203.0.113.7, 2001:db8::1"},
            [],
            id="rightmost for wrong address family",
        ),
        pytest.param(
            {"HTTP_X_FORWARDED_FOR": "203.0.113.7, not-an-ip"},
            [],
            id="for malformed hop",
        ),
        pytest.param(
            {"HTTP_X_FORWARDED_FOR": "203.0.113.7:80, 172.16.4.5"},
            [],
            id="for item with port",
        ),
        pytest.param(
            {"HTTP_X_FORWARDED_FOR": "fe80::1%eth0, 172.16.4.5"},
            [],
            id="for item with scope",
        ),
        pytest.param(
            {"HTTP_X_FORWARDED_FOR": "203.0.113.7, "},
            [],
            id="for empty second item",
        ),
        pytest.param(
            {"HTTP_X_FORWARDED_PROTO": "https, ftp"},
            [],
            id="proto unsupported value",
        ),
        pytest.param(
            {"HTTP_X_FORWARDED_PROTO": "HTTP, http"},
            [],
            id="proto uppercase rejected",
        ),
        pytest.param(
            {"HTTP_X_FORWARDED_HOST": "[2001:db8::a], inner.example"},
            [],
            id="host ipv6 literal rejected",
        ),
        pytest.param(
            {"HTTP_X_FORWARDED_HOST": "exa mple.com, inner.example"},
            [],
            id="host with space",
        ),
        pytest.param(
            {"HTTP_X_FORWARDED_HOST": "_bad.example, inner.example"},
            [],
            id="host with underscore",
        ),
        pytest.param(
            {"HTTP_X_FORWARDED_HOST": "-bad.example, inner.example"},
            [],
            id="host label leading hyphen",
        ),
        pytest.param(
            {"HTTP_X_FORWARDED_HOST": "bad-.example, inner.example"},
            [],
            id="host label trailing hyphen",
        ),
        pytest.param(
            {"HTTP_X_FORWARDED_HOST": "external.example:0, inner.example"},
            [],
            id="host port zero",
        ),
        pytest.param(
            {"HTTP_X_FORWARDED_HOST": "external.example:65536, inner.example"},
            [],
            id="host port out of range",
        ),
        pytest.param(
            {"HTTP_X_FORWARDED_HOST": "external.example:http, inner.example"},
            [],
            id="host port not decimal",
        ),
        pytest.param(
            {"HTTP_X_FORWARDED_HOST": "external.example, "},
            [],
            id="host empty second item",
        ),
    ),
)
def test_trusted_hops_rejects_invalid_chain(overrides, delete):
    app_calls = []

    def app(environ, start_response):
        app_calls.append(environ)
        start_response("200 OK", [("Content-Type", "text/plain")])
        return [b"app ran"]

    fix = ProxyFix(app, trusted_hops=HOP_CHAIN_V4)
    environ = hop_environ(overrides=overrides)

    for key in delete:
        del environ[key]

    response = Client(fix).open(Request(environ))

    assert response.status_code == 400
    assert app_calls == []


@pytest.mark.parametrize(
    "hops",
    (
        [],
        ["not-a-cidr"],
        ["10.0.0.1/24"],
        ["10.0.0.0/33"],
        ["2001:db8::/129"],
        [""],
        ["10.0.0.0/8", ""],
        ["10.0.0.0/8", "10.0.0.1/24"],
        ["10.0.0.0/8", 123],
        "10.0.0.0/8",
        b"10.0.0.0/8",
    ),
)
def test_trusted_hops_invalid_config_raises_value_error(hops):
    def app(environ, start_response):
        start_response("200 OK", [])
        return [b""]

    with pytest.raises(ValueError):
        ProxyFix(app, trusted_hops=hops)


def test_set_trusted_hops_replaces_config_and_returns_none():
    def app(environ, start_response):
        start_response("200 OK", [])
        return [b""]

    fix = ProxyFix(app, trusted_hops=["10.0.0.0/8"])
    assert fix.trusted_hops == ["10.0.0.0/8"]

    result = fix.set_trusted_hops(["192.168.0.0/16", "10.0.0.0/8"])

    assert result is None
    assert fix.trusted_hops == ["192.168.0.0/16", "10.0.0.0/8"]


def test_set_trusted_hops_invalid_keeps_previous_config():
    @Request.application
    def app(request):
        return Response(request.remote_addr)

    fix = ProxyFix(app, trusted_hops=["10.0.0.0/8"])

    with pytest.raises(ValueError):
        fix.set_trusted_hops(["not-a-cidr"])
    assert fix.trusted_hops == ["10.0.0.0/8"]

    with pytest.raises(ValueError):
        fix.set_trusted_hops(["10.0.0.1/24"])
    assert fix.trusted_hops == ["10.0.0.0/8"]

    # The previous chain still verifies requests.
    response = Client(fix).open(Request(one_hop_environ(remote_addr="10.1.1.1")))
    assert response.status_code == 200
    assert response.data == b"203.0.113.1"


def test_set_trusted_hops_rejected_in_legacy_mode():
    @Request.application
    def app(request):
        assert request.remote_addr == "192.168.0.1"
        assert request.url_root == "https://spam/"
        return Response("ok")

    fix = ProxyFix(app)
    assert fix.trusted_hops is None

    with pytest.raises(ValueError):
        fix.set_trusted_hops(["10.0.0.0/8"])

    # The count-based defaults (x_for=1, x_proto=1) still apply.
    environ = create_environ(
        "/",
        environ_overrides={
            "REMOTE_ADDR": "192.168.0.2",
            "HTTP_HOST": "spam",
            "HTTP_X_FORWARDED_FOR": "192.168.0.1",
            "HTTP_X_FORWARDED_PROTO": "https",
        },
    )
    response = Client(fix).open(Request(environ))
    assert response.status_code == 200
    assert response.data == b"ok"


def test_trusted_hops_hot_swap_uses_new_network_for_new_requests():
    @Request.application
    def app(request):
        return Response(request.remote_addr)

    fix = ProxyFix(app, trusted_hops=["10.0.0.0/8"])
    old_environ = one_hop_environ(remote_addr="10.9.9.9")

    assert Client(fix).open(Request(old_environ)).status_code == 200

    assert fix.set_trusted_hops(["192.168.0.0/16"]) is None

    # A request entering after the swap is checked against the new chain.
    assert Client(fix).open(Request(old_environ)).status_code == 400

    new_environ = one_hop_environ(remote_addr="192.168.5.5")
    response = Client(fix).open(Request(new_environ))
    assert response.status_code == 200
    assert response.data == b"203.0.113.1"


def test_set_trusted_hops_does_not_disturb_in_flight_response():
    entered = threading.Event()
    release = threading.Event()

    def slow_app(environ, start_response):
        start_response("200 OK", [("Content-Type", "text/plain")])

        def generate():
            entered.set()
            assert release.wait(10)
            yield b"done"

        return generate()

    fix = ProxyFix(slow_app, trusted_hops=["10.0.0.0/8"])
    environ = one_hop_environ(remote_addr="10.1.1.1")
    outcome = {}

    def worker():
        app_iter, status, _headers = run_wsgi_app(fix, environ)
        outcome["status"] = status
        outcome["body"] = b"".join(app_iter)

    thread = threading.Thread(target=worker)
    thread.start()

    try:
        assert entered.wait(5)
        # Replace the configuration while the old response is still
        # being iterated.
        fix.set_trusted_hops(["192.168.0.0/16"])
        release.set()
        thread.join(10)
        assert not thread.is_alive()
        assert outcome["status"] == "200 OK"
        assert outcome["body"] == b"done"
    finally:
        release.set()
        thread.join(10)


def test_trusted_hops_values_pinned_against_downstream_rewrite():
    seen = {}

    @Request.application
    def app(request):
        environ = request.environ

        # A downstream layer rewrites the ordinary source fields and the
        # forwarding headers before the Request properties are read.
        environ["REMOTE_ADDR"] = "6.6.6.6"
        environ["HTTP_X_FORWARDED_FOR"] = "8.8.8.8"
        environ["HTTP_X_FORWARDED_PROTO"] = "http"
        environ["HTTP_X_FORWARDED_HOST"] = "evil.example"
        environ["wsgi.url_scheme"] = "http"
        environ["HTTP_HOST"] = "evil.example"
        environ.update(SERVER_NAME="evil.example", SERVER_PORT="9999")

        seen["remote_addr"] = request.remote_addr
        seen["access_route"] = list(request.access_route)
        seen["scheme"] = request.scheme
        seen["host"] = request.host
        seen["url"] = request.url
        return Response("ok")

    fix = ProxyFix(app, trusted_hops=HOP_CHAIN_V4)
    response = Client(fix).open(Request(hop_environ()))

    assert response.status_code == 200
    assert seen == {
        "remote_addr": "203.0.113.7",
        "access_route": ["203.0.113.7", "172.16.4.5"],
        "scheme": "https",
        "host": "external.example",
        "url": "https://external.example/",
    }


def test_trusted_hops_does_not_mutate_entry_environ():
    received = {}

    def inner_app(environ, start_response):
        received["environ"] = environ
        start_response("200 OK", [("Content-Type", "text/plain")])
        return [b"ok"]

    fix = ProxyFix(inner_app, trusted_hops=["10.0.0.0/8"])
    environ = create_environ(
        "/",
        environ_overrides={
            "REMOTE_ADDR": "10.0.0.1",
            "HTTP_HOST": "raw-host",
            "HTTP_X_FORWARDED_FOR": "203.0.113.9",
            "HTTP_X_FORWARDED_PROTO": "https",
            "HTTP_X_FORWARDED_HOST": "ext.example",
        },
    )
    original = dict(environ)

    def start_response(status, headers, exc_info=None):
        return lambda data: None

    app_iter = fix(environ, start_response)
    assert b"".join(app_iter) == b"ok"

    # The entry environ passed to ProxyFix keeps its raw source fields and
    # does not gain the proxy_fix orig key.
    assert "werkzeug.proxy_fix.orig" not in environ
    assert environ["REMOTE_ADDR"] == original["REMOTE_ADDR"] == "10.0.0.1"
    assert environ["HTTP_HOST"] == "raw-host"
    assert environ["wsgi.url_scheme"] == original["wsgi.url_scheme"] == "http"
    assert environ["HTTP_X_FORWARDED_FOR"] == "203.0.113.9"

    # The application receives a separate copy with the verified values.
    app_environ = received["environ"]
    assert app_environ is not environ
    assert app_environ["REMOTE_ADDR"] == "203.0.113.9"
    assert app_environ["wsgi.url_scheme"] == "https"
    assert app_environ["HTTP_HOST"] == "ext.example"
    assert app_environ["SERVER_NAME"] == "ext.example"
    assert app_environ["SERVER_PORT"] == "443"
    assert app_environ["werkzeug.proxy_fix.orig"]["REMOTE_ADDR"] == "10.0.0.1"


def test_trusted_hops_dispatcher_mount_reflected_in_location(monkeypatch):
    monkeypatch.setattr(Response, "autocorrect_location_header", True)
    url_map = Map([Rule("/parrot", endpoint="parrot")])

    @Request.application
    def mounted_app(request):
        urls = url_map.bind_to_environ(request.environ)
        assert request.script_root == "/app"
        assert urls.build("parrot") == "/app/parrot"
        return redirect(urls.build("parrot"))

    def root_app(environ, start_response):
        return Response("not found", status=404)(environ, start_response)

    dispatcher = DispatcherMiddleware(root_app, {"/app": mounted_app})
    fix = ProxyFix(dispatcher, trusted_hops=HOP_CHAIN_V4)

    response = Client(fix).open(Request(hop_environ(path="/app/parrot")))

    assert response.status_code == 302
    assert response.location == "https://external.example/app/parrot"


def test_trusted_hops_dispatcher_trailing_slash_redirect_uses_external_host():
    url_map = Map([Rule("/parrot/", endpoint="parrot")])

    @Request.application
    def mounted_app(request):
        adapter = url_map.bind_to_environ(request.environ)
        try:
            adapter.match()
        except RequestRedirect as e:
            return e.get_response(request.environ)
        return Response("matched")

    def root_app(environ, start_response):
        return Response("not found", status=404)(environ, start_response)

    dispatcher = DispatcherMiddleware(root_app, {"/app": mounted_app})
    fix = ProxyFix(dispatcher, trusted_hops=HOP_CHAIN_V4)

    response = Client(fix).open(Request(hop_environ(path="/app/parrot")))

    assert response.status_code == 308
    assert response.location == "https://external.example/app/parrot/"


def test_trusted_hops_ignores_count_based_arguments():
    @Request.application
    def app(request):
        # With trusted_hops mode, x_for/x_proto/x_host do not change
        # the strict chain handling.
        assert request.remote_addr == "203.0.113.7"
        assert request.url_root == "https://external.example/"
        return Response("ok")

    fix = ProxyFix(
        app,
        x_for=0,
        x_proto=0,
        x_host=0,
        x_port=0,
        x_prefix=0,
        trusted_hops=HOP_CHAIN_V4,
    )
    response = Client(fix).open(Request(hop_environ()))
    assert response.status_code == 200
