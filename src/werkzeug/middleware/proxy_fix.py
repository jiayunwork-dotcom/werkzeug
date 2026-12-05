"""
X-Forwarded-For Proxy Fix
=========================

This module provides a middleware that adjusts the WSGI environ based on
``X-Forwarded-`` headers that proxies in front of an application may
set.

When an application is running behind a proxy server, WSGI may see the
request as coming from that server rather than the real client. Proxies
set various headers to track where the request actually came from.

This middleware should only be used if the application is actually
behind such a proxy, and should be configured with the number of proxies
that are chained in front of it. Not all proxies set all the headers.
Since incoming headers can be faked, you must set how many proxies are
setting each header so the middleware knows what to trust.

Two configuration modes are available:

-   The original count-based mode, using ``x_for``, ``x_proto``,
    ``x_host``, ``x_port``, and ``x_prefix``. It trusts the last N
    values of each header independently and is kept for backwards
    compatibility.
-   The strict hop-chain mode, using ``trusted_hops``. It is given the
    CIDR networks of every proxy in the chain, ordered from the proxy
    closest to the application to the farthest one. Every forwarded
    header must contain exactly one item per hop, and the addresses in
    the chain are checked against the configured networks. A request
    that does not match the chain is rejected with a ``400 Bad
    Request`` response and the wrapped application is not called.

.. autoclass:: ProxyFix

:copyright: 2007 Pallets
:license: BSD-3-Clause
"""

from __future__ import annotations

import collections.abc as cabc
import ipaddress
import re
import typing as t

from ..exceptions import BadRequest
from ..http import parse_list_header

if t.TYPE_CHECKING:
    from _typeshed.wsgi import StartResponse
    from _typeshed.wsgi import WSGIApplication
    from _typeshed.wsgi import WSGIEnvironment

#: A configured hop network, either IPv4 or IPv6.
_HopNetwork = t.Union[ipaddress.IPv4Network, ipaddress.IPv6Network]

#: One DNS-style label: ASCII letters and digits, with hyphens allowed
#: inside the label (but not at either end).
_HOST_LABEL_RE = r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?"

#: A dot-separated sequence of labels, optionally followed by a decimal
#: port. The port range is checked separately. IPv6 literals and other
#: characters are not accepted in the strict hop-chain mode.
_FORWARDED_HOST_RE = re.compile(
    rf"(?:{_HOST_LABEL_RE}(?:\.{_HOST_LABEL_RE})*)(?::([0-9]+))?\Z"
)

#: Environ keys that hold the verified external identity. They are pinned
#: on the environ copy passed to the application so that downstream code
#: cannot replace the verified values.
_PINNED_ENVIRON_KEYS = frozenset(
    {
        "REMOTE_ADDR",
        "wsgi.url_scheme",
        "HTTP_HOST",
        "SERVER_NAME",
        "SERVER_PORT",
        "HTTP_X_FORWARDED_FOR",
        "HTTP_X_FORWARDED_PROTO",
        "HTTP_X_FORWARDED_HOST",
    }
)


class _PinnedEnviron(dict[str, t.Any]):
    """A WSGI environ copy whose verified identity keys cannot be changed.

    ProxyFix validates the complete proxy chain before calling the
    application and writes the verified client, route, scheme, and host
    into the environ. The entry environ received by the middleware is
    never modified. The application receives this copy; assignments to
    the pinned keys (through item assignment, ``update``, or
    ``setdefault``) are ignored so that a downstream middleware or the
    application itself cannot rewrite the verified source fields or
    forwarding headers and change what ``Request`` properties report.
    All other environ keys behave exactly like a regular dict.
    """

    def __init__(self, environ: WSGIEnvironment, pinned: cabc.Container[str]) -> None:
        super().__init__(environ)
        self._pinned = pinned

    def __setitem__(self, key: str, value: t.Any) -> None:
        if key not in self._pinned:
            super().__setitem__(key, value)

    def __delitem__(self, key: str) -> None:
        if key not in self._pinned:
            super().__delitem__(key)

    def update(self, *args: t.Any, **kwargs: t.Any) -> None:
        for key, value in dict(*args, **kwargs).items():
            self[key] = value

    def setdefault(self, key: str, default: t.Any = None) -> t.Any:
        if key in self:
            return self[key]
        self[key] = default
        return default


def _parse_trusted_hops(
    hops: cabc.Sequence[str],
) -> tuple[tuple[str, _HopNetwork], ...]:
    """Validate and parse the ordered ``trusted_hops`` configuration.

    The list must be non-empty and contain non-empty IPv4/IPv6 CIDR
    strings with their host bits set to zero (``strict=True``). The
    original strings are returned alongside the parsed networks so the
    public configuration can be reported verbatim.

    :raises ValueError: if the configuration is invalid.
    """
    if isinstance(hops, (str, bytes)) or not isinstance(hops, cabc.Sequence):
        raise ValueError(
            "trusted_hops must be a non-empty list of IPv4 or IPv6 CIDR strings,"
            " ordered from the nearest hop to the farthest."
        )

    if len(hops) == 0:
        raise ValueError("trusted_hops must contain at least one CIDR string.")

    parsed: list[tuple[str, _HopNetwork]] = []

    for hop in hops:
        if not isinstance(hop, str) or not hop:
            raise ValueError("Each trusted hop must be a non-empty CIDR string.")

        # CIDR networks do not carry a zone/scope identifier.
        if "%" in hop:
            raise ValueError(
                f"Invalid trusted hop CIDR {hop!r}: scope IDs are not supported."
            )

        try:
            network = ipaddress.ip_network(hop, strict=True)
        except ValueError as e:
            raise ValueError(
                f"Invalid trusted hop CIDR {hop!r}: {e} "
                "(expected an IPv4/IPv6 CIDR with host bits set to zero)."
            ) from e

        parsed.append((hop, network))

    return tuple(parsed)


def _split_forwarded_items(value: str) -> list[str]:
    """Split a comma-separated forwarded header and trim spaces and tabs.

    Only spaces and tab characters are removed from the ends of each
    item, matching the hop header formatting rules.
    """
    return [item.strip(" \t") for item in value.split(",")]


def _parse_forwarded_ip(item: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Parse a bare IP literal from an ``X-Forwarded-For`` item.

    Ports and zone/scope identifiers are not accepted.
    """
    if "%" in item:
        raise ValueError("scoped IP addresses are not accepted in X-Forwarded-For")

    return ipaddress.ip_address(item)


def _parse_forwarded_host(item: str) -> tuple[str, int | None]:
    """Validate an ``X-Forwarded-Host`` item.

    Returns the dotted host name without its port and the optional port
    as an integer. The host uses dot-separated ASCII alphanumeric labels
    with hyphens inside labels; the optional port is a decimal number
    from 1 to 65535. IPv6 literals are not part of this grammar.
    """
    match = _FORWARDED_HOST_RE.fullmatch(item)

    if match is None:
        raise ValueError(f"Invalid forwarded host {item!r}.")

    port_text = match.group(1)

    if port_text is None:
        return item, None

    port = int(port_text)

    if not 1 <= port <= 65535:
        raise ValueError(f"Forwarded host port {port} is out of range for {item!r}.")

    return item.rsplit(":", 1)[0], port


def _verify_trusted_chain(
    environ: WSGIEnvironment, networks: t.Sequence[_HopNetwork]
) -> dict[str, str]:
    """Verify every hop of the forwarded chain and build the canonical
    environ values for the verified external identity.

    The number of items in each of the three forwarded headers must
    equal the number of configured networks. The nearest hop is checked
    against ``REMOTE_ADDR`` and ``networks[0]``. The remaining networks
    are matched against ``X-Forwarded-For`` from right to left. The
    first For item is the original client; the first Proto and Host
    items are the external scheme and host.

    :raises ValueError: if any header is missing, malformed, has the
        wrong number of items, or a hop is outside its configured
        network.
    """
    hop_count = len(networks)

    remote_addr = environ.get("REMOTE_ADDR")

    if not isinstance(remote_addr, str) or not remote_addr:
        raise ValueError("Missing or invalid REMOTE_ADDR for the trusted hop chain.")

    try:
        remote_ip = _parse_forwarded_ip(remote_addr)
    except ValueError as e:
        raise ValueError(f"Invalid REMOTE_ADDR {remote_addr!r}.") from e

    if remote_ip not in networks[0]:
        raise ValueError(
            f"REMOTE_ADDR {remote_addr!r} is not in the nearest trusted hop "
            f"network {networks[0]}."
        )

    raw_for = environ.get("HTTP_X_FORWARDED_FOR")
    raw_proto = environ.get("HTTP_X_FORWARDED_PROTO")
    raw_host = environ.get("HTTP_X_FORWARDED_HOST")

    if (
        not isinstance(raw_for, str)
        or not isinstance(raw_proto, str)
        or not isinstance(raw_host, str)
    ):
        raise ValueError(
            "X-Forwarded-For, X-Forwarded-Proto, and X-Forwarded-Host are all required "
            "for the trusted hop chain."
        )

    for_items = _split_forwarded_items(raw_for)
    proto_items = _split_forwarded_items(raw_proto)
    host_items = _split_forwarded_items(raw_host)

    if (
        len(for_items) != hop_count
        or len(proto_items) != hop_count
        or len(host_items) != hop_count
    ):
        raise ValueError(
            f"Each X-Forwarded header must contain exactly {hop_count} item(s) "
            f"to match the configured trusted hops."
        )

    try:
        for_ips = [_parse_forwarded_ip(item) for item in for_items]
    except ValueError as e:
        raise ValueError("X-Forwarded-For contains an invalid IP item.") from e

    # networks[0] was checked against REMOTE_ADDR. For network index i
    # (1 <= i < hop_count), the corresponding For item is found from the
    # right end: networks[1] matches for[-1], networks[2] matches
    # for[-2], and so on. for_items[0] is the client and is not a hop.
    for network_index in range(1, hop_count):
        for_index = hop_count - network_index

        if for_ips[for_index] not in networks[network_index]:
            raise ValueError(
                f"X-Forwarded-For item {for_items[for_index]!r} is not in trusted hop "
                f"network {networks[network_index]}."
            )

    if any(proto not in ("http", "https") for proto in proto_items):
        raise ValueError("X-Forwarded-Proto items must be 'http' or 'https'.")

    try:
        parsed_hosts = [_parse_forwarded_host(item) for item in host_items]
    except ValueError as e:
        raise ValueError("X-Forwarded-Host contains an invalid host item.") from e

    external_scheme = proto_items[0]
    external_host_item = host_items[0]
    external_host_name, external_port = parsed_hosts[0]

    if external_port is None:
        server_port = "443" if external_scheme == "https" else "80"
    else:
        server_port = str(external_port)

    # Normalize the lists to the trimmed, original-order items so that
    # Request.access_route and downstream header readers see exactly the
    # verified chain.
    canonical_for = ", ".join(for_items)
    canonical_proto = ", ".join(proto_items)
    canonical_host = ", ".join(host_items)

    return {
        "REMOTE_ADDR": for_items[0],
        "wsgi.url_scheme": external_scheme,
        "HTTP_HOST": external_host_item,
        "SERVER_NAME": external_host_name,
        "SERVER_PORT": server_port,
        "HTTP_X_FORWARDED_FOR": canonical_for,
        "HTTP_X_FORWARDED_PROTO": canonical_proto,
        "HTTP_X_FORWARDED_HOST": canonical_host,
    }


class ProxyFix:
    """Adjust the WSGI environ based on ``X-Forwarded-`` that proxies in
    front of the application may set.

    There are two configuration modes.

    Count-based mode (the default, when ``trusted_hops`` is omitted)::

        app = ProxyFix(app, x_for=1, x_proto=1, x_host=1)

    -   ``X-Forwarded-For`` sets ``REMOTE_ADDR``.
    -   ``X-Forwarded-Proto`` sets ``wsgi.url_scheme``.
    -   ``X-Forwarded-Host`` sets ``HTTP_HOST``, ``SERVER_NAME``, and
        ``SERVER_PORT``.
    -   ``X-Forwarded-Port`` sets ``HTTP_HOST`` and ``SERVER_PORT``.
    -   ``X-Forwarded-Prefix`` sets ``SCRIPT_NAME``.

    You must tell the middleware how many proxies set each header so it
    knows what values to trust. It is a security issue to trust values
    that came from the client rather than a proxy.

    Strict hop-chain mode (when ``trusted_hops`` is given)::

        app = ProxyFix(
            app,
            trusted_hops=["172.16.0.0/12", "10.0.0.0/8"],
        )

    The list contains the CIDR networks of the trusted proxies ordered
    from nearest to the application to farthest. Each string must be a
    non-empty IPv4 or IPv6 CIDR with its host bits set to zero. The
    chain is verified per request; all ``x_*`` arguments are ignored in
    this mode. The configuration can be replaced at runtime with
    :meth:`set_trusted_hops`; requests that enter after the replacement
    use the new chain, while requests already being processed keep the
    snapshot they started with.

    The original values of the environ fields are stored in the WSGI
    environ as ``werkzeug.proxy_fix.orig``, a dict. In hop-chain mode
    the entry environ is not modified; the application receives a copy
    with the verified identity values pinned.

    :param app: The WSGI application to wrap.
    :param x_for: Number of values to trust for ``X-Forwarded-For``.
    :param x_proto: Number of values to trust for ``X-Forwarded-Proto``.
    :param x_host: Number of values to trust for ``X-Forwarded-Host``.
    :param x_port: Number of values to trust for ``X-Forwarded-Port``.
    :param x_prefix: Number of values to trust for
        ``X-Forwarded-Prefix``.
    :param trusted_hops: Ordered list of IPv4/IPv6 CIDR strings for the
        trusted proxy chain, nearest hop first. When provided, enables
        strict hop-chain mode and ignores the ``x_*`` arguments.

    .. code-block:: python

        from werkzeug.middleware.proxy_fix import ProxyFix
        # App is behind one proxy that sets the -For and -Host headers.
        app = ProxyFix(app, x_for=1, x_host=1)

    .. versionadded:: 3.2
        The ``trusted_hops`` parameter and :meth:`set_trusted_hops` for
        strict CIDR-based proxy chain verification.

    .. versionchanged:: 1.0
        The ``num_proxies`` argument and attribute; the ``get_remote_addr`` method; and
        the environ keys ``orig_remote_addr``, ``orig_wsgi_url_scheme``, and
        ``orig_http_host`` were removed.

    .. versionchanged:: 0.15
        All headers support multiple values. Each header is configured with a separate
        number of trusted proxies.

    .. versionchanged:: 0.15
        Original WSGI environ values are stored in the ``werkzeug.proxy_fix.orig`` dict.

    .. versionchanged:: 0.15
        Support ``X-Forwarded-Port`` and ``X-Forwarded-Prefix``.

    .. versionchanged:: 0.15
        ``X-Forwarded-Host`` and ``X-Forwarded-Port`` modify
        ``SERVER_NAME`` and ``SERVER_PORT``.
    """

    def __init__(
        self,
        app: WSGIApplication,
        x_for: int = 1,
        x_proto: int = 1,
        x_host: int = 0,
        x_port: int = 0,
        x_prefix: int = 0,
        trusted_hops: cabc.Sequence[str] | None = None,
    ) -> None:
        self.app = app
        self.x_for = x_for
        self.x_proto = x_proto
        self.x_host = x_host
        self.x_port = x_port
        self.x_prefix = x_prefix

        #: Whether this instance uses the strict CIDR hop-chain mode.
        self._hops_mode = trusted_hops is not None

        #: The configured CIDR strings, nearest hop first. ``None`` in
        #: the legacy count-based mode.
        self.trusted_hops: list[str] | None = None

        #: Parsed networks matching :attr:`trusted_hops`.
        self._hop_networks: tuple[_HopNetwork, ...] | None = None

        if trusted_hops is not None:
            self.set_trusted_hops(trusted_hops)

    def set_trusted_hops(self, hops: cabc.Sequence[str]) -> None:
        """Replace the trusted hop chain with a new list of CIDR strings.

        The whole configuration is replaced. The hops must be a
        non-empty sequence of non-empty IPv4/IPv6 CIDR strings with
        host bits set to zero, ordered from the nearest hop to the
        farthest. If the configuration is invalid, or if this
        ``ProxyFix`` was created without ``trusted_hops`` (the legacy
        count-based mode), :exc:`ValueError` is raised and the previous
        configuration is kept.

        :return: ``None``.

        .. versionadded:: 3.2
        """
        if not self._hops_mode:
            raise ValueError(
                "This ProxyFix was created without trusted_hops and uses the "
                "count-based x_for/x_proto/x_host/x_port/x_prefix configuration; "
                "set_trusted_hops is only available in trusted_hops mode."
            )

        # Parse and validate the complete replacement before touching
        # the current configuration, so a failed update preserves it.
        parsed_hops = _parse_trusted_hops(hops)

        self.trusted_hops = [hop for hop, _network in parsed_hops]
        self._hop_networks = tuple(network for _hop, network in parsed_hops)

        return None

    def _get_real_value(self, trusted: int, value: str | None) -> str | None:
        """Get the real value from a list header based on the configured
        number of trusted proxies.

        :param trusted: Number of values to trust in the header.
        :param value: Comma separated list header value to parse.
        :return: The real value, or ``None`` if there are fewer values
            than the number of trusted proxies.

        .. versionchanged:: 1.0
            Renamed from ``_get_trusted_comma``.

        .. versionadded:: 0.15
        """
        if not (trusted and value):
            return None
        values = parse_list_header(value)
        if len(values) >= trusted:
            return values[-trusted]
        return None

    def _handle_trusted_hops(
        self, environ: WSGIEnvironment, start_response: StartResponse
    ) -> t.Iterable[bytes]:
        """Verify the CIDR hop chain and pass a pinned, verified environ
        to the wrapped application.
        """
        # Take a snapshot of the current configuration. Replacing the
        # configuration while a request is being processed does not
        # affect this request or its response iteration.
        networks = self._hop_networks
        assert networks is not None

        try:
            verified = _verify_trusted_chain(environ, networks)
        except ValueError:
            # The chain is missing, malformed, or not trusted. Do not
            # call the wrapped application.
            return BadRequest()(environ, start_response)

        # Start from a copy so the entry environ's source fields are not
        # rewritten. Record the original values like the legacy mode.
        environ_get = environ.get
        fixed_environ: WSGIEnvironment = dict(environ)
        fixed_environ["werkzeug.proxy_fix.orig"] = {
            "REMOTE_ADDR": environ_get("REMOTE_ADDR"),
            "wsgi.url_scheme": environ_get("wsgi.url_scheme"),
            "HTTP_HOST": environ_get("HTTP_HOST"),
            "SERVER_NAME": environ_get("SERVER_NAME"),
            "SERVER_PORT": environ_get("SERVER_PORT"),
            "SCRIPT_NAME": environ_get("SCRIPT_NAME"),
        }
        fixed_environ.update(verified)

        return self.app(
            _PinnedEnviron(fixed_environ, _PINNED_ENVIRON_KEYS), start_response
        )

    def __call__(
        self, environ: WSGIEnvironment, start_response: StartResponse
    ) -> t.Iterable[bytes]:
        """Modify the WSGI environ based on the various ``Forwarded``
        headers before calling the wrapped application. Store the
        original environ values in ``werkzeug.proxy_fix.orig_{key}``.
        """
        if self._hops_mode:
            return self._handle_trusted_hops(environ, start_response)

        environ_get = environ.get
        orig_remote_addr = environ_get("REMOTE_ADDR")
        orig_wsgi_url_scheme = environ_get("wsgi.url_scheme")
        orig_http_host = environ_get("HTTP_HOST")
        environ.update(
            {
                "werkzeug.proxy_fix.orig": {
                    "REMOTE_ADDR": orig_remote_addr,
                    "wsgi.url_scheme": orig_wsgi_url_scheme,
                    "HTTP_HOST": orig_http_host,
                    "SERVER_NAME": environ_get("SERVER_NAME"),
                    "SERVER_PORT": environ_get("SERVER_PORT"),
                    "SCRIPT_NAME": environ_get("SCRIPT_NAME"),
                }
            }
        )

        x_for = self._get_real_value(self.x_for, environ_get("HTTP_X_FORWARDED_FOR"))
        if x_for:
            environ["REMOTE_ADDR"] = x_for

        x_proto = self._get_real_value(
            self.x_proto, environ_get("HTTP_X_FORWARDED_PROTO")
        )
        if x_proto:
            environ["wsgi.url_scheme"] = x_proto

        x_host = self._get_real_value(self.x_host, environ_get("HTTP_X_FORWARDED_HOST"))
        if x_host:
            environ["HTTP_HOST"] = environ["SERVER_NAME"] = x_host
            # "]" to check for IPv6 address without port
            if ":" in x_host and not x_host.endswith("]"):
                environ["SERVER_NAME"], environ["SERVER_PORT"] = x_host.rsplit(":", 1)

        x_port = self._get_real_value(self.x_port, environ_get("HTTP_X_FORWARDED_PORT"))
        if x_port:
            host = environ.get("HTTP_HOST")
            if host:
                # "]" to check for IPv6 address without port
                if ":" in host and not host.endswith("]"):
                    host = host.rsplit(":", 1)[0]
                environ["HTTP_HOST"] = f"{host}:{x_port}"
            environ["SERVER_PORT"] = x_port

        x_prefix = self._get_real_value(
            self.x_prefix, environ_get("HTTP_X_FORWARDED_PREFIX")
        )
        if x_prefix:
            environ["SCRIPT_NAME"] = x_prefix

        return self.app(environ, start_response)
