Tell Werkzeug it is Behind a Proxy
==================================

When using a reverse proxy, or many Python hosting platforms, the proxy
will intercept and forward all external requests to the local WSGI
server.

From the WSGI server and application's perspectives, requests are now
coming from the HTTP server to the local address, rather than from the
remote address to the external server address.

HTTP servers should set ``X-Forwarded-`` headers to pass on the real
values to the application. The application can then be told to trust and
use those values by wrapping it with the
:doc:`../middleware/proxy_fix` middleware provided by Werkzeug.

This middleware should only be used if the application is actually
behind a proxy, and should be configured with the number of proxies that
are chained in front of it. Not all proxies set all the headers. Since
incoming headers can be faked, you must set how many proxies are setting
each header so the middleware knows what to trust.

Counting proxy hops
-------------------

The original configuration counts how many values to trust in each
header independently:

.. code-block:: python

    from werkzeug.middleware.proxy_fix import ProxyFix

    app.wsgi_app = ProxyFix(
        app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_prefix=1
    )

Remember, only apply this middleware if you are behind a proxy, and set
the correct number of proxies that set each header. It can be a security
issue if you get this configuration wrong.

Validating a chain of trusted CIDR networks
-------------------------------------------

When the proxies in front of the application have known IP ranges,
``trusted_hops`` enables a stricter mode that verifies the whole proxy
chain instead of merely counting header values. Pass a list of IPv4 or
IPv6 CIDR strings ordered **from the proxy closest to the WSGI
application to the farthest proxy**. Each entry must be a non-empty CIDR
in network notation with its host bits set to zero, for example
``10.0.0.0/8`` rather than ``10.0.0.1/8``.

.. code-block:: python

    from werkzeug.middleware.proxy_fix import ProxyFix

    app.wsgi_app = ProxyFix(
        app.wsgi_app,
        trusted_hops=["172.16.0.0/12", "10.0.0.0/8"],
    )

In this mode the ``x_for``, ``x_proto``, ``x_host``, ``x_port``, and
``x_prefix`` arguments are ignored.

Every proxy in the chain appends one entry to
``X-Forwarded-For``, ``X-Forwarded-Proto``, and
``X-Forwarded-Host``. After splitting each header on commas and removing
spaces and tabs from the ends of each item, all three headers must
contain exactly as many items as there are configured networks.

The chain is checked as follows:

-   ``REMOTE_ADDR`` (the direct TCP peer, i.e. the nearest proxy) must be
    inside the first CIDR.
-   The remaining networks are matched against ``X-Forwarded-For`` from
    right to left: the rightmost For item must be in the second CIDR,
    the next one in the third CIDR, and so on.
-   The first ``X-Forwarded-For`` item is the original client and becomes
    ``Request.remote_addr``; the full list is preserved in original
    order for ``Request.access_route``.
-   The first ``X-Forwarded-Proto`` item (``http`` or ``https``) is the
    external scheme used for ``Request.url`` and URL building.
-   The first ``X-Forwarded-Host`` item is the external host. It must be
    a dot-separated sequence of ASCII alphanumeric labels (hyphens are
    allowed inside labels), optionally followed by a decimal port from
    ``1`` to ``65535``. For items are bare IP addresses without a port
    or zone/scope identifier.

A missing header or item, a malformed value, a wrong item count, or an
address outside its configured network results in a ``400 Bad Request``
response; the wrapped application is not called.

The verified client, route list, scheme, and host are fixed on the
environ passed to the application. The entry environ received by
``ProxyFix`` is not modified, and downstream code that rewrites
``REMOTE_ADDR`` or the forwarded headers cannot change the values seen
by ``Request.remote_addr``, ``Request.access_route``, or
``Request.url``. Routing trailing-slash redirects
(``Map.bind_to_environ``) and relative ``Location`` headers completed by
``Response`` with ``autocorrect_location_header`` enabled use the same
external scheme and host. Mount prefixes such as those applied by
:doc:`../middleware/dispatcher` continue to be reflected in the URL.

Replacing the chain at runtime
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

The chain can be replaced wholesale with
:meth:`~werkzeug.middleware.proxy_fix.ProxyFix.set_trusted_hops`, which
returns ``None``:

.. code-block:: python

    fix = ProxyFix(app.wsgi_app, trusted_hops=["172.16.0.0/12"])
    app.wsgi_app = fix

    # Whole replacement; the new list is validated before it is stored.
    fix.set_trusted_hops(["192.168.0.0/16", "10.0.0.0/8"])

An invalid list raises ``ValueError`` and leaves the previous
configuration in place. Calling ``set_trusted_hops`` on a ``ProxyFix``
created without ``trusted_hops`` (the count-based mode) also raises
``ValueError``. Requests that enter after a replacement use the new
chain; a request already being processed keeps the snapshot it started
with, so a configuration swap does not need to wait for old response
iterators to finish.

Deployment example: two proxy layers
------------------------------------

A common topology is an edge load balancer or CDN (farthest hop, for
example in ``10.0.0.0/8``) forwarding to an internal nginx proxy
(nearest hop, for example in the Docker bridge range
``172.16.0.0/12``) which forwards to the WSGI server. Configure
``trusted_hops`` nearest first:

.. code-block:: python

    app.wsgi_app = ProxyFix(
        app.wsgi_app,
        trusted_hops=["172.16.0.0/12", "10.0.0.0/8"],
    )

Each layer must append its own hop to all three headers. On the edge
proxy, which receives the original client request:

.. code-block:: nginx

    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header X-Forwarded-Host $host;

On the internal proxy, append to the headers received from the edge so
that every hop is represented:

.. code-block:: nginx

    proxy_set_header X-Forwarded-For "$http_x_forwarded_for, $remote_addr";
    proxy_set_header X-Forwarded-Proto "$http_x_forwarded_proto, $scheme";
    proxy_set_header X-Forwarded-Host "$http_x_forwarded_host, $host";

For the request ``client -> edge -> internal -> app`` this produces, for
two configured networks (the later Proto/Host items are the values seen
on each hop and are only checked for format):

.. code-block:: text

    REMOTE_ADDR: 172.16.x.y                  # internal proxy, matches 172.16.0.0/12
    X-Forwarded-For: 203.0.113.10, 10.0.0.5
    #                 ^ client (first)      ^ edge (rightmost, matches 10.0.0.0/8)
    X-Forwarded-Proto: https, http
    X-Forwarded-Host: example.com, internal

The application then sees the client ``203.0.113.10``, the full
original-order route ``["203.0.113.10", "10.0.0.5"]``, scheme
``https``, and host ``example.com``.

Only list CIDR networks belonging to proxies you operate or explicitly
trust. Because every hop is checked against the chain, a forged or
incomplete forwarding chain is rejected with ``400`` rather than being
partially trusted.

Combining with the dispatcher
-----------------------------

When using :class:`~werkzeug.middleware.dispatcher.DispatcherMiddleware`
to mount applications under path prefixes, wrap the dispatcher with
``ProxyFix`` so the verified external identity applies to routing and
redirects while the mount path remains part of ``SCRIPT_NAME``:

.. code-block:: python

    from werkzeug.middleware.dispatcher import DispatcherMiddleware
    from werkzeug.middleware.proxy_fix import ProxyFix

    app = DispatcherMiddleware(frontend_app, {"/api": api_app, "/admin": admin_app})
    app = ProxyFix(app, trusted_hops=["127.0.0.0/8"])
