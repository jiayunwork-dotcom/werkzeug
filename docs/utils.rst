=========
Utilities
=========

Various utility functions shipped with Werkzeug.

.. module:: werkzeug.utils


General Helpers
===============

.. autoclass:: cached_property
   :members:

.. autoclass:: environ_property

.. autoclass:: header_property

.. autofunction:: redirect

.. autofunction:: append_slash_redirect

.. autofunction:: send_file

.. autofunction:: send_from_directory

.. autoclass:: DeliveryLedger
   :members:

Delivery Accounting
-------------------

:func:`send_file` can optionally record the byte ranges the server permits
to deliver through a :class:`DeliveryLedger` backed by a shared SQLite file.
Pass ``delivery=(ledger, key)`` and use a non-empty ASCII alphanumeric
``etag`` as the ``tag``. The same ``(key, tag)`` combination counts each file
byte only once; a chunk that extends the covered range creates the next
revision, while a fully overlapping chunk is returned without changing the
revision.

.. code-block:: python

    from werkzeug.utils import DeliveryLedger, send_file

    ledger = DeliveryLedger("delivery.sqlite3")

    def download(environ, start_response):
        response = send_file(
            "video.mp4",
            environ,
            etag="video1",
            delivery=(ledger, "video"),
        )
        return response(environ, start_response)

    # After the response iterator has been consumed:
    ledger.coverage("video", "video1")
    # (revision, covered_bytes, file_total_bytes)
    ledger.coverage("video", "video1", revision=1)
    # Coverage recorded at the first revision.

Accounting happens per non-empty chunk as the WSGI iterator is advanced,
after the chunk's interval is committed and before the chunk is returned.
``GET`` ``200`` responses start at byte ``0`` and ``GET`` ``206`` responses
start at the ``Content-Range`` start. ``HEAD``, ``304``, and ``416``
responses, reading response attributes, or only obtaining the WSGI iterator
do not record anything. Committed progress survives early closes and process
exits and can be queried after reopening the database, including from another
process.

.. autofunction:: import_string

.. autofunction:: find_modules

.. autofunction:: secure_filename


URL Helpers
===========

Please refer to :doc:`urls`.


User Agent API
==============

.. module:: werkzeug.user_agent

.. autoclass:: UserAgent
    :members:
    :member-order: bysource


Security Helpers
================

.. module:: werkzeug.security

.. autofunction:: generate_password_hash

.. autofunction:: check_password_hash

.. autofunction:: safe_join


Logging
=======

Werkzeug uses standard Python :mod:`logging`. The logger is named
``"werkzeug"``.

.. code-block:: python

    import logging
    logger = logging.getLogger("werkzeug")

If the logger level is not set, it will be set to :data:`~logging.INFO`
on first use. If there is no handler for that level, a
:class:`~logging.StreamHandler` is added.
