"""Opt-in compatibility with older robot firmware (add-on option `legacy_tls`).

Since Python 3.10 the default TLS server settings drop every cipher suite without forward secrecy or
with a SHA-1 MAC. Bumper's servers (web, XMPP and MQTT) are built with ssl.create_default_context(),
so a robot that only offers such suites fails with "NO_SHARED_CIPHER". Older Bumper releases ran on
older Python versions and accepted them.

This module is only put on PYTHONPATH when the option is enabled. It re-enables OpenSSL's regular
cipher list for server-side contexts. TLS 1.2 stays the minimum version, and client contexts
(used to talk to the official Ecovacs servers in proxy mode) are not touched.
"""

import ssl

_original_create_default_context = ssl.create_default_context


def _create_default_context(purpose=ssl.Purpose.SERVER_AUTH, *args, **kwargs):
    context = _original_create_default_context(purpose, *args, **kwargs)
    if purpose == ssl.Purpose.CLIENT_AUTH:
        context.set_ciphers("DEFAULT:@SECLEVEL=1")
    return context


ssl.create_default_context = _create_default_context
