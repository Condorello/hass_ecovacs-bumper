#!/usr/bin/env python3
"""Share port 443 between Bumper's web server and its MQTT broker.

Some Ecovacs robots speak MQTT over TLS on port 443 (the Aliyun IoT convention), while the Ecovacs
app and other robots speak HTTPS on the same port. Bumper's web server cannot handle MQTT, so this
router looks at the server name (SNI) in the TLS ClientHello and forwards the raw TCP stream, without
decrypting it, to the right Bumper listener. The rules are the same as in the NGINX configuration
shipped by upstream Bumper (configs/nginx.conf).

Only the Python standard library is used.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import re
import signal
import socket
import struct
import sys

LISTEN_HOST = os.environ.get("ROUTER_LISTEN_HOST", "0.0.0.0")
LISTEN_PORT = int(os.environ.get("ROUTER_LISTEN_PORT", "443"))
TARGET_HOST = os.environ.get("ROUTER_TARGET_HOST", "127.0.0.1")
WEB_PORT = int(os.environ.get("ROUTER_WEB_PORT", "8443"))
MQTT_PORT = int(os.environ.get("ROUTER_MQTT_PORT", "8883"))
DEBUG = os.environ.get("DEBUG_BUMPER_LEVEL", "INFO").upper() == "DEBUG"

HELLO_TIMEOUT = 10  # seconds to receive the ClientHello
MAX_HANDSHAKE = 65536  # bytes accepted for a ClientHello

# Same order and patterns as upstream's nginx.conf. First match wins.
RULES: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"^.*(mq).*\.eco(vacs|user)\.(net|com)$"), "mqtt"),
    (re.compile(r"^.*(mq).*\.aliyuncs\.com$"), "mqtt"),
    (re.compile(r"^.*eco(vacs|user)\.(net|com)$"), "web"),
    (re.compile(r"^.*aliyuncs\.com$"), "web"),
    (re.compile(r"^.*aliyun\.com$"), "web"),
]
DEFAULT_ROUTE = "mqtt"  # as upstream: a client without a usable server name is treated as MQTT

CIPHER_NAMES = {
    0x1301: "TLS_AES_128_GCM_SHA256",
    0x1302: "TLS_AES_256_GCM_SHA384",
    0x1303: "TLS_CHACHA20_POLY1305_SHA256",
    0xC02B: "ECDHE-ECDSA-AES128-GCM-SHA256",
    0xC02C: "ECDHE-ECDSA-AES256-GCM-SHA384",
    0xC02F: "ECDHE-RSA-AES128-GCM-SHA256",
    0xC030: "ECDHE-RSA-AES256-GCM-SHA384",
    0xCCA8: "ECDHE-RSA-CHACHA20-POLY1305",
    0xCCA9: "ECDHE-ECDSA-CHACHA20-POLY1305",
    0xC009: "ECDHE-ECDSA-AES128-SHA",
    0xC00A: "ECDHE-ECDSA-AES256-SHA",
    0xC013: "ECDHE-RSA-AES128-SHA",
    0xC014: "ECDHE-RSA-AES256-SHA",
    0xC023: "ECDHE-ECDSA-AES128-SHA256",
    0xC024: "ECDHE-ECDSA-AES256-SHA384",
    0xC027: "ECDHE-RSA-AES128-SHA256",
    0xC028: "ECDHE-RSA-AES256-SHA384",
    0x009C: "AES128-GCM-SHA256",
    0x009D: "AES256-GCM-SHA384",
    0x002F: "AES128-SHA",
    0x0035: "AES256-SHA",
    0x003C: "AES128-SHA256",
    0x003D: "AES256-SHA256",
    0x009E: "DHE-RSA-AES128-GCM-SHA256",
    0x009F: "DHE-RSA-AES256-GCM-SHA384",
    0x0033: "DHE-RSA-AES128-SHA",
    0x0039: "DHE-RSA-AES256-SHA",
    0x000A: "DES-CBC3-SHA",
    0x00FF: "EMPTY_RENEGOTIATION_INFO_SCSV",
    0x5600: "FALLBACK_SCSV",
}
TLS_VERSIONS = {0x0300: "SSL3", 0x0301: "TLS1.0", 0x0302: "TLS1.1", 0x0303: "TLS1.2", 0x0304: "TLS1.3"}

_LOGGER = logging.getLogger("sni_router")

# Every open connection, so that they can all be closed when the router stops.
_CONNECTIONS: set[asyncio.StreamWriter] = set()


def parse_client_hello(msg: bytes) -> dict | None:
    """Parse a TLS ClientHello handshake message. Returns None when it is not a valid one."""
    try:
        if len(msg) < 4 or msg[0] != 0x01:
            return None
        pos = 4
        legacy_version = struct.unpack_from(">H", msg, pos)[0]
        pos += 2 + 32  # version + random
        pos += 1 + msg[pos]  # session id
        (cs_len,) = struct.unpack_from(">H", msg, pos)
        pos += 2
        ciphers = [struct.unpack_from(">H", msg, pos + i)[0] for i in range(0, cs_len, 2)]
        pos += cs_len
        pos += 1 + msg[pos]  # compression methods

        info: dict = {"sni": "", "versions": [legacy_version], "ciphers": ciphers, "alpn": []}
        if pos + 2 > len(msg):
            return info
        (ext_total,) = struct.unpack_from(">H", msg, pos)
        pos += 2
        end = min(pos + ext_total, len(msg))
        while pos + 4 <= end:
            ext_type, ext_len = struct.unpack_from(">HH", msg, pos)
            pos += 4
            body = msg[pos : pos + ext_len]
            pos += ext_len
            if ext_type == 0x0000 and len(body) >= 5:  # server_name
                name_type = body[2]
                (name_len,) = struct.unpack_from(">H", body, 3)
                if name_type == 0:
                    info["sni"] = body[5 : 5 + name_len].decode("ascii", "replace")
            elif ext_type == 0x002B and body:  # supported_versions
                n = body[0]
                info["versions"] = [struct.unpack_from(">H", body, 1 + i)[0] for i in range(0, n, 2)]
            elif ext_type == 0x0010 and len(body) >= 2:  # ALPN
                p = 2
                while p < len(body):
                    ln = body[p]
                    info["alpn"].append(body[p + 1 : p + 1 + ln].decode("ascii", "replace"))
                    p += 1 + ln
        return info
    except (IndexError, struct.error):
        return None


async def read_client_hello(reader: asyncio.StreamReader) -> tuple[bytes, dict | None]:
    """Read the first TLS record(s) of a connection.

    A ClientHello can be split over several records. Returns every byte read (to be replayed to the
    target) and the parsed ClientHello, or None when the data is not a TLS ClientHello.
    """
    raw = b""
    handshake = b""
    while True:
        header = await reader.readexactly(5)
        raw += header
        if header[0] != 0x16 or header[1] != 0x03:  # not a TLS handshake record
            return raw, None
        (length,) = struct.unpack(">H", header[3:5])
        body = await reader.readexactly(length)
        raw += body
        handshake += body
        if len(handshake) >= 4:
            needed = 4 + int.from_bytes(handshake[1:4], "big")
            if needed > MAX_HANDSHAKE:
                return raw, None
            if len(handshake) >= needed:
                return raw, parse_client_hello(handshake[:needed])
        if len(raw) > MAX_HANDSHAKE:
            return raw, None


def classify(sni: str) -> str:
    name = sni.lower()
    for pattern, route in RULES:
        if pattern.match(name):
            return route
    return DEFAULT_ROUTE


def describe(info: dict) -> str:
    versions = ",".join(TLS_VERSIONS.get(v, hex(v)) for v in info["versions"] if (v & 0x0F0F) != 0x0A0A)
    ciphers = ",".join(CIPHER_NAMES.get(c, f"0x{c:04x}") for c in info["ciphers"] if (c & 0x0F0F) != 0x0A0A)
    return f"versions=[{versions}] alpn={info['alpn']} ciphers=[{ciphers}]"


def _keepalive(writer: asyncio.StreamWriter) -> None:
    sock = writer.get_extra_info("socket")
    if sock is not None:
        with contextlib.suppress(OSError):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)


async def _pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while True:
            chunk = await reader.read(65536)
            if not chunk:
                return
            writer.write(chunk)
            await writer.drain()
    except (ConnectionError, OSError, asyncio.CancelledError):
        return


async def _close(writer: asyncio.StreamWriter) -> None:
    with contextlib.suppress(Exception):
        writer.close()
        await writer.wait_closed()


async def handle(client_r: asyncio.StreamReader, client_w: asyncio.StreamWriter) -> None:
    peer = client_w.get_extra_info("peername") or ("?", 0)
    who = f"{peer[0]}:{peer[1]}"
    _keepalive(client_w)
    _CONNECTIONS.add(client_w)
    try:
        raw, info = await asyncio.wait_for(read_client_hello(client_r), HELLO_TIMEOUT)
    except (TimeoutError, asyncio.IncompleteReadError, ConnectionError, OSError):
        _LOGGER.info("%s closed before sending a TLS ClientHello", who)
        _CONNECTIONS.discard(client_w)
        await _close(client_w)
        return

    sni = (info or {}).get("sni", "")
    route = classify(sni)
    port = MQTT_PORT if route == "mqtt" else WEB_PORT
    _LOGGER.info("%s SNI=%r -> %s (%s:%d)%s", who, sni, route, TARGET_HOST, port, "" if info else " [no TLS ClientHello]")
    if DEBUG and info:
        _LOGGER.debug("%s offers %s", who, describe(info))

    try:
        up_r, up_w = await asyncio.open_connection(TARGET_HOST, port)
    except OSError as err:
        _LOGGER.warning("%s cannot reach Bumper at %s:%d (%s)", who, TARGET_HOST, port, err)
        _CONNECTIONS.discard(client_w)
        await _close(client_w)
        return
    _keepalive(up_w)
    _CONNECTIONS.add(up_w)

    up_w.write(raw)
    try:
        await up_w.drain()
        tasks = [asyncio.ensure_future(_pipe(client_r, up_w)), asyncio.ensure_future(_pipe(up_r, client_w))]
        # Like NGINX without proxy_half_close: when either side is done, close both.
        _, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for task in pending:
            task.cancel()
    except (ConnectionError, OSError):
        pass
    finally:
        _CONNECTIONS.discard(up_w)
        _CONNECTIONS.discard(client_w)
        await asyncio.gather(_close(up_w), _close(client_w))


async def main() -> None:
    server = await asyncio.start_server(handle, LISTEN_HOST, LISTEN_PORT)
    _LOGGER.info(
        "Port %s:%d shared by SNI: web -> %s:%d, mqtt -> %s:%d",
        LISTEN_HOST, LISTEN_PORT, TARGET_HOST, WEB_PORT, TARGET_HOST, MQTT_PORT,
    )
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)
    await stop.wait()
    _LOGGER.info("stopping")
    server.close()
    for writer in list(_CONNECTIONS):
        writer.close()
    with contextlib.suppress(TimeoutError):
        await asyncio.wait_for(server.wait_closed(), 2)


if __name__ == "__main__":
    logging.basicConfig(
        stream=sys.stdout,
        level=logging.DEBUG if DEBUG else logging.INFO,
        format="[%(asctime)s] - SNI router: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    try:
        asyncio.run(main())
    except OSError as err:
        _LOGGER.critical("cannot listen on %s:%d: %s", LISTEN_HOST, LISTEN_PORT, err)
        sys.exit(1)
