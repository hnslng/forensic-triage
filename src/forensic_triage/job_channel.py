"""Framed JSON messages with file descriptors on a local stream socket (standard library only).

Used between the web service, the scan broker and the unprivileged scan process. The receiver names
the largest message and the number of descriptors it accepts; everything else ends the connection.
"""

from __future__ import annotations

import array
import json
import os
import socket
from typing import Any

HARD_LIMIT = 128 * 1024 * 1024
_INT = array.array("i").itemsize


class ChannelClosed(ConnectionError):
    """The other side is gone (regular end or crash)."""


class ChannelError(ValueError):
    """The other side does not keep to the protocol."""


def send(connection: socket.socket, message: dict[str, Any], fds: tuple[int, ...] | list[int] = ()) -> None:
    raw = json.dumps(message, ensure_ascii=True, separators=(",", ":")).encode("ascii")
    if len(raw) > HARD_LIMIT:
        raise ChannelError("message too large")
    data = memoryview(len(raw).to_bytes(4, "big") + raw)
    ancillary = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", fds))] if fds else []
    try:
        sent = connection.sendmsg([data], ancillary)
        if sent < len(data):  # an empty send would fail if the other side has already answered and closed
            connection.sendall(data[sent:])
    except (BrokenPipeError, ConnectionResetError) as exc:
        raise ChannelClosed("connection closed") from exc


def close_all(fds: list[int]) -> None:
    while fds:
        os.close(fds.pop())


def _receive_exactly(connection: socket.socket, count: int) -> bytearray:
    data = bytearray()
    while len(data) < count:
        chunk = connection.recv(min(count - len(data), 1 << 20))
        if not chunk:
            raise ChannelClosed("connection closed")
        data += chunk
    return data


def receive(connection: socket.socket, *, limit: int, max_fds: int = 0) -> tuple[dict[str, Any], list[int]]:
    """One message and its descriptors. Unwanted descriptors are closed and refuse the message."""
    fds: list[int] = []
    try:
        try:
            # Without a buffer the kernel would drop descriptors silently; one more shows an excess.
            header, ancillary, flags, _address = connection.recvmsg(4, socket.CMSG_SPACE((max_fds + 1) * _INT))
            for level, kind, payload in ancillary:
                if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
                    received = array.array("i")
                    received.frombytes(payload[: len(payload) - len(payload) % _INT])
                    fds.extend(received)
            if not header:
                raise ChannelClosed("connection closed")
            size = int.from_bytes(header + _receive_exactly(connection, 4 - len(header)), "big")
            if len(fds) > max_fds or flags & socket.MSG_CTRUNC:
                raise ChannelError("unexpected descriptors")
            if size > min(limit, HARD_LIMIT):
                raise ChannelError("message too large")
            raw = _receive_exactly(connection, size)
        except ConnectionResetError as exc:
            raise ChannelClosed("connection closed") from exc
        try:
            message = json.loads(raw)
        except (ValueError, RecursionError) as exc:
            raise ChannelError("not a JSON message") from exc
        if type(message) is not dict:
            raise ChannelError("not a JSON object")
        for descriptor in fds:
            os.set_inheritable(descriptor, False)
        return message, fds
    except BaseException:
        close_all(fds)
        raise
