"""Sans-I/O WebSocket library."""

import sys as _sys

from . import _core
from ._core import (
    Accepted,
    Binary,
    ClientOffer,
    Close,
    Connection,
    Deflate,
    DeflateParams,
    HandshakeError,
    InvalidRequest,
    InvalidResponse,
    LocalProtocolError,
    Ping,
    Pong,
    ProtocolError,
    Role,
    State,
    Text,
    __version__,
    client_handshake,
    server_handshake,
)


# Free-threaded CPython only; test_free_threading.py covers it there, which the
# coverage run on the default build cannot see.
def _immortalize_types() -> None:  # pragma: no cover
    # On free-threaded CPython, freeing an instance of an extension type
    # decrements the type's shared reference count, so threads freeing
    # instances at once contend on it; an immortal type's count never changes.
    # shortcut: private CPython function, replace once CPython or PyO3 offers
    # a public way to avoid the contention.
    try:
        from ctypes import py_object, pythonapi

        set_immortal = pythonapi._Py_SetImmortal
    except (ImportError, AttributeError):
        return

    set_immortal.argtypes = [py_object]
    set_immortal.restype = None
    for value in vars(_core).values():
        if isinstance(value, type):
            set_immortal(value)


if not getattr(_sys, "_is_gil_enabled", lambda: True)():  # pragma: no cover
    _immortalize_types()

del _immortalize_types

__all__ = [
    "Accepted",
    "Binary",
    "ClientOffer",
    "Close",
    "Connection",
    "Deflate",
    "DeflateParams",
    "HandshakeError",
    "InvalidRequest",
    "InvalidResponse",
    "LocalProtocolError",
    "Ping",
    "Pong",
    "ProtocolError",
    "Role",
    "State",
    "Text",
    "__version__",
    "client_handshake",
    "server_handshake",
]
