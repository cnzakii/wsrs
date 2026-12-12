"""Helpers every test module may ask for as fixtures."""

import struct
import zlib
from collections.abc import Callable

import pytest


def _frame(
    first: int,
    payload: bytes = b"",
    *,
    mask: bytes | None = b"\x11\x22\x33\x44",
    wide: int = 0,
) -> bytes:
    """Build one frame by hand, for what a correct peer never sends.

    `first` is the byte with FIN, RSV1 to RSV3 and the opcode. `mask=None`
    leaves the frame unmasked, as a server sends it. `wide` forces a 2- or
    8-byte length field whatever the length.
    """
    masked = 0x80 if mask else 0
    size = len(payload)
    if wide == 8 or (not wide and size > 0xFFFF):
        head = bytes([first, masked | 127]) + struct.pack(">Q", size)
    elif wide == 2 or (not wide and size > 125):
        head = bytes([first, masked | 126]) + struct.pack(">H", size)
    else:
        head = bytes([first, masked | size])
    if mask:
        head += mask
        payload = bytes(byte ^ mask[i % 4] for i, byte in enumerate(payload))
    return head + payload


def _deflate(*messages: bytes, wbits: int = 15) -> list[bytes]:
    """Compress messages as one permessage-deflate sender would, with context
    takeover: each ends with a sync flush whose tail is removed."""
    compressor = zlib.compressobj(wbits=-wbits)
    return [
        (compressor.compress(message) + compressor.flush(zlib.Z_SYNC_FLUSH))[:-4]
        for message in messages
    ]


@pytest.fixture
def frame() -> Callable[..., bytes]:
    return _frame


@pytest.fixture
def deflate() -> Callable[..., list[bytes]]:
    return _deflate


def _frames(wire: bytes) -> list[tuple[int, bytes]]:
    """Split what a connection sent into `(first byte, unmasked payload)`."""
    frames = []
    while wire:
        first, second = wire[0], wire[1]
        size, start = second & 0x7F, 2
        if size == 126:
            size, start = int.from_bytes(wire[2:4]), 4
        elif size == 127:
            size, start = int.from_bytes(wire[2:10]), 10
        key = b"\x00" * 4
        if second & 0x80:
            key, start = wire[start : start + 4], start + 4
        payload = wire[start : start + size]
        assert len(payload) == size
        frames.append((first, bytes(b ^ key[i % 4] for i, b in enumerate(payload))))
        wire = wire[start + size :]
    return frames


@pytest.fixture
def frames() -> Callable[[bytes], list[tuple[int, bytes]]]:
    return _frames
