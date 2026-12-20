#!/usr/bin/env python3
"""Writes a synthetic pack so CI can exercise the parser without game data."""
import struct
import sys
import zlib
# "name\0 + u32 offset + u32 size", magic 0xDCAC. Payload types cover the
# three cases the port cares about: text table, PNG sprite, unknown blob.

MAGIC = 0x0000DCAC


def png_1x1():
    def chunk(kind, data):
        return (struct.pack(">I", len(data)) + kind + data +
                struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF))

    header = struct.pack(">IIBBBBB", 1, 1, 8, 6, 0, 0, 0)
    raw = zlib.compress(b"\x00\xff\x00\x00\xff")
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header) +
            chunk(b"IDAT", raw) + chunk(b"IEND", b""))


def build(path):
    entries = [
        ("assets/xml/app.txt", b"<app name=\"fixture\"/>\n"),
        ("assets/graphics/sprite.png", png_1x1()),
        ("assets/misc/blob.bin", bytes(range(16))),
    ]
    index_size = 8 + sum(len(n.encode()) + 1 + 8 for n, _ in entries)
    blob = bytearray(struct.pack("<II", MAGIC, len(entries)))
    offset = index_size
    for name, data in entries:
        blob += name.encode() + b"\x00" + struct.pack("<II", offset, len(data))
        offset += len(data)
    for _, data in entries:
        blob += data
    with open(path, "wb") as handle:
        handle.write(blob)
    return len(blob)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: make_fixture.py <output.data>")
    size = build(sys.argv[1])
    print("wrote %s (%d bytes)" % (sys.argv[1], size))
