#!/usr/bin/env python3
"""Extract the highest-resolution RT_ICON from Tradewinds2.exe into Android mipmap PNGs.

Uses only pefile + Python stdlib (no Pillow required). Also supports `--fallback`
to generate a clean programmatic nautical fallback icon (zero copyrighted art).
"""

import argparse
import math
import os
import struct
import zlib

MIPMAP_SIZES = [
    ("mipmap-mdpi", 48),
    ("mipmap-hdpi", 72),
    ("mipmap-xhdpi", 96),
    ("mipmap-xxhdpi", 144),
    ("mipmap-xxxhdpi", 192),
]


def encode_png_rgba(width: int, height: int, rgba: bytes) -> bytes:
    """Encode tight RGBA bytes (top-to-bottom) as a valid PNG."""
    def chunk(tag: bytes, data: bytes) -> bytes:
        return (
            struct.pack(">I", len(data))
            + tag
            + data
            + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)
        )

    raw = bytearray()
    stride = width * 4
    for y in range(height):
        raw.append(0)  # filter type 0 (None)
        raw.extend(rgba[y * stride : (y + 1) * stride])

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", ihdr)
        + chunk(b"IDAT", zlib.compress(bytes(raw), 9))
        + chunk(b"IEND", b"")
    )


def resize_rgba_bilinear(src: bytes, sw: int, sh: int, dw: int, dh: int) -> bytes:
    """Premultiplied-alpha bilinear resize (avoids dark halos on transparent edges)."""
    if sw == dw and sh == dh:
        return src
    out = bytearray(dw * dh * 4)

    def sample(x: int, y: int):
        x = max(0, min(sw - 1, x))
        y = max(0, min(sh - 1, y))
        i = (y * sw + x) * 4
        r, g, b, a = src[i], src[i + 1], src[i + 2], src[i + 3]
        af = a / 255.0
        return r * af, g * af, b * af, a

    for dy in range(dh):
        fy = (dy + 0.5) * sh / dh - 0.5
        y0 = int(math.floor(fy))
        wy = fy - y0
        y1 = y0 + 1
        for dx in range(dw):
            fx = (dx + 0.5) * sw / dw - 0.5
            x0 = int(math.floor(fx))
            wx = fx - x0
            x1 = x0 + 1

            p00 = sample(x0, y0)
            p10 = sample(x1, y0)
            p01 = sample(x0, y1)
            p11 = sample(x1, y1)

            w00 = (1.0 - wx) * (1.0 - wy)
            w10 = wx * (1.0 - wy)
            w01 = (1.0 - wx) * wy
            w11 = wx * wy

            pr = p00[0] * w00 + p10[0] * w10 + p01[0] * w01 + p11[0] * w11
            pg = p00[1] * w00 + p10[1] * w10 + p01[1] * w01 + p11[1] * w11
            pb = p00[2] * w00 + p10[2] * w10 + p01[2] * w01 + p11[2] * w11
            a = p00[3] * w00 + p10[3] * w10 + p01[3] * w01 + p11[3] * w11

            ai = max(0, min(255, int(round(a))))
            if ai > 0:
                af = a / 255.0
                ri = max(0, min(255, int(round(pr / af))))
                gi = max(0, min(255, int(round(pg / af))))
                bi = max(0, min(255, int(round(pb / af))))
            else:
                ri = gi = bi = 0

            oi = (dy * dw + dx) * 4
            out[oi] = ri
            out[oi + 1] = gi
            out[oi + 2] = bi
            out[oi + 3] = ai
    return bytes(out)


def decode_ico_bmp(raw: bytes):
    """Decode a Windows RT_ICON DIB (32bpp BGRA + 1bpp AND mask) into top-down RGBA."""
    hdr_size, w, h2, _planes, bpp = struct.unpack_from("<IiiHH", raw, 0)
    if bpp != 32 or w <= 0 or h2 <= 0:
        raise ValueError(f"Unsupported icon DIB format: {w}x{h2} {bpp}bpp")
    h = h2 // 2
    xor_off = hdr_size
    xor_len = w * h * 4
    and_off = xor_off + xor_len
    and_stride = ((w + 31) // 32) * 4

    has_alpha = any(raw[xor_off + i * 4 + 3] != 0 for i in range(w * h))
    rgba = bytearray(w * h * 4)
    for y in range(h):
        src_row = h - 1 - y  # bottom-up BMP
        for x in range(w):
            si = xor_off + (src_row * w + x) * 4
            b, g, r, a = raw[si], raw[si + 1], raw[si + 2], raw[si + 3]
            if not has_alpha and and_off + src_row * and_stride + (x // 8) < len(raw):
                mask_byte = raw[and_off + src_row * and_stride + (x // 8)]
                transparent = (mask_byte & (0x80 >> (x % 8))) != 0
                a = 0 if transparent else 255
            di = (y * w + x) * 4
            rgba[di] = r
            rgba[di + 1] = g
            rgba[di + 2] = b
            rgba[di + 3] = a
    return w, h, bytes(rgba)


def extract_best_icon_from_pe(pe_path: str):
    import pefile

    pe = pefile.PE(pe_path, fast_load=False)
    best = None  # (area, bpp, raw)
    for entry in getattr(pe, "DIRECTORY_ENTRY_RESOURCE", None).entries:
        if entry.id != 3:  # RT_ICON
            continue
        for item in entry.directory.entries:
            data_struct = item.directory.entries[0].data.struct
            raw = pe.get_data(data_struct.OffsetToData, data_struct.Size)
            if len(raw) < 40 or raw[:8] == b"\x89PNG\r\n\x1a\n":
                continue
            _hdr, w, h2, _planes, bpp = struct.unpack_from("<IiiHH", raw, 0)
            if bpp == 32 and w > 0 and h2 > 0:
                score = (w * (h2 // 2), bpp)
                if best is None or score > best[0]:
                    best = (score, raw)
    if best is None:
        raise RuntimeError(f"No 32bpp RT_ICON found in {pe_path}")
    return decode_ico_bmp(best[1])


def generate_fallback_icon(size: int = 192) -> bytes:
    """Programmatic non-copyrighted nautical compass/sail fallback icon."""
    rgba = bytearray(size * size * 4)
    cx = cy = (size - 1) / 2.0
    rad = size * 0.45
    for y in range(size):
        for x in range(size):
            dx = (x - cx) / rad
            dy = (y - cy) / rad
            d = math.hypot(dx, dy)
            i = (y * size + x) * 4
            if d > 1.0:
                continue
            # Deep ocean radial gradient + gold rim
            if d > 0.88:
                r, g, b = 212, 168, 72
            else:
                t = max(0.0, min(1.0, (dy + 1.0) * 0.5))
                r = int(16 + 14 * (1.0 - t))
                g = int(48 + 44 * (1.0 - t))
                b = int(92 + 58 * (1.0 - t))
            # Compass rose star + sail silhouette
            ax, ay = abs(dx), abs(dy)
            if (ax * 3.8 + ay < 0.72) or (ay * 3.8 + ax < 0.72):
                r, g, b = 246, 224, 152
            elif d < 0.16:
                r, g, b = 196, 62, 42
            alpha = 255 if d < 0.96 else int(max(0.0, (1.0 - d) / 0.04) * 255)
            rgba[i : i + 4] = bytes((r, g, b, alpha))
    return bytes(rgba)


def write_mipmaps(out_dir: str, sw: int, sh: int, rgba: bytes, sizes=MIPMAP_SIZES):
    for folder, sz in sizes:
        dst_dir = os.path.join(out_dir, folder)
        os.makedirs(dst_dir, exist_ok=True)
        scaled = resize_rgba_bilinear(rgba, sw, sh, sz, sz)
        png = encode_png_rgba(sz, sz, scaled)
        out_path = os.path.join(dst_dir, "ic_launcher.png")
        with open(out_path, "wb") as f:
            f.write(png)
        print(f"wrote {out_path} ({sz}x{sz}, {len(png)} B)")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("exe", nargs="?", help="Path to Tradewinds2.exe")
    ap.add_argument("-o", "--out", required=True, help="Output Android res directory")
    ap.add_argument("--fallback", action="store_true", help="Generate clean fallback icon only")
    args = ap.parse_args()

    if args.fallback:
        rgba = generate_fallback_icon(192)
        write_mipmaps(args.out, 192, 192, rgba, sizes=[("mipmap-xxxhdpi", 192)])
        return

    if not args.exe:
        ap.error("exe path is required unless --fallback is set")

    w, h, rgba = extract_best_icon_from_pe(args.exe)
    print(f"Extracted {w}x{h} 32bpp RGBA icon from {args.exe}")
    write_mipmaps(args.out, w, h, rgba)


if __name__ == "__main__":
    main()
