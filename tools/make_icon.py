#!/usr/bin/env python3
"""Собирает src/app.ico из icon/Winuser-Auditor_ICON.ico.

Маленькие размеры (16…128) — классический BMP-вход с AND-маской (читает любая Windows),
256 — PNG-вход (появился в ICO вместе с Windows Vista, our minimum target).
Нужен только при смене artwork: src/app.ico закоммичен, CI его не пересобирает.
Требования: Pillow (pip install pillow). Запуск: python3 tools/make_icon.py
"""
import struct, sys
from pathlib import Path
from PIL import Image

SRC = Path("icon/Winuser-Auditor_ICON.ico")
OUT = Path("src/app.ico")
BMP_SIZES = [16, 20, 24, 32, 40, 48, 64, 128]
PNG_SIZES = [256]


def bmp_entry(im, s):
    rgba = im.resize((s, s), Image.LANCZOS).convert("RGBA")
    px = rgba.load()
    rows = []
    for y in range(s - 1, -1, -1):                      # DIB хранится снизу вверх
        row = bytearray()
        for x in range(s):
            r, g, b, a = px[x, y]
            row += bytes((b, g, r, a))
        rows.append(bytes(row))
    xor = b"".join(rows)
    stride = ((s + 31) // 32) * 4
    mask = bytearray(stride * s)                        # 1 бит = «прозрачно» для GDI без альфы
    for y in range(s):
        for x in range(s):
            if px[x, y][3] == 0:
                mask[y * stride + x // 8] |= 0x80 >> (x % 8)
    hdr = struct.pack("<IiiHHIIiiII", 40, s, 2 * s, 1, 32, 0, len(xor) + len(mask), 0, 0, 0, 0)
    return hdr + xor + bytes(mask)


def png_entry(im, s):
    from io import BytesIO
    b = BytesIO()
    im.resize((s, s), Image.LANCZOS).convert("RGBA").save(b, "PNG")
    return b.getvalue()


def main():
    root = Path(__file__).resolve().parent.parent
    src = root / SRC
    if not src.exists():
        sys.exit(f"нет исходника {src}")
    im = Image.open(src).convert("RGBA")
    if im.size[0] < 256:
        sys.exit(f"исходник {im.size[0]}px — для 256-входа не годится")
    images = [(s, bmp_entry(im, s)) for s in BMP_SIZES] + [(s, png_entry(im, s)) for s in PNG_SIZES]
    pos = 6 + 16 * len(images)
    head = struct.pack("<HHH", 0, 1, len(images))
    dir_, data = bytearray(), bytearray()
    for s, blob in images:
        dir_ += struct.pack("<BBBBHHII", s % 256, s % 256, 0, 0, 1, 32, len(blob), pos)
        pos += len(blob) + (-len(blob) % 4)
        data += blob + b"\0" * (-len(blob) % 4)
    out = root / OUT
    out.write_bytes(bytes(head + dir_ + data))
    print(f"{out}: {out.stat().st_size} байт, записей {len(images)} "
          f"({', '.join(str(s) for s, _ in images)})")


if __name__ == "__main__":
    main()
