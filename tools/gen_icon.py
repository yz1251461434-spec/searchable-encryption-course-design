"""生成桌面程序图标（纯标准库，不依赖 Pillow）。

    python -X utf8 tools/gen_icon.py

输出 assets/app.ico：紫底圆角方块 + 白色挂锁，32bpp BMP-in-ICO 多尺寸。
之所以自己画：项目是零依赖的，为了一个图标去引 Pillow 不划算。
"""

from __future__ import annotations

import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "assets" / "app.ico"

BRAND = (0xE5, 0x46, 0x4F)          # #4F46E5 的 BGRA（B, G, R）
WHITE = (0xFF, 0xFF, 0xFF)
SIZES = (16, 24, 32, 48, 64, 128, 256)


def rounded_rect(x: float, y: float, x0: float, y0: float, x1: float, y1: float, r: float) -> bool:
    if not (x0 <= x <= x1 and y0 <= y <= y1):
        return False
    cx = min(max(x, x0 + r), x1 - r)
    cy = min(max(y, y0 + r), y1 - r)
    return (x - cx) ** 2 + (y - cy) ** 2 <= r * r


def lock_inside(x: float, y: float) -> bool:
    """挂锁轮廓：上方半圆环（锁梁）+ 下方圆角矩形（锁体）。"""
    if rounded_rect(x, y, 0.295, 0.455, 0.705, 0.795, 0.07):
        return True
    dist = ((x - 0.5) ** 2 + (y - 0.455) ** 2) ** 0.5
    return y <= 0.455 and 0.108 <= dist <= 0.163


def keyhole(x: float, y: float) -> bool:
    if ((x - 0.5) ** 2 + (y - 0.585) ** 2) <= 0.034 ** 2:
        return True
    return abs(x - 0.5) <= 0.021 and 0.585 <= y <= 0.688


def render(size: int, ss: int = 5) -> list[list[tuple[int, int, int, int]]]:
    """超采样后降采样，得到抗锯齿的 BGRA 像素（自上而下，非预乘 alpha）。"""
    rows: list[list[tuple[int, int, int, int]]] = []
    step = 1.0 / (size * ss)
    total = ss * ss
    for py in range(size):
        row = []
        for px in range(size):
            hit = 0
            r_sum = g_sum = b_sum = 0
            for sy in range(ss):
                for sx in range(ss):
                    x = (px * ss + sx + 0.5) * step
                    y = (py * ss + sy + 0.5) * step
                    if not rounded_rect(x, y, 0.0, 0.0, 1.0, 1.0, 0.225):
                        continue                      # 圆角外：透明
                    hit += 1
                    if lock_inside(x, y) and not keyhole(x, y):
                        b, g, r = WHITE
                    else:
                        b, g, r = BRAND
                    r_sum += r
                    g_sum += g
                    b_sum += b
            if hit == 0:
                row.append((0, 0, 0, 0))
            else:
                # 只用落在图形内的采样点求颜色，覆盖率单独作为 alpha
                row.append((round(b_sum / hit), round(g_sum / hit),
                            round(r_sum / hit), round(255 * hit / total)))
        rows.append(row)
    return rows


def bmp_payload(rows: list[list[tuple[int, int, int, int]]]) -> bytes:
    size = len(rows)
    header = struct.pack("<IiiHHIIiiII", 40, size, size * 2, 1, 32, 0, size * size * 4, 0, 0, 0, 0)
    body = bytearray()
    for row in reversed(rows):
        for b, g, r, a in row:
            body += bytes((b, g, r, a))
    mask_stride = ((size + 31) // 32) * 4                # AND 掩码：1bpp，按 4 字节对齐
    body += b"\x00" * (mask_stride * size)
    return header + bytes(body)


def png_preview(size: int = 256) -> bytes:
    """只为肉眼检查图标画得对不对，不参与 ICO。"""
    import zlib

    rows = render(size, ss=6)
    raw = bytearray()
    for row in rows:
        raw.append(0)                                    # filter type 0
        for b, g, r, a in row:
            raw += bytes((r, g, b, a))

    def chunk(tag: bytes, data: bytes) -> bytes:
        return (struct.pack(">I", len(data)) + tag + data
                + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF))

    ihdr = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr)
            + chunk(b"IDAT", zlib.compress(bytes(raw), 9)) + chunk(b"IEND", b""))


def main() -> int:
    images = [(s, bmp_payload(render(s))) for s in SIZES]
    head = struct.pack("<HHH", 0, 1, len(images))
    offset = 6 + 16 * len(images)
    entries = b""
    for size, data in images:
        dim = 0 if size >= 256 else size
        entries += struct.pack("<BBBBHHII", dim, dim, 0, 0, 1, 32, len(data), offset)
        offset += len(data)
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_bytes(head + entries + b"".join(d for _, d in images))
    print(f"已生成 {OUT}  ({OUT.stat().st_size / 1024:.1f} KB, {len(images)} 档尺寸)")
    return 0


if __name__ == "__main__":
    rc = main()
    if "--png" in sys.argv:
        png = ROOT / "assets" / "app-preview.png"
        png.write_bytes(png_preview())
        print(f"预览图 {png}")
    sys.exit(rc)
