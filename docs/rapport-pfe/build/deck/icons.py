"""Icon and texture assets for the general-public defence deck.

Everything is drawn here rather than sourced, so the palette is the report's
(navy 1F3355, crimson 8C1D2C, teal 0F766E) and the stroke weight is identical
on every icon. 1024px canvas, downsampled to 512 for crisp edges on a
projector.
"""
from __future__ import annotations

from pathlib import Path

from PIL import Image, ImageDraw

OUT = Path(__file__).resolve().parent / "assets"
OUT.mkdir(exist_ok=True)

S = 1024
INK = (31, 51, 85, 255)        # 1F3355, report cover navy
CRIMSON = (140, 29, 44, 255)   # 8C1D2C
TEAL = (15, 118, 110, 255)     # 0F766E
GREEN = (21, 128, 61, 255)     # 15803D
WHITE = (255, 255, 255, 255)


def canvas() -> Image.Image:
    return Image.new("RGBA", (S, S), (0, 0, 0, 0))


def stroke(d: ImageDraw.ImageDraw, pts, color, w: int) -> None:
    """Polyline with round caps and joins (PIL has no cap style)."""
    d.line(pts, fill=color, width=w, joint="curve")
    r = w // 2
    for p in (pts[0], pts[-1]):
        d.ellipse([p[0] - r, p[1] - r, p[0] + r, p[1] + r], fill=color)


def save(im: Image.Image, name: str) -> None:
    im.resize((512, 512), Image.LANCZOS).save(OUT / f"{name}.png")
    print(f"  {name}.png")


# ---------------------------------------------------------------- icons
def clipboard() -> Image.Image:
    im = canvas()
    d = ImageDraw.Draw(im)
    d.rounded_rectangle([256, 200, 768, 896], radius=56, outline=INK, width=44)
    d.rounded_rectangle([384, 128, 640, 248], radius=44, fill=INK)
    for y in (392, 536):
        stroke(d, [(352, y), (672, y)], INK, 36)
    stroke(d, [(352, 680), (560, 680)], INK, 36)
    return im


def checklist() -> Image.Image:
    im = canvas()
    d = ImageDraw.Draw(im)
    d.rounded_rectangle([256, 128, 768, 896], radius=56, outline=INK, width=44)
    for y in (352, 552, 752):
        stroke(d, [(324, y + 14), (366, y + 56), (438, y - 30)], INK, 40)
        stroke(d, [(512, y + 10), (700, y + 10)], INK, 34)
    return im


def seal() -> Image.Image:
    im = canvas()
    d = ImageDraw.Draw(im)
    d.rounded_rectangle([240, 120, 720, 820], radius=56, outline=INK, width=44)
    for y in (288, 408, 528):
        stroke(d, [(336, y), (624, y)], INK, 32)
    d.ellipse([548, 588, 892, 932], fill=WHITE)
    d.ellipse([580, 620, 860, 900], fill=CRIMSON)
    stroke(d, [(664, 760), (706, 802), (778, 718)], WHITE, 42)
    return im


def bars() -> Image.Image:
    im = canvas()
    d = ImageDraw.Draw(im)
    base = 848
    for x, h in ((276, 264), (446, 448), (616, 344), (786, 592)):
        d.rounded_rectangle([x, base - h, x + 112, base], radius=40, fill=INK)
    return im


def padlock() -> Image.Image:
    im = canvas()
    d = ImageDraw.Draw(im)
    d.arc([340, 168, 684, 512], 180, 360, fill=INK, width=44)
    stroke(d, [(340, 340), (340, 452)], INK, 44)
    stroke(d, [(684, 340), (684, 452)], INK, 44)
    d.rounded_rectangle([280, 436, 744, 856], radius=64, outline=INK, width=44)
    d.ellipse([476, 592, 548, 664], fill=INK)
    stroke(d, [(512, 650), (512, 726)], INK, 36)
    return im


def ledger() -> Image.Image:
    im = canvas()
    d = ImageDraw.Draw(im)
    d.rounded_rectangle([232, 152, 792, 872], radius=48, outline=INK, width=44)
    stroke(d, [(356, 196), (356, 828)], INK, 36)
    for y in (320, 460, 600):
        stroke(d, [(448, y), (700, y)], INK, 32)
    return im


def chip() -> Image.Image:
    im = canvas()
    d = ImageDraw.Draw(im)
    d.rounded_rectangle([288, 288, 736, 736], radius=64, outline=INK, width=44)
    d.rounded_rectangle([424, 424, 600, 600], radius=28, outline=INK, width=40)
    for v in (400, 512, 624):
        stroke(d, [(v, 288), (v, 176)], INK, 36)
        stroke(d, [(v, 736), (v, 848)], INK, 36)
        stroke(d, [(288, v), (176, v)], INK, 36)
        stroke(d, [(736, v), (848, v)], INK, 36)
    return im


def monitor() -> Image.Image:
    im = canvas()
    d = ImageDraw.Draw(im)
    d.rounded_rectangle([168, 208, 856, 688], radius=48, outline=INK, width=44)
    stroke(d, [(512, 688), (512, 796)], INK, 44)
    stroke(d, [(392, 820), (632, 820)], INK, 44)
    stroke(d, [(280, 336), (568, 336)], INK, 30)
    stroke(d, [(280, 440), (700, 440)], INK, 30)
    return im


def check_circle() -> Image.Image:
    im = canvas()
    d = ImageDraw.Draw(im)
    d.ellipse([112, 112, 912, 912], fill=GREEN)
    stroke(d, [(352, 520), (468, 636), (686, 396)], WHITE, 76)
    return im


# ---------------------------------------------------------------- texture
def dotgrid() -> Image.Image:
    """3000 cells, one of them crimson: 'which one first?' as a texture."""
    cols, rows, cell = 60, 50, 40
    w, h = cols * cell, rows * cell
    im = Image.new("RGBA", (w, h), (0, 0, 0, 0))
    d = ImageDraw.Draw(im)
    hx, hy = 34, 25  # highlighted cell
    for r in range(rows):
        for c in range(cols):
            if abs(c - hx) <= 1 and abs(r - hy) <= 1:
                continue  # leave a halo around the one that matters
            cx, cy = c * cell + cell / 2, r * cell + cell / 2
            d.ellipse([cx - 8, cy - 8, cx + 8, cy + 8], fill=(199, 208, 219, 255))
    cx, cy = hx * cell + cell / 2, hy * cell + cell / 2
    d.ellipse([cx - 16, cy - 16, cx + 16, cy + 16], fill=CRIMSON)
    d.ellipse([cx - 38, cy - 38, cx + 38, cy + 38], outline=CRIMSON, width=6)
    im.save(OUT / "dotgrid.png")
    print("  dotgrid.png")


if __name__ == "__main__":
    print("icons:")
    for fn in (clipboard, checklist, seal, bars, padlock, ledger, chip, monitor, check_circle):
        save(fn(), fn.__name__)
    dotgrid()
