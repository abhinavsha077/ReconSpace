"""Draw the ReconSpace app icon (glass tile with a sparkle) as PNG and ICO.

Run: python scripts/make_icon.py   (needs Pillow; output goes to build/)
"""
import math
import sys
from pathlib import Path

from PIL import Image, ImageDraw, ImageFilter

OUT = Path(__file__).resolve().parents[1] / "build"
S = 1024


def lerp(a, b, t):
    return tuple(int(a[i] + (b[i] - a[i]) * t) for i in range(len(a)))


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    # Diagonal gradient body.
    grad = Image.new("RGBA", (S, S))
    px = grad.load()
    top, bottom = (196, 240, 232, 255), (72, 150, 172, 255)
    for y in range(S):
        for x in range(S):
            t = min(1.0, max(0.0, (x * 0.35 + y * 0.65) / S))
            px[x, y] = lerp(top, bottom, t)
    mask = Image.new("L", (S, S), 0)
    m = 96
    ImageDraw.Draw(mask).rounded_rectangle((m, m, S - m, S - m), radius=210, fill=255)
    # Soft shadow under the tile.
    shadow = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    ImageDraw.Draw(shadow).rounded_rectangle((m + 10, m + 40, S - m - 10, S - m + 30), radius=210, fill=(8, 30, 38, 150))
    img = Image.alpha_composite(img, shadow.filter(ImageFilter.GaussianBlur(28)))
    img.paste(grad, (0, 0), mask)
    # Glass highlight on the upper half.
    hl = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    ImageDraw.Draw(hl).ellipse((m - 120, m - 420, S - m + 120, S * 0.52), fill=(255, 255, 255, 70))
    hl_mask = Image.new("L", (S, S), 0)
    hl_mask.paste(mask)
    img = Image.alpha_composite(img, Image.composite(hl, Image.new("RGBA", (S, S)), hl_mask))
    # Thin inner rim.
    ImageDraw.Draw(img).rounded_rectangle((m + 6, m + 6, S - m - 6, S - m - 6), radius=204, outline=(255, 255, 255, 110), width=6)
    # Four-point sparkle.
    cx, cy, r = S / 2, S / 2 + 10, 250
    pts = []
    for i in range(16):
        ang = math.pi / 2 - i * math.pi / 8
        rad = r if i % 4 == 0 else (r * 0.2 if i % 2 == 0 else r * 0.28)
        pts.append((cx + rad * math.cos(ang), cy - rad * math.sin(ang)))
    glow = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    ImageDraw.Draw(glow).polygon(pts, fill=(255, 255, 255, 200))
    img = Image.alpha_composite(img, glow.filter(ImageFilter.GaussianBlur(22)))
    ImageDraw.Draw(img).polygon(pts, fill=(255, 255, 255, 255))
    img.resize((512, 512), Image.LANCZOS).save(OUT / "icon.png")
    img.save(OUT / "icon.ico", sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)])
    print("wrote", OUT / "icon.png", OUT / "icon.ico")


if __name__ == "__main__":
    sys.exit(main())
