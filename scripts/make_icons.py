"""Generate the extension icons (simple shield on dark background) with Pillow.

    python scripts/make_icons.py
"""
from pathlib import Path

from PIL import Image, ImageDraw

OUT = Path(__file__).resolve().parents[1] / "extension" / "icons"
OUT.mkdir(parents=True, exist_ok=True)

for size in (16, 48, 128):
    scale = 4  # draw large, then downsample for smooth edges
    s = size * scale
    image = Image.new("RGBA", (s, s), (0, 0, 0, 0))
    draw = ImageDraw.Draw(image)
    draw.rounded_rectangle([0, 0, s - 1, s - 1], radius=s // 5, fill=(13, 17, 23, 255))
    m = s * 0.2
    shield = [(m, s * 0.22), (s / 2, m * 0.8), (s - m, s * 0.22), (s - m, s * 0.55),
              (s / 2, s - m * 0.7), (m, s * 0.55)]
    draw.polygon(shield, fill=(47, 129, 247, 255))
    inner = [(m + s * 0.07, s * 0.29), (s / 2, m * 0.8 + s * 0.06), (s - m - s * 0.07, s * 0.29),
             (s - m - s * 0.07, s * 0.52), (s / 2, s - m * 0.7 - s * 0.07), (m + s * 0.07, s * 0.52)]
    draw.polygon(inner, fill=(13, 17, 23, 255))
    draw.ellipse([s * 0.42, s * 0.38, s * 0.58, s * 0.54], fill=(47, 129, 247, 255))
    image.resize((size, size), Image.LANCZOS).save(OUT / f"icon{size}.png")
    print("wrote", OUT / f"icon{size}.png")
