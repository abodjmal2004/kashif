"""Generate Kashif brand assets (PNGs + banner) from the SVG sources.

Usage:  python assets/brand/build_brand.py
Requires: cairosvg, pillow
"""

from __future__ import annotations

import contextlib
from pathlib import Path

import cairosvg
from PIL import Image, ImageDraw, ImageFilter, ImageFont

ROOT = Path(__file__).parent
FONTS = Path("/tmp/fonts")

BG = (10, 16, 32)
CYAN = (34, 211, 238)
BLUE = (59, 130, 246)
AMBER = (245, 158, 11)
WHITE = (230, 237, 247)
MUTED = (148, 163, 184)


def font(name: str, size: int, weight: str | None = None) -> ImageFont.FreeTypeFont:
    ft = ImageFont.truetype(str(FONTS / name), size)
    if weight:
        with contextlib.suppress(Exception):
            ft.set_variation_by_name(weight)
    return ft


def rounded(path_in: Path, path_out: Path, size: int, radius_ratio: float = 116 / 512) -> None:
    image = Image.open(path_in).convert("RGBA")
    image = image.resize((size, size), Image.LANCZOS)
    mask = Image.new("L", (size, size), 0)
    ImageDraw.Draw(mask).rounded_rectangle([0, 0, size - 1, size - 1], radius=int(size * radius_ratio), fill=255)
    image.putalpha(mask)
    image.save(path_out)


def build_logos() -> None:
    svg = ROOT / "logo-mark.svg"
    square_512 = ROOT / "logo-512.png"
    cairosvg.svg2png(url=str(svg), write_to=str(square_512), output_width=512, output_height=512)
    rounded(square_512, ROOT / "logo-512-rounded.png", 512)
    rounded(square_512, ROOT / "logo-256.png", 256)
    rounded(square_512, ROOT / "logo-128.png", 128)
    rounded(square_512, ROOT / "favicon.png", 64)


def gradient_bg(width: int, height: int) -> Image.Image:
    base = Image.new("RGB", (width, height), BG)
    glow = Image.new("RGB", (width, height), (0, 0, 0))
    draw = ImageDraw.Draw(glow)
    draw.ellipse([width * 0.55, -height * 0.5, width * 1.25, height * 0.75], fill=(12, 74, 110))
    draw.ellipse([-width * 0.25, height * 0.45, width * 0.45, height * 1.4], fill=(20, 32, 90))
    glow = glow.filter(ImageFilter.GaussianBlur(140))
    base = Image.blend(base, glow, 0.55)

    grid = Image.new("RGBA", (width, height), (0, 0, 0, 0))
    gd = ImageDraw.Draw(grid)
    for x in range(0, width, 40):
        gd.line([(x, 0), (x, height)], fill=(255, 255, 255, 6))
    for y in range(0, height, 40):
        gd.line([(0, y), (width, y)], fill=(255, 255, 255, 6))
    base = Image.alpha_composite(base.convert("RGBA"), grid)
    return base.convert("RGB")


def build_banner() -> None:
    width, height = 1280, 640
    canvas = gradient_bg(width, height).convert("RGBA")
    draw = ImageDraw.Draw(canvas)

    mark = Image.open(ROOT / "logo-512-rounded.png").convert("RGBA").resize((230, 230), Image.LANCZOS)
    canvas.alpha_composite(mark, (96, 205))
    draw = ImageDraw.Draw(canvas)

    title_font = font("Inter.ttf", 104, "Bold")
    tag_font = font("Inter.ttf", 33, "Medium")
    small_font = font("Inter.ttf", 22, "Medium")

    draw.text((370, 222), "Kashif", font=title_font, fill=WHITE)
    draw.text((374, 360), "Find out which new CVEs can", font=tag_font, fill=MUTED)
    draw.text((374, 404), "actually hit you.", font=tag_font, fill=MUTED)

    # accent underline
    draw.rounded_rectangle([376, 336, 500, 341], radius=2, fill=CYAN)

    # chips
    chips = ["exploit-aware", "AI triage", "AGPL-3.0"]
    x = 376
    for chip in chips:
        bbox = draw.textbbox((0, 0), chip, font=small_font)
        w = bbox[2] - bbox[0] + 36
        draw.rounded_rectangle([x, 480, x + w, 526], radius=23, outline=(45, 60, 90), width=2, fill=(16, 26, 46))
        draw.text((x + 18, 492), chip, font=small_font, fill=(125, 211, 252))
        x += w + 14

    canvas.convert("RGB").save(ROOT / "banner.png", optimize=True)
    canvas.convert("RGB").save(ROOT / "social-preview.png", optimize=True)


if __name__ == "__main__":
    build_logos()
    build_banner()
    print("brand assets written to", ROOT)
