#!/usr/bin/env python3
"""Генерирует docs/hero.png — обложку README Dekport Guard.

Запуск: python3 scripts/make-hero.py
Требуется Pillow и docs/logo-mark.png (рендерится из docs/logo-mark.svg).
"""
from __future__ import annotations

from pathlib import Path

from PIL import Image, ImageDraw, ImageFilter, ImageFont

W, H = 1600, 620
ROOT = Path(__file__).resolve().parent.parent
FONT_DIR = ROOT / "scripts" / "fonts"

NAVY_TOP = (8, 20, 33)
NAVY_BOTTOM = (16, 42, 66)
GREEN = (33, 178, 75)
WHITE = (244, 247, 250)
MUTED = (154, 176, 196)
CARD = (13, 32, 50)
BORDER = (32, 62, 90)


def onest(size: int, weight: str = "Regular") -> ImageFont.FreeTypeFont:
    """Фирменный Onest; при отсутствии файла скрипт падает с понятной ошибкой."""
    path = FONT_DIR / "Onest.ttf"
    if not path.exists():
        raise SystemExit(f"нет шрифта {path}; скачайте Onest (OFL) из google/fonts в scripts/fonts/")
    face = ImageFont.truetype(str(path), size)
    try:
        face.set_variation_by_name(weight)
    except Exception:
        pass
    return face


def font(_name: str, size: int) -> ImageFont.FreeTypeFont:
    return onest(size, "Regular")


def bold(size: int) -> ImageFont.FreeTypeFont:
    return onest(size, "Bold")


def mono(size: int) -> ImageFont.FreeTypeFont:
    path = FONT_DIR / "JetBrainsMono.ttf"
    if not path.exists():
        raise SystemExit(f"нет шрифта {path}; скачайте JetBrains Mono (OFL) в scripts/fonts/")
    return ImageFont.truetype(str(path), size)


def gradient() -> Image.Image:
    image = Image.new("RGB", (W, H), NAVY_TOP)
    draw = ImageDraw.Draw(image)
    for y in range(H):
        ratio = y / (H - 1)
        color = tuple(round(a + (b - a) * ratio) for a, b in zip(NAVY_TOP, NAVY_BOTTOM))
        draw.line([(0, y), (W, y)], fill=color)
    return image


def add_glow(image: Image.Image) -> Image.Image:
    glow = Image.new("RGB", (W, H), (0, 0, 0))
    draw = ImageDraw.Draw(glow)
    draw.ellipse([-260, -320, 700, 460], fill=(26, 60, 99))
    draw.ellipse([980, 240, 1900, 900], fill=(16, 48, 40))
    glow = glow.filter(ImageFilter.GaussianBlur(160))
    return Image.blend(image, Image.blend(image, glow, 0.55), 0.6)


def add_grid(image: Image.Image) -> None:
    overlay = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    draw = ImageDraw.Draw(overlay)
    for x in range(0, W, 80):
        draw.line([(x, 0), (x, H)], fill=(255, 255, 255, 6))
    for y in range(0, H, 80):
        draw.line([(0, y), (W, y)], fill=(255, 255, 255, 6))
    image.paste(Image.alpha_composite(image.convert("RGBA"), overlay).convert("RGB"), (0, 0))


def add_logo(image: Image.Image) -> None:
    mark = Image.open(ROOT / "docs" / "logo-mark.png").convert("RGBA")
    mark = mark.resize((168, 168), Image.LANCZOS)
    image.paste(mark, (84, 74), mark)


def rounded(draw: ImageDraw.ImageDraw, box, radius: int, fill, outline=None, width: int = 1) -> None:
    draw.rounded_rectangle(box, radius=radius, fill=fill, outline=outline, width=width)


def add_text(image: Image.Image) -> None:
    draw = ImageDraw.Draw(image)

    draw.text((84, 282), "DEKPORT", font=bold(26), fill=GREEN)
    draw.text((84, 314), "Guard", font=onest(96, "ExtraBold"), fill=WHITE)

    draw.text((88, 458), "Провайдер видит плейсхолдеры.", font=font("LiberationSans", 30), fill=MUTED)
    draw.text((88, 496), "Данные остаются у вас.", font=font("LiberationSans", 30), fill=WHITE)
    draw.line([(84, 566), (900, 566)], fill=(40, 70, 98), width=2)


def add_cards(image: Image.Image) -> None:
    draw = ImageDraw.Draw(image)
    left = (980, 96)
    size = (540, 176)

    rounded(draw, [left[0], left[1], left[0] + size[0], left[1] + size[1]], 20, CARD, BORDER, 2)
    draw.text((left[0] + 28, left[1] + 24), "что уходит провайдеру", font=font("LiberationSans", 20), fill=MUTED)
    mono_font = mono(24)
    draw.text((left[0] + 28, left[1] + 66), 'ИНН [[INN_8f3a1c9d]]', font=mono_font, fill=WHITE)
    draw.text((left[0] + 28, left[1] + 108), 'тел. [[PHONE_40ac1ca8]]', font=mono_font, fill=WHITE)
    draw.text((left[0] + 28, left[1] + 146), 'ключ [[APIKEY_702a6b83]]', font=mono_font, fill=GREEN)

    top = left[1] + size[1] + 28
    rounded(draw, [left[0], top, left[0] + size[0], top + 132], 20, CARD, BORDER, 2)
    draw.text((left[0] + 28, top + 22), "что видит агент и журнал", font=font("LiberationSans", 20), fill=MUTED)
    draw.text((left[0] + 28, top + 62), 'ИНН 7707083893', font=mono_font, fill=WHITE)
    draw.text((left[0] + 28, top + 100), 'тел. +7 999 123-45-67', font=mono_font, fill=WHITE)


def add_footer(image: Image.Image) -> None:
    draw = ImageDraw.Draw(image)
    draw.text((84, 578), "ОБРАТИМОЕ МАСКИРОВАНИЕ ПДН И СЕКРЕТОВ · DEEPSEEK HARNESS",
              font=bold(17), fill=(120, 148, 172))
    draw.text((W - 190, 576), "dekport.ru", font=font("LiberationSans", 19), fill=MUTED)


def main() -> None:
    image = gradient()
    image = add_glow(image)
    add_grid(image)
    add_cards(image)
    add_text(image)
    add_logo(image)
    add_footer(image)
    image.save(ROOT / "docs" / "hero.png", optimize=True)
    print("written docs/hero.png", image.size)


if __name__ == "__main__":
    main()
