"""Original dark-glass banner and avatar generator for DiaTh."""

from __future__ import annotations

from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

FONT_REGULAR = Path("/usr/local/share/fonts/dejavu/DejaVuSans.ttf")
FONT_BOLD = Path("/usr/local/share/fonts/dejavu/DejaVuSans-Bold.ttf")


def _load_font(path: Path, size: int) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    if path.exists():
        return ImageFont.truetype(str(path), size=size)
    return ImageFont.load_default()


def _draw_gradient_bg(width: int, height: int, top: tuple[int, int, int], bottom: tuple[int, int, int]) -> Image.Image:
    base = Image.new("RGB", (width, height), top)
    draw = ImageDraw.Draw(base)
    for y in range(height):
        t = y / max(height - 1, 1)
        r = int(top[0] + (bottom[0] - top[0]) * t)
        g = int(top[1] + (bottom[1] - top[1]) * t)
        b = int(top[2] + (bottom[2] - top[2]) * t)
        draw.line([(0, y), (width, y)], fill=(r, g, b))
    return base


def _wrap_text(
    draw: ImageDraw.ImageDraw,
    text: str,
    font: ImageFont.FreeTypeFont | ImageFont.ImageFont,
    max_width: int,
) -> list[str]:
    words = text.split()
    lines: list[str] = []
    current = ""
    for word in words:
        candidate = f"{current} {word}".strip()
        if draw.textlength(candidate, font=font) <= max_width:
            current = candidate
        else:
            if current:
                lines.append(current)
            current = word
    if current:
        lines.append(current)
    return lines


def render_avatar_jpg(out_path: Path, brand_name: str = "DiaTh") -> Path:
    """Render a crisp 512x512 JPG profile photo for the bot."""
    size = 512
    img = _draw_gradient_bg(size, size, (12, 18, 30), (20, 34, 54)).convert("RGBA")

    glow = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    gdraw = ImageDraw.Draw(glow)
    gdraw.ellipse((66, 66, 446, 446), fill=(16, 185, 129, 36))
    gdraw.ellipse((116, 116, 396, 396), fill=(56, 189, 248, 28))
    img = Image.alpha_composite(img, glow)

    draw = ImageDraw.Draw(img)
    draw.ellipse((54, 54, 458, 458), outline=(34, 211, 153, 230), width=14)
    draw.ellipse((78, 78, 434, 434), fill=(15, 23, 38, 235), outline=(56, 189, 248, 120), width=4)

    monogram = "DT" if brand_name.lower().startswith("diath") else (brand_name[:2] or "DT").upper()
    font_mono = _load_font(FONT_BOLD, 168)
    bbox = draw.textbbox((0, 0), monogram, font=font_mono)
    tw, th = bbox[2] - bbox[0], bbox[3] - bbox[1]
    tx = (size - tw) / 2 - bbox[0]
    ty = (size - th) / 2 - bbox[1] - 16
    draw.text((tx, ty), monogram, fill=(240, 253, 249, 255), font=font_mono)

    font_tag = _load_font(FONT_BOLD, 34)
    sub = brand_name.upper()
    sb = draw.textbbox((0, 0), sub, font=font_tag)
    sw = sb[2] - sb[0]
    draw.text(((size - sw) / 2 - sb[0], 340), sub, fill=(52, 211, 153, 255), font=font_tag)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    img.convert("RGB").save(out_path, format="JPEG", quality=95)
    return out_path


def render_status_banner(
    out_path: Path,
    brand_name: str,
    connected: bool,
    active_connections: int = 0,
    locked: bool = False,
    price_stars: int = 15,
) -> Path:
    """Render and save a dark-glass status card PNG for /start."""
    width, height = 1000, 400
    img = _draw_gradient_bg(width, height, (11, 16, 27), (20, 29, 46)).convert("RGBA")

    if locked:
        accent = (245, 158, 11)
    elif connected:
        accent = (16, 185, 129)
    else:
        accent = (59, 130, 246)

    glow = Image.new("RGBA", (width, height), (0, 0, 0, 0))
    gdraw = ImageDraw.Draw(glow)
    gdraw.ellipse((-80, -90, 380, 370), fill=(*accent, 42))
    gdraw.ellipse((680, 120, 1100, 520), fill=(99, 102, 241, 34))
    img = Image.alpha_composite(img, glow)

    draw = ImageDraw.Draw(img)

    card_box = (42, 46, width - 42, height - 46)
    draw.rounded_rectangle(
        card_box,
        radius=30,
        fill=(19, 27, 42, 232),
        outline=(56, 72, 102, 190),
        width=2,
    )

    draw.rounded_rectangle((62, 76, 70, height - 76), radius=4, fill=(*accent, 255))

    cx, cy, r = 152, height // 2, 54
    draw.ellipse(
        (cx - r, cy - r, cx + r, cy + r),
        fill=(14, 21, 34, 255),
        outline=(*accent, 245),
        width=6,
    )
    monogram = "DT" if brand_name.lower().startswith("diath") else (brand_name[:2] or "DT").upper()
    font_logo = _load_font(FONT_BOLD, 40)
    lb = draw.textbbox((0, 0), monogram, font=font_logo)
    lw, lh = lb[2] - lb[0], lb[3] - lb[1]
    draw.text(
        (cx - lw / 2 - lb[0], cy - lh / 2 - lb[1]),
        monogram,
        fill=(241, 245, 249, 255),
        font=font_logo,
    )

    font_kicker = _load_font(FONT_BOLD, 14)
    font_title = _load_font(FONT_BOLD, 30)
    font_sub = _load_font(FONT_REGULAR, 17)
    font_pill = _load_font(FONT_BOLD, 17)

    text_x = 232
    kicker = f"{brand_name.upper()}  ·  BUSINESS GUARD"
    draw.text((text_x, 96), kicker, fill=(*accent, 255), font=font_kicker)

    if locked:
        title = "Доступ по подписке Stars"
        subtitle = (
            f"Активируйте {brand_name} за {price_stars} Telegram Stars, "
            "чтобы сохранять удаления, правки и одноразовые медиа."
        )
        pill_text = f"{price_stars} STARS"
        pill_fill = (217, 119, 6, 255)
        pill_outline = (251, 191, 36, 255)
    elif connected:
        title = "Защита диалогов активна"
        subtitle = (
            f"Активных подключений: {active_connections}. "
            "Удаления, правки и одноразовые медиа перехватываются."
        )
        pill_text = "ОНЛАЙН"
        pill_fill = (16, 163, 114, 255)
        pill_outline = (52, 211, 153, 255)
    else:
        title = "Бизнес-чат не подключён"
        subtitle = (
            "Привяжите бота в разделе «Автоматизация чатов», "
            "чтобы сохранять удалённые и одноразовые сообщения."
        )
        pill_text = "ОЖИДАНИЕ"
        pill_fill = (37, 99, 235, 255)
        pill_outline = (96, 165, 250, 255)

    draw.text((text_x, 128), title, fill=(248, 250, 252, 255), font=font_title)

    lines = _wrap_text(draw, subtitle, font_sub, max_width=470)
    sub_y = 182
    for line in lines[:3]:
        draw.text((text_x, sub_y), line, fill=(160, 174, 198, 255), font=font_sub)
        sub_y += 26

    pb = draw.textbbox((0, 0), pill_text, font=font_pill)
    pw, ph = pb[2] - pb[0], pb[3] - pb[1]
    pill_w = max(172, pw + 56)
    pill_h = 56
    pill_x2 = width - 74
    pill_x1 = pill_x2 - pill_w
    pill_y1 = (height - pill_h) // 2
    pill_y2 = pill_y1 + pill_h

    draw.rounded_rectangle(
        (pill_x1, pill_y1, pill_x2, pill_y2),
        radius=16,
        fill=pill_fill,
        outline=pill_outline,
        width=2,
    )
    draw.text(
        (pill_x1 + (pill_w - pw) / 2 - pb[0], pill_y1 + (pill_h - ph) / 2 - pb[1]),
        pill_text,
        fill=(255, 255, 255, 255),
        font=font_pill,
    )

    out_path.parent.mkdir(parents=True, exist_ok=True)
    img.convert("RGB").save(out_path, format="PNG")
    return out_path
