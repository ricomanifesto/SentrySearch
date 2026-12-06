#!/usr/bin/env python3
"""Deterministically generate the 1280x640 editorial social preview PNG."""

from __future__ import annotations

import math
import random
from pathlib import Path
from typing import Final

from PIL import Image, ImageDraw, ImageFont

REPO_ROOT: Final[Path] = Path(__file__).resolve().parents[1]
DEFAULT_OUTPUT: Final[Path] = REPO_ROOT / "frontend" / "public" / "social-preview.png"

WIDTH: Final[int] = 1280
HEIGHT: Final[int] = 640
SCALE: Final[int] = 2
SEED: Final[int] = 20261206

BG_COLOR: Final[tuple[int, int, int]] = (250, 250, 250)  # #FAFAFA
OUTER_BORDER_COLOR: Final[tuple[int, int, int]] = (228, 228, 231)  # #E4E4E7
KICKER_COLOR: Final[tuple[int, int, int]] = (29, 78, 216)  # #1D4ED8
ACCENT_RULE_COLOR: Final[tuple[int, int, int]] = (37, 99, 235)  # #2563EB
HEADLINE_COLOR: Final[tuple[int, int, int]] = (24, 24, 27)  # #18181B
BODY_COLOR: Final[tuple[int, int, int]] = (82, 82, 91)  # #52525B
RULE_MUTED_COLOR: Final[tuple[int, int, int]] = (212, 212, 216)  # #D4D4D8
PLATE_MATTE_COLOR: Final[tuple[int, int, int]] = (228, 228, 231)  # #E4E4E7

PLATE_X0: Final[int] = 804
PLATE_Y0: Final[int] = 64
PLATE_X1: Final[int] = 1216
PLATE_Y1: Final[int] = 576
PLATE_W: Final[int] = PLATE_X1 - PLATE_X0
PLATE_H: Final[int] = PLATE_Y1 - PLATE_Y0

GRADIENT_STOPS: Final[tuple[tuple[float, tuple[int, int, int]], ...]] = (
    (0.00, (26, 43, 74)),  # #1A2B4A
    (0.25, (71, 98, 133)),  # #476285
    (0.50, (178, 180, 175)),  # #B2B4AF
    (0.75, (204, 163, 113)),  # #CCA371
    (1.00, (169, 115, 63)),  # #A9733F
)

FONT_CANDIDATES: Final[dict[str, tuple[tuple[str, int], ...]]] = {
    "bold": (
        ("/System/Library/Fonts/HelveticaNeue.ttc", 1),
        ("/System/Library/Fonts/Supplemental/Arial Bold.ttf", 0),
        ("/System/Library/Fonts/SFNS.ttf", 0),
        ("/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf", 0),
        ("/usr/share/fonts/TTF/DejaVuSans-Bold.ttf", 0),
    ),
    "medium": (
        ("/System/Library/Fonts/HelveticaNeue.ttc", 10),
        ("/System/Library/Fonts/HelveticaNeue.ttc", 0),
        ("/System/Library/Fonts/SFNS.ttf", 0),
        ("/System/Library/Fonts/Supplemental/Arial.ttf", 0),
        ("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", 0),
        ("/usr/share/fonts/TTF/DejaVuSans.ttf", 0),
    ),
    "regular": (
        ("/System/Library/Fonts/HelveticaNeue.ttc", 0),
        ("/System/Library/Fonts/SFNS.ttf", 0),
        ("/System/Library/Fonts/Supplemental/Arial.ttf", 0),
        ("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", 0),
        ("/usr/share/fonts/TTF/DejaVuSans.ttf", 0),
    ),
}


def s(value: float) -> int:
    """Scale a 1x coordinate or dimension to the supersampled canvas."""
    return round(value * SCALE)


def clamp_byte(value: float) -> int:
    if value <= 0.0:
        return 0
    if value >= 255.0:
        return 255
    return int(round(value))


def smoothstep(edge0: float, edge1: float, x: float) -> float:
    if edge1 == edge0:
        return 0.0 if x < edge0 else 1.0
    t = max(0.0, min(1.0, (x - edge0) / (edge1 - edge0)))
    return t * t * (3.0 - 2.0 * t)


def load_font(weight: str, size_1x: int) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    pixel_size = s(size_1x)
    for path_str, index in FONT_CANDIDATES[weight]:
        font_path = Path(path_str)
        if font_path.is_file():
            try:
                return ImageFont.truetype(str(font_path), pixel_size, index=index)
            except OSError:
                continue
    return ImageFont.load_default(size=pixel_size)


def draw_tracked_text(
    draw: ImageDraw.ImageDraw,
    origin: tuple[int, int],
    text: str,
    font: ImageFont.FreeTypeFont | ImageFont.ImageFont,
    fill: tuple[int, int, int],
    tracking_px: float,
) -> None:
    cursor_x = float(origin[0])
    y = origin[1]
    for char in text:
        draw.text((round(cursor_x), y), char, font=font, fill=fill)
        cursor_x += font.getlength(char) + tracking_px


def sample_gradient(t: float) -> tuple[float, float, float]:
    clamped = max(0.0, min(1.0, t))
    for idx in range(len(GRADIENT_STOPS) - 1):
        t0, c0 = GRADIENT_STOPS[idx]
        t1, c1 = GRADIENT_STOPS[idx + 1]
        if clamped <= t1:
            local = (clamped - t0) / (t1 - t0)
            return (
                c0[0] + (c1[0] - c0[0]) * local,
                c0[1] + (c1[1] - c0[1]) * local,
                c0[2] + (c1[2] - c0[2]) * local,
            )
    last = GRADIENT_STOPS[-1][1]
    return (float(last[0]), float(last[1]), float(last[2]))


def build_mezzotint_noise_field(width: int, height: int, seed: int) -> bytes:
    """Create a deterministic organic 4px-scale mezzotint field normalized to 0..255."""
    rng = random.Random(seed)

    # Primary organic stipple grid (~4px at 1x, ~8px at 2x)
    coarse_w = max(8, math.ceil(width / (4 * SCALE)))
    coarse_h = max(8, math.ceil(height / (4 * SCALE)))
    coarse_values = bytes(
        clamp_byte(128.0 + rng.gauss(0.0, 44.0)) for _ in range(coarse_w * coarse_h)
    )
    coarse_img = Image.frombytes("L", (coarse_w, coarse_h), coarse_values).resize(
        (width, height),
        resample=Image.Resampling.BICUBIC,
    )

    # Secondary finer plate tooth (~2.5px at 1x, ~5px at 2x)
    fine_w = max(8, math.ceil(width / round(2.5 * SCALE)))
    fine_h = max(8, math.ceil(height / round(2.5 * SCALE)))
    fine_values = bytes(clamp_byte(128.0 + rng.gauss(0.0, 38.0)) for _ in range(fine_w * fine_h))
    fine_img = Image.frombytes("L", (fine_w, fine_h), fine_values).resize(
        (width, height),
        resample=Image.Resampling.BILINEAR,
    )

    return Image.blend(coarse_img, fine_img, alpha=0.34).tobytes()


def render_specimen_plate() -> Image.Image:
    """Render the slate-cobalt to warm-limestone mezzotint specimen plate at 2x."""
    width = s(PLATE_W)
    height = s(PLATE_H)
    noise = build_mezzotint_noise_field(width, height, SEED)

    # Precompute horizontal edge feathering
    edge_px = float(s(14))
    u_weights = [
        0.38
        + 0.62
        * min(
            smoothstep(0.0, edge_px, float(x)),
            smoothstep(0.0, edge_px, float(width - 1 - x)),
        )
        for x in range(width)
    ]

    # Max lightness shift (~11.5% of 255 -> ~29.3) in the midtone band
    max_shift = 29.5
    rgb = bytearray(width * height * 3)

    for y in range(height):
        v = y / max(1, height - 1)
        base_r, base_g, base_b = sample_gradient(v)

        # Strongest through midtones (20%-85%), smoothly feathered toward vertical edges
        midtone_env = 0.56 + 0.44 * smoothstep(0.0, 0.20, v) * (1.0 - smoothstep(0.85, 1.0, v))
        v_edge = 0.38 + 0.62 * min(
            smoothstep(0.0, edge_px, float(y)),
            smoothstep(0.0, edge_px, float(height - 1 - y)),
        )
        row_strength = max_shift * midtone_env * v_edge

        row_noise_offset = y * width
        row_rgb_offset = row_noise_offset * 3
        for x in range(width):
            grain = (noise[row_noise_offset + x] - 128.0) / 128.0
            delta = grain * row_strength * u_weights[x]
            pixel_offset = row_rgb_offset + x * 3
            rgb[pixel_offset] = clamp_byte(base_r + delta)
            rgb[pixel_offset + 1] = clamp_byte(base_g + delta * 0.98)
            rgb[pixel_offset + 2] = clamp_byte(base_b + delta * 0.95)

    plate = Image.frombytes("RGB", (width, height), bytes(rgb)).convert("RGBA")
    overlay = Image.new("RGBA", (width, height), (0, 0, 0, 0))
    draw = ImageDraw.Draw(overlay)

    draw_evidence_diagram(draw)
    return Image.alpha_composite(plate, overlay).convert("RGB")


def draw_evidence_diagram(draw: ImageDraw.ImageDraw) -> None:
    """Draw a minimal geometric linked-evidence profile schematic on the plate."""
    # Inner architectural inset frame (18px inset at 1x)
    inset = 18
    frame_box = (s(inset), s(inset), s(PLATE_W - inset), s(PLATE_H - inset))
    draw.rectangle(frame_box, outline=(255, 255, 255, 84), width=s(1.5))

    # Crisp corner registration ticks
    tick = 10
    tick_color = (255, 255, 255, 150)
    tick_w = s(1.5)
    for cx, dx in ((inset, 1), (PLATE_W - inset, -1)):
        for cy, dy in ((inset, 1), (PLATE_H - inset, -1)):
            draw.line([(s(cx), s(cy)), (s(cx + dx * tick), s(cy))], fill=tick_color, width=tick_w)
            draw.line([(s(cx), s(cy)), (s(cx), s(cy + dy * tick))], fill=tick_color, width=tick_w)

    # Local coordinates relative to plate origin (804, 64)
    # Horizontal content span x: 70..342 (global 874..1146), center cx = 206
    card_x0 = 70
    card_x1 = 342
    cx = 206

    # Three source-evidence bars in the upper slate-cobalt zone (global y: 148..262)
    bar_specs = (
        (84, 134, 82),
        (126, 156, 68),
        (168, 118, 96),
    )
    bar_h = 28
    for top_y, primary_len, secondary_len in bar_specs:
        # Subtle shadow line beneath each strip
        draw.rounded_rectangle(
            (s(card_x0 + 2), s(top_y + 3), s(card_x1 + 2), s(top_y + bar_h + 3)),
            radius=s(4),
            fill=(24, 24, 27, 36),
        )
        # Translucent evidence strip
        draw.rounded_rectangle(
            (s(card_x0), s(top_y), s(card_x1), s(top_y + bar_h)),
            radius=s(4),
            fill=(255, 255, 255, 28),
            outline=(255, 255, 255, 125),
            width=s(1.25),
        )
        # Source indicator node
        node_x = card_x0 + 16
        node_y = top_y + bar_h / 2
        draw.ellipse(
            (s(node_x - 4), s(node_y - 4), s(node_x + 4), s(node_y + 4)),
            fill=(255, 255, 255, 230),
        )
        # Primary and secondary evidence lines
        line_x = card_x0 + 32
        draw.rounded_rectangle(
            (s(line_x), s(top_y + 8), s(line_x + primary_len), s(top_y + 13)),
            radius=s(2),
            fill=(255, 255, 255, 215),
        )
        draw.rounded_rectangle(
            (s(line_x), s(top_y + 17), s(line_x + secondary_len), s(top_y + 21)),
            radius=s(1.5),
            fill=(255, 255, 255, 110),
        )
        # Right citation anchor dot
        anchor_x = card_x1 - 14
        draw.ellipse(
            (s(anchor_x - 3), s(node_y - 3), s(anchor_x + 3), s(node_y + 3)),
            outline=(255, 255, 255, 190),
            width=s(1.25),
        )

    # Orthogonal convergence lines feeding from source strips into verification card
    # Global y: 260..326 -> local y: 196..262
    rail_y = 228
    feed_xs = (120, cx, 292)
    shadow_stroke = (24, 24, 27, 46)
    line_stroke = (255, 255, 255, 224)
    stroke_w = s(1.5)

    for fx in feed_xs:
        draw.line(
            [(s(fx + 1), s(197)), (s(fx + 1), s(rail_y + 1))], fill=shadow_stroke, width=stroke_w
        )
        draw.line([(s(fx), s(196)), (s(fx), s(rail_y))], fill=line_stroke, width=stroke_w)

    draw.line(
        [(s(feed_xs[0]), s(rail_y + 1)), (s(feed_xs[-1]), s(rail_y + 1))],
        fill=shadow_stroke,
        width=stroke_w,
    )
    draw.line(
        [(s(feed_xs[0]), s(rail_y)), (s(feed_xs[-1]), s(rail_y))],
        fill=line_stroke,
        width=stroke_w,
    )
    draw.line([(s(cx + 1), s(rail_y)), (s(cx + 1), s(262))], fill=shadow_stroke, width=stroke_w)
    draw.line([(s(cx), s(rail_y)), (s(cx), s(262))], fill=line_stroke, width=stroke_w)

    # Merge node at rail center and card entry node
    for ny in (rail_y, 262):
        draw.ellipse(
            (s(cx - 4.5), s(ny - 4.5), s(cx + 4.5), s(ny + 4.5)),
            fill=(255, 255, 255, 238),
            outline=(24, 24, 27, 56),
            width=s(1),
        )

    # Structured verification card silhouette in the lower warm-limestone zone
    # Local y: 262..438 -> global y: 326..502 (keeps global y: 530..555 unobstructed)
    vc_y0 = 262
    vc_y1 = 438
    draw.rounded_rectangle(
        (s(card_x0 + 3), s(vc_y0 + 4), s(card_x1 + 3), s(vc_y1 + 4)),
        radius=s(6),
        fill=(24, 24, 27, 44),
    )
    draw.rounded_rectangle(
        (s(card_x0), s(vc_y0), s(card_x1), s(vc_y1)),
        radius=s(6),
        fill=(255, 255, 255, 44),
        outline=(255, 255, 255, 226),
        width=s(1.5),
    )

    # Verification card header: minimalist shield outline + title bars + status pill
    shield_cx = card_x0 + 24
    shield_top = vc_y0 + 18
    shield_points = [
        (s(shield_cx), s(shield_top)),
        (s(shield_cx + 10), s(shield_top + 4)),
        (s(shield_cx + 9), s(shield_top + 14)),
        (s(shield_cx), s(shield_top + 22)),
        (s(shield_cx - 9), s(shield_top + 14)),
        (s(shield_cx - 10), s(shield_top + 4)),
    ]
    draw.polygon(shield_points, fill=(255, 255, 255, 48), outline=(255, 255, 255, 235))
    draw.line(
        [
            (s(shield_cx - 4), s(shield_top + 11)),
            (s(shield_cx - 1), s(shield_top + 14)),
            (s(shield_cx + 5), s(shield_top + 8)),
        ],
        fill=(255, 255, 255, 235),
        width=s(1.5),
    )

    draw.rounded_rectangle(
        (s(card_x0 + 44), s(vc_y0 + 21), s(card_x0 + 168), s(vc_y0 + 28)),
        radius=s(2.5),
        fill=(255, 255, 255, 230),
    )
    draw.rounded_rectangle(
        (s(card_x0 + 44), s(vc_y0 + 33), s(card_x0 + 124), s(vc_y0 + 38)),
        radius=s(2),
        fill=(255, 255, 255, 138),
    )
    draw.rounded_rectangle(
        (s(card_x1 - 54), s(vc_y0 + 22), s(card_x1 - 16), s(vc_y0 + 36)),
        radius=s(7),
        fill=(255, 255, 255, 34),
        outline=(255, 255, 255, 195),
        width=s(1.25),
    )

    # Header rule
    divider_y = vc_y0 + 54
    draw.line(
        [(s(card_x0 + 16), s(divider_y)), (s(card_x1 - 16), s(divider_y))],
        fill=(255, 255, 255, 128),
        width=s(1),
    )

    # Two-column profile schematic inside verification card
    col_split_x = card_x0 + 138
    draw.line(
        [(s(col_split_x), s(divider_y + 14)), (s(col_split_x), s(vc_y1 - 18))],
        fill=(255, 255, 255, 96),
        width=s(1),
    )

    # Left column: structured evidence rows
    left_rows = (
        (divider_y + 18, 92, 68),
        (divider_y + 52, 84, 58),
        (divider_y + 86, 96, 62),
    )
    for row_y, top_len, sub_len in left_rows:
        draw.rectangle(
            (s(card_x0 + 18), s(row_y + 2), s(card_x0 + 24), s(row_y + 8)),
            fill=(255, 255, 255, 215),
        )
        draw.rounded_rectangle(
            (s(card_x0 + 32), s(row_y + 2), s(card_x0 + 32 + top_len), s(row_y + 7)),
            radius=s(2),
            fill=(255, 255, 255, 205),
        )
        draw.rounded_rectangle(
            (s(card_x0 + 32), s(row_y + 13), s(card_x0 + 32 + sub_len), s(row_y + 17)),
            radius=s(1.5),
            fill=(255, 255, 255, 118),
        )

    # Right column: proportional coverage bars + linked citation tiles
    right_x = col_split_x + 14
    track_w = card_x1 - 18 - right_x
    meter_specs = (
        (divider_y + 20, 0.84),
        (divider_y + 42, 0.68),
        (divider_y + 64, 0.92),
    )
    for meter_y, ratio in meter_specs:
        draw.rounded_rectangle(
            (s(right_x), s(meter_y), s(right_x + track_w), s(meter_y + 7)),
            radius=s(3),
            fill=(24, 24, 27, 38),
        )
        draw.rounded_rectangle(
            (s(right_x), s(meter_y), s(right_x + track_w * ratio), s(meter_y + 7)),
            radius=s(3),
            fill=(255, 255, 255, 232),
        )

    tile_y = divider_y + 88
    tile_w = 28
    tile_h = 18
    tile_gap = 8
    for idx in range(3):
        tx0 = right_x + idx * (tile_w + tile_gap)
        draw.rounded_rectangle(
            (s(tx0), s(tile_y), s(tx0 + tile_w), s(tile_y + tile_h)),
            radius=s(3),
            fill=(255, 255, 255, 42),
            outline=(255, 255, 255, 178),
            width=s(1.1),
        )
        draw.line(
            [(s(tx0 + 6), s(tile_y + 9)), (s(tx0 + tile_w - 6), s(tile_y + 9))],
            fill=(255, 255, 255, 200),
            width=s(1.25),
        )


def generate_social_preview(output_path: Path = DEFAULT_OUTPUT) -> Path:
    """Render and write the 1280x640 RGB social preview PNG."""
    canvas = Image.new("RGB", (s(WIDTH), s(HEIGHT)), BG_COLOR)
    draw = ImageDraw.Draw(canvas)

    # Subtle 1px outer border at 1x for crisp framing on light feeds
    draw.rectangle(
        (0, 0, s(WIDTH) - 1, s(HEIGHT) - 1),
        outline=OUTER_BORDER_COLOR,
        width=s(1),
    )

    # Left editorial typography column (x: 64..736)
    kicker_font = load_font("bold", 18)
    headline_font = load_font("bold", 54)
    body_font = load_font("regular", 25)
    domain_font = load_font("medium", 22)

    draw_tracked_text(
        draw,
        origin=(s(64), s(96)),
        text="SENTRYSEARCH",
        font=kicker_font,
        fill=KICKER_COLOR,
        tracking_px=s(3.2),
    )

    # Top brand accent rule (3px bar)
    draw.rectangle(
        (s(64), s(140), s(700), s(143)),
        fill=ACCENT_RULE_COLOR,
    )

    # Headline (2 lines, tight 1.12 leading)
    headline_leading = round(54 * 1.12)
    draw.text((s(64), s(182)), "Source-Backed", font=headline_font, fill=HEADLINE_COLOR)
    draw.text(
        (s(64), s(182 + headline_leading)),
        "Threat Profiles",
        font=headline_font,
        fill=HEADLINE_COLOR,
    )

    # Description (2 lines, 1.42 leading)
    body_leading = round(25 * 1.42)
    draw.text(
        (s(64), s(338)),
        "Structured research on malware, attack tools,",
        font=body_font,
        fill=BODY_COLOR,
    )
    draw.text(
        (s(64), s(338 + body_leading)),
        "and exposed technologies with linked evidence.",
        font=body_font,
        fill=BODY_COLOR,
    )

    # Bottom rule (2px rule with 72px leading dark segment)
    draw.rectangle((s(64), s(504), s(620), s(506)), fill=RULE_MUTED_COLOR)
    draw.rectangle((s(64), s(504), s(136), s(506)), fill=HEADLINE_COLOR)

    # Canonical domain
    draw.text(
        (s(64), s(528)),
        "sentrysearch.ricomanifesto.com",
        font=domain_font,
        fill=HEADLINE_COLOR,
    )

    # Right specimen plate matte/shadow block + textured gradient plate
    draw.rectangle(
        (s(PLATE_X0 + 12), s(PLATE_Y0 + 12), s(PLATE_X1 + 12), s(PLATE_Y1 + 12)),
        fill=PLATE_MATTE_COLOR,
    )
    plate = render_specimen_plate()
    canvas.paste(plate, (s(PLATE_X0), s(PLATE_Y0)))

    output = canvas.resize((WIDTH, HEIGHT), resample=Image.Resampling.LANCZOS)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output.save(output_path, format="PNG", optimize=True, compress_level=9)
    return output_path


def main() -> int:
    output_path = generate_social_preview()
    size_bytes = output_path.stat().st_size
    print(
        f"Generated {output_path.relative_to(REPO_ROOT)} ({WIDTH}x{HEIGHT}, {size_bytes:,} bytes)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
