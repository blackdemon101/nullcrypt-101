"""Generate NULLCRYPT 101 monochrome geometric icon (1024x1024 PNG + multi-size ICO)."""

from pathlib import Path
from PIL import Image, ImageDraw


def generate_icons(assets_dir: Path | str | None = None) -> tuple[Path, Path]:
    """Create assets/icon.png and assets/icon.ico with black bg and white '101'."""
    out_dir = Path(assets_dir) if assets_dir else Path(__file__).resolve().parent
    out_dir.mkdir(parents=True, exist_ok=True)

    size = 1024
    # Render at 2x supersampling then downsample with LANCZOS for crisp anti-aliased edges
    scale = 2
    w = size * scale
    img = Image.new("RGBA", (w, w), (0, 0, 0, 255))
    draw = ImageDraw.Draw(img)

    white = (255, 255, 255, 255)
    black = (0, 0, 0, 255)

    # Pure geometric layout: 15% vertical padding, outer '1's slightly clipped by canvas edge
    top = int(w * 0.16)
    bottom = int(w * 0.84)
    glyph_h = bottom - top
    stroke = int(w * 0.135)
    cut = int(stroke * 0.62)

    # Center '0': perfect thick geometric ring matching stem stroke weight
    cx = w // 2
    cy = w // 2
    outer_r = glyph_h // 2
    inner_r = outer_r - stroke
    draw.ellipse((cx - outer_r, cy - outer_r, cx + outer_r, cy + outer_r), fill=white)
    draw.ellipse((cx - inner_r, cy - inner_r, cx + inner_r, cy + inner_r), fill=black)

    # Left '1': solid vertical bar with top-right bevel cut, slightly clipped on left edge
    gap = int(w * 0.065)
    left_x2 = (cx - outer_r) - gap
    left_x1 = left_x2 - stroke
    # Slightly clip near canvas edge if desired (extend toward left edge or align tight)
    left_x1 = max(-int(stroke * 0.18), min(left_x1, int(w * 0.02)))
    left_x2 = left_x1 + stroke
    left_poly = [
        (left_x1, top),
        (left_x2 - cut, top),
        (left_x2, top + cut),
        (left_x2, bottom),
        (left_x1, bottom),
    ]
    draw.polygon(left_poly, fill=white)

    # Right '1': symmetric solid vertical bar with top-right bevel cut, slightly clipped on right edge
    right_x1 = (cx + outer_r) + gap
    right_x2 = right_x1 + stroke
    if right_x2 > w:
        right_x2 = w + int(stroke * 0.18)
        right_x1 = right_x2 - stroke
    else:
        right_x2 = max(right_x2, int(w * 0.98))
        right_x1 = right_x2 - stroke
    right_poly = [
        (right_x1, top),
        (right_x2 - cut, top),
        (right_x2, top + cut),
        (right_x2, bottom),
        (right_x1, bottom),
    ]
    draw.polygon(right_poly, fill=white)

    final_img = img.resize((size, size), Image.Resampling.LANCZOS)
    png_path = out_dir / "icon.png"
    ico_path = out_dir / "icon.ico"
    icns_path = out_dir / "icon.icns"

    final_img.save(png_path, format="PNG")
    final_img.save(
        ico_path,
        format="ICO",
        sizes=[(256, 256), (128, 128), (64, 64), (48, 48), (32, 32), (16, 16)],
    )
    final_img.save(icns_path, format="ICNS")
    return png_path, ico_path


if __name__ == "__main__":
    p, i = generate_icons()
    print(f"Generated: {p}, {i}")
