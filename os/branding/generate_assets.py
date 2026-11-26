#!/usr/bin/env python3
"""Generate PHANTOM OS branding assets (dev-time; outputs are committed).

Run:  .venv\\Scripts\\python.exe os\\branding\\generate_assets.py
Outputs land inside os/phantom-config/common/ so live-build picks them up.
Palette: black/graphite surfaces, crimson primary accent, cyan secondary.
"""
from __future__ import annotations

import math
import struct
import wave
from pathlib import Path

from PIL import Image, ImageDraw, ImageFilter, ImageFont

ROOT = Path(__file__).resolve().parents[1] / "phantom-config" / "common"

BLACK = (8, 9, 12)
GRAPHITE = (22, 24, 29)
GRAPHITE_HI = (38, 41, 48)
CRIMSON = (200, 16, 46)
CYAN = (34, 211, 238)
TEXT = (226, 229, 235)
MUTED = (122, 128, 140)


def font(size: int, bold: bool = False) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    for name in ("consolab.ttf" if bold else "consola.ttf", "DejaVuSansMono-Bold.ttf" if bold else "DejaVuSansMono.ttf"):
        try:
            return ImageFont.truetype(name, size)
        except OSError:
            continue
    return ImageFont.load_default(size)


def out(rel: str) -> Path:
    # live-build only reads filesystem overlays from includes.chroot; bootloaders/ is a sibling dir.
    if rel.startswith("usr/"):
        rel = "includes.chroot/" + rel
    p = ROOT / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    return p


def hexagon(cx: float, cy: float, r: float, rot: float = 30.0) -> list[tuple[float, float]]:
    return [(cx + r * math.cos(math.radians(rot + 60 * i)), cy + r * math.sin(math.radians(rot + 60 * i))) for i in range(6)]


def backdrop(w: int, h: int) -> Image.Image:
    """Deep black vertical gradient + faint grid + crimson/cyan edge glows."""
    img = Image.new("RGB", (w, h), BLACK)
    px = img.load()
    for y in range(h):
        t = y / (h - 1)
        base = tuple(int(BLACK[i] + (GRAPHITE[i] - BLACK[i]) * t * 0.9) for i in range(3))
        for x in range(w):
            px[x, y] = base
    d = ImageDraw.Draw(img, "RGBA")
    step = max(48, w // 40)
    for x in range(0, w, step):
        d.line([(x, 0), (x, h)], fill=(255, 255, 255, 7))
    for y in range(0, h, step):
        d.line([(0, y), (w, y)], fill=(255, 255, 255, 7))
    glow = Image.new("RGBA", (w, h), (0, 0, 0, 0))
    gd = ImageDraw.Draw(glow)
    gd.ellipse([-w * 0.25, h * 0.55, w * 0.45, h * 1.35], fill=CRIMSON + (70,))
    gd.ellipse([w * 0.7, -h * 0.45, w * 1.3, h * 0.35], fill=CYAN + (38,))
    glow = glow.filter(ImageFilter.GaussianBlur(max(w, h) // 8))
    img = Image.alpha_composite(img.convert("RGBA"), glow)
    return img.convert("RGB")


def draw_mark(d: ImageDraw.ImageDraw, cx: float, cy: float, r: float, line: int) -> None:
    """PHANTOM mark: outer hexagon (crimson), inner offset hexagon (cyan), ghost-notch."""
    d.polygon(hexagon(cx, cy, r), outline=CRIMSON, width=line)
    d.polygon(hexagon(cx, cy, r * 0.58, rot=0), outline=CYAN, width=max(1, line // 2))
    d.line([(cx - r * 0.2, cy + r * 0.1), (cx, cy - r * 0.28), (cx + r * 0.2, cy + r * 0.1)], fill=TEXT, width=max(1, line // 2))


def wallpaper(w: int, h: int, name: str) -> None:
    img = backdrop(w, h)
    d = ImageDraw.Draw(img, "RGBA")
    r = h * 0.17
    cx, cy = w * 0.5, h * 0.44
    draw_mark(d, cx, cy, r, max(3, h // 220))
    f1 = font(max(24, h // 20), bold=True)
    f2 = font(max(12, h // 55))
    title = "P H A N T O M"
    tw = d.textlength(title, font=f1)
    d.text((cx - tw / 2, cy + r + h * 0.04), title, font=f1, fill=TEXT)
    sub = "AI-NATIVE SECURITY WORKSTATION"
    sw = d.textlength(sub, font=f2)
    d.text((cx - sw / 2, cy + r + h * 0.04 + h * 0.065), sub, font=f2, fill=CYAN)
    img.save(out(name), optimize=True)


def write_lf(path: Path, content: str) -> None:
    path.write_text(content, encoding="utf-8", newline="\n")


def grub_assets() -> None:
    base = "bootloaders/grub-pc/"
    backdrop(1920, 1080).save(out(base + "splash.png"), optimize=True)
    # selection 9-slice: crimson-tinted bar, cyan edge
    for suffix, box in (("c", None), ("w", "w"), ("e", "e")):
        im = Image.new("RGBA", (8, 36), (200, 16, 46, 70))
        d = ImageDraw.Draw(im)
        if suffix == "w":
            d.rectangle([0, 0, 1, 35], fill=CYAN + (255,))
        if suffix == "e":
            d.rectangle([6, 0, 7, 35], fill=(200, 16, 46, 255))
        im.save(out(f"{base}theme/select_{suffix}.png"))
    write_lf(
        out(base + "theme/theme.txt"),
        """# PHANTOM OS GRUB theme
desktop-image: "../splash.png"
title-text: ""
message-font: "Unifont Regular 16"
terminal-font: "Unifont Regular 16"
terminal-left: "0"
terminal-top: "0"
terminal-width: "100%"
terminal-height: "100%"
terminal-border: "0"

+ label {
    id = "__timeout__"
    top = 92%
    left = 0
    width = 100%
    align = "center"
    color = "#22D3EE"
    text = "Booting PHANTOM OS in %d s"
}

+ boot_menu {
    left = 28%
    top = 62%
    width = 44%
    height = 30%
    item_font = "Unifont Regular 16"
    item_color = "#7A808C"
    selected_item_color = "#E2E5EB"
    item_height = 36
    item_padding = 8
    item_spacing = 4
    selected_item_pixmap_style = "select_*.png"
    scrollbar = false
}
""",
    )


def plymouth_assets() -> None:
    base = "usr/share/plymouth/themes/phantom/"
    im = Image.new("RGBA", (512, 512), (0, 0, 0, 0))
    d = ImageDraw.Draw(im)
    draw_mark(d, 256, 256, 200, 8)
    im.save(out(base + "logo.png"))
    bar = Image.new("RGBA", (400, 4), CRIMSON + (255,))
    bar.save(out(base + "progress.png"))
    write_lf(
        out(base + "phantom.plymouth"),
        "[Plymouth Theme]\nName=PHANTOM\nDescription=PHANTOM OS boot splash\nModuleName=script\n\n"
        "[script]\nImageDir=/usr/share/plymouth/themes/phantom\nScriptFile=/usr/share/plymouth/themes/phantom/phantom.script\n",
    )
    write_lf(
        out(base + "phantom.script"),
        """Window.SetBackgroundTopColor(0.031, 0.035, 0.047);
Window.SetBackgroundBottomColor(0.086, 0.094, 0.114);
logo.image = Image("logo.png");
logo.sprite = Sprite(logo.image);
logo.sprite.SetX(Window.GetWidth() / 2 - logo.image.GetWidth() / 2);
logo.sprite.SetY(Window.GetHeight() / 2 - logo.image.GetHeight() / 2 - 40);
bar.image = Image("progress.png");
bar.sprite = Sprite();
bar.sprite.SetX(Window.GetWidth() / 2 - bar.image.GetWidth() / 2);
bar.sprite.SetY(Window.GetHeight() / 2 + logo.image.GetHeight() / 2);
fun progress_cb(duration, progress) {
    scaled = bar.image.Scale(Math.Max(1, bar.image.GetWidth() * progress), bar.image.GetHeight());
    bar.sprite.SetImage(scaled);
}
Plymouth.SetBootProgressFunction(progress_cb);
""",
    )


APP_ICONS = {
    "phantom": "PH",
    "phantom-dashboard": "DB",
    "phantom-command-center": "CC",
    "phantom-terminal": "TM",
    "phantom-tool-explorer": "TX",
    "phantom-network": "NI",
    "phantom-forensics": "FC",
    "phantom-reverse": "RE",
    "phantom-osint": "OS",
    "phantom-models": "LM",
    "phantom-settings": "ST",
    "phantom-lab": "LB",
}


def icons() -> None:
    theme = "usr/share/icons/Phantom/"
    write_lf(
        out(theme + "index.theme"),
        "[Icon Theme]\nName=Phantom\nComment=PHANTOM OS icon set\n"
        "Inherits=Flat-Remix-Blue-Dark,Flat-Remix-Blue,Adwaita,hicolor\nDirectories=scalable/apps\n\n"
        "[scalable/apps]\nSize=128\nMinSize=16\nMaxSize=512\nType=Scalable\nContext=Applications\n",
    )
    hexpts = " ".join(f"{x:.1f},{y:.1f}" for x, y in hexagon(64, 64, 56))
    inner = " ".join(f"{x:.1f},{y:.1f}" for x, y in hexagon(64, 64, 33, rot=0))
    for name, mono in APP_ICONS.items():
        svg = f"""<svg xmlns="http://www.w3.org/2000/svg" width="128" height="128" viewBox="0 0 128 128">
  <polygon points="{hexpts}" fill="#16181D" stroke="#C8102E" stroke-width="5" stroke-linejoin="round"/>
  <polygon points="{inner}" fill="none" stroke="#22D3EE" stroke-width="2" opacity="0.8"/>
  <text x="64" y="73" text-anchor="middle" font-family="DejaVu Sans Mono, monospace" font-weight="700" font-size="26" fill="#E2E5EB">{mono}</text>
</svg>
"""
        write_lf(out(f"{theme}scalable/apps/{name}.svg"), svg)


def sounds() -> None:
    """Short synthesized login chime + alert tone (16-bit mono WAV, no external assets)."""

    def tone(path: Path, notes: list[tuple[float, float]], vol: float = 0.35) -> None:
        sr = 44100
        frames = bytearray()
        for freq, dur in notes:
            n = int(sr * dur)
            for i in range(n):
                env = min(1.0, i / (sr * 0.01)) * max(0.0, 1.0 - i / n) ** 1.5
                s = math.sin(2 * math.pi * freq * i / sr) + 0.3 * math.sin(2 * math.pi * freq * 2 * i / sr)
                frames += struct.pack("<h", int(32767 * vol * env * s / 1.3))
        with wave.open(str(path), "wb") as wf:
            wf.setnchannels(1)
            wf.setsampwidth(2)
            wf.setframerate(sr)
            wf.writeframes(bytes(frames))

    base = "usr/share/sounds/phantom/"
    tone(out(base + "login.wav"), [(392.0, 0.12), (523.25, 0.12), (784.0, 0.34)])
    tone(out(base + "alert.wav"), [(660.0, 0.10), (440.0, 0.22)])
    tone(out(base + "estop.wav"), [(220.0, 0.25), (220.0, 0.25), (220.0, 0.35)], vol=0.5)


def main() -> None:
    wallpaper(3840, 2160, "usr/share/backgrounds/phantom/phantom-default.png")
    wallpaper(1920, 1080, "usr/share/backgrounds/phantom/phantom-1080p.png")
    wallpaper(1920, 1080, "usr/share/backgrounds/phantom/phantom-greeter.png")
    grub_assets()
    plymouth_assets()
    icons()
    sounds()
    print("assets written under", ROOT)


if __name__ == "__main__":
    main()
