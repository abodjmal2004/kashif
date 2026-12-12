"""Generate an animated terminal demo SVG (SMIL, loops forever).

Usage: python assets/brand/build_demo.py
"""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).parent
OUT = ROOT / "terminal-demo.svg"

W, H = 880, 340
PAD = 28
CH = 9.0  # JetBrains Mono advance at 15px
FS = 15
LINE = 30
TOP = 78
T = 16.0  # total loop seconds

BG = "#0D1117"
BAR = "#161B22"
BORDER = "#30363D"
TXT = "#E6EDF7"
DIM = "#8B949E"
GREEN = "#7EE787"
CYAN = "#22D3EE"
AMBER = "#F59E0B"
RED = "#F85149"


def typing(start: float, end: float, length: int, width: float) -> tuple[str, str]:
    """Build discrete values/keyTimes for a left-to-right reveal over one loop."""
    steps = length + 1
    values = []
    key_times = []
    for i in range(steps):
        frac = start + (end - start) * (i / length)
        values.append(f"{width * i:.1f}")
        key_times.append(f"{frac:.4f}")
    values.append(f"{width:.1f}")
    key_times.append("1")
    return ";".join(values), ";".join(key_times)


def fade_in(at: float, dur: float = 0.12) -> str:
    return (
        f'<animate attributeName="opacity" values="0;0;1;1" '
        f'keyTimes="0;{at:.4f};{min(at + dur, 0.999):.4f};1" dur="{T}s" '
        f'repeatCount="indefinite" calcMode="discrete"/>'
    )


def typed_line(idx: int, y: int, prompt: str, text: str, color: str, start: float, end: float) -> str:
    x0 = PAD
    x1 = PAD + len(prompt) * CH
    width = len(text) * CH
    values, key_times = typing(start, end, len(text), width)
    return f"""
    <g>
      <text x="{x0}" y="{y}" fill="{GREEN}" font-size="{FS}">{prompt}</text>
      <text x="{x1:.1f}" y="{y}" fill="{color}" font-size="{FS}" clip-path="url(#c{idx})">{text}</text>
    </g>
    <defs>
      <clipPath id="c{idx}">
        <rect x="{x1:.1f}" y="{y - 18}" width="0" height="26">
          <animate attributeName="width" values="{values}" keyTimes="{key_times}" dur="{T}s"
                   repeatCount="indefinite" calcMode="discrete"/>
        </rect>
      </clipPath>
    </defs>"""


def static_line(y: int, text: str, color: str, at: float) -> str:
    return (
        f'<text x="{PAD + 2 * CH:.1f}" y="{y}" fill="{color}" font-size="{FS}" opacity="0">{text}{fade_in(at)}</text>'
    )


def build() -> str:
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}" '
        f"font-family=\"ui-monospace, SFMono-Regular, 'JetBrains Mono', Menlo, Consolas, monospace\">",
        "<defs>",
        '<linearGradient id="bg" x1="0" y1="0" x2="1" y2="1">',
        f'<stop offset="0" stop-color="{BG}"/><stop offset="1" stop-color="#0A0F1A"/>',
        "</linearGradient>",
        "</defs>",
        f'<rect width="{W}" height="{H}" rx="14" fill="url(#bg)" stroke="{BORDER}" stroke-width="1.5"/>',
        f'<path d="M0 14a14 14 0 0 1 14-14h{W - 28}a14 14 0 0 1 14 14v30H0z" fill="{BAR}"/>',
        '<circle cx="26" cy="22" r="6" fill="#FF5F57"/><circle cx="46" cy="22" r="6" fill="#FEBC2E"/>'
        '<circle cx="66" cy="22" r="6" fill="#28C840"/>',
        f'<text x="{W / 2}" y="27" fill="{DIM}" font-size="12" text-anchor="middle">kashif — ~/lab</text>',
    ]

    y = TOP
    parts.append(typed_line(1, y, "$ ", "kashif feed sync", TXT, 0.02, 0.07))
    y += LINE
    parts.append(static_line(y, "ok records=137 new=6 updated=131 epss=137 kev=8", DIM, 0.075))
    y += LINE + 8
    parts.append(typed_line(2, y, "$ ", "kashif assets scan --all", TXT, 0.14, 0.19))
    y += LINE
    parts.append(static_line(y, "#1 shop.example.com -> WordPress 6.4.2, firebox 3.1.10", DIM, 0.195))
    y += LINE + 8
    parts.append(typed_line(3, y, "$ ", "kashif match run", TXT, 0.26, 0.31))
    y += LINE
    parts.append(static_line(y, "CVE-2026-142640 -> asset #1 (0.90)", AMBER, 0.315))
    y += LINE - 6
    parts.append(
        f'<text x="{PAD + 2 * CH + 6:.1f}" y="{y}" fill="{DIM}" font-size="13" opacity="0">'
        f"firebox 3.1.10 inside affected range &lt;= 3.1.17{fade_in(0.33)}</text>"
    )
    y += LINE + 8
    parts.append(f'<text x="{PAD}" y="{y}" fill="{GREEN}" font-size="{FS}" opacity="0">$ {fade_in(0.4)}</text>')
    parts.append(
        f'<rect x="{PAD + 2 * CH:.1f}" y="{y - 13}" width="9" height="17" fill="{CYAN}">'
        f'<animate attributeName="opacity" values="1;1;0;0" keyTimes="0;0.5;0.51;1" dur="1.1s" '
        f'repeatCount="indefinite"/></rect>'
    )
    parts.append("</svg>")
    return "\n".join(parts)


if __name__ == "__main__":
    OUT.write_text(build(), encoding="utf-8")
    print("wrote", OUT)
