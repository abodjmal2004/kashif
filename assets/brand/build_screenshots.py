"""Capture real `kashif` CLI output as SVG terminal screenshots.

Requires a prepared KASHIF_HOME (see the demo setup in the README/CI notes).

Usage: KASHIF_HOME=~/.kashif-demo python assets/brand/build_screenshots.py
"""

from __future__ import annotations

from contextlib import nullcontext
from pathlib import Path

from rich.console import Console
from typer.testing import CliRunner

import kashif.cli as cli

ROOT = Path(__file__).parent
OUT = ROOT.parent / "screenshots"
OUT.mkdir(exist_ok=True)

SCREENSHOTS = [
    ("feed-ls", ["feed", "ls", "--tier", "1", "-n", "8"], "kashif feed ls --tier 1", 104),
    ("assets", ["assets", "ls"], "kashif assets ls", 96),
    ("match-ls", ["match", "ls"], "kashif match ls", 88),
    ("posture", ["assets", "posture", "1"], "kashif assets posture 1", 92),
]

# Rich exports with "Fira Code" which most viewers do not have; swap in a stack
# that every desktop already ships so box-drawing glyphs render correctly.
PORTABLE_FONT = '"DejaVu Sans Mono", Menlo, Monaco, Consolas, "Liberation Mono", monospace'


def main() -> None:
    runner = CliRunner()
    for name, args, title, width in SCREENSHOTS:
        console = Console(record=True, width=width, force_terminal=True, color_system="truecolor")
        # A recorded console would bake the spinner frame into the image.
        console.status = lambda *args, **kwargs: nullcontext()  # type: ignore[method-assign]
        cli.console = console
        runner.invoke(cli.app, args)
        path = OUT / f"{name}.svg"
        console.save_svg(str(path), title=title)
        svg = path.read_text(encoding="utf-8")
        svg = svg.replace("Fira Code, monospace", PORTABLE_FONT).replace('"Fira Code"', PORTABLE_FONT)
        path.write_text(svg, encoding="utf-8")
        print("wrote", path)


if __name__ == "__main__":
    main()
