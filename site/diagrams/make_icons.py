#!/usr/bin/env python3
"""Write the icon tiles of the diagrams from site/diagrams/icons.json.

Each tile is a 64 by 64 square with rounded corners, filled with its category's
gradient, with one Lucide glyph (site/diagrams/lucide/) drawn in white in the
middle. The tiles are committed; run this after changing icons.json:

    python3 site/diagrams/make_icons.py

With --check it writes nothing and fails if a committed tile differs from what
it would write, which continuous integration runs.
"""

import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
LUCIDE = HERE / "lucide"
OUT = HERE / "icons"

TILE = """<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64" viewBox="0 0 64 64">
  <!-- {name}: the Lucide glyph "{glyph}" (ISC licence) on a tile of the category "{category}". Written by make_icons.py. -->
  <defs>
    <linearGradient id="g" x1="0" y1="1" x2="1" y2="0">
      <stop offset="0" stop-color="{start}"/>
      <stop offset="1" stop-color="{end}"/>
    </linearGradient>
  </defs>
  <rect width="64" height="64" rx="8" fill="url(#g)"/>
  <g transform="translate(14 14) scale(1.5)" fill="none" stroke="#ffffff" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round">
{body}
  </g>
</svg>
"""


def glyph_body(glyph: str) -> str:
    """The drawing elements of a Lucide glyph, without its svg element."""
    text = (LUCIDE / f"{glyph}.svg").read_text()
    found = re.search(r"<svg[^>]*>(.*)</svg>", text, re.S)
    if found is None:
        raise ValueError(f"{glyph}.svg has no svg element")
    inner = found.group(1)
    lines = [line.strip() for line in inner.strip().splitlines() if line.strip()]
    return "\n".join(f"    {line}" for line in lines)


def tiles() -> dict[str, str]:
    spec = json.loads((HERE / "icons.json").read_text())
    out = {}
    for name, icon in spec["icons"].items():
        category = spec["categories"][icon["category"]]
        out[name] = TILE.format(
            name=name,
            glyph=icon["glyph"],
            category=icon["category"],
            start=category["from"],
            end=category["to"],
            body=glyph_body(icon["glyph"]),
        )
    return out


def main() -> int:
    check = "--check" in sys.argv[1:]
    wanted = tiles()
    stale = []
    for name, svg in wanted.items():
        path = OUT / f"{name}.svg"
        if check:
            if not path.exists() or path.read_text() != svg:
                stale.append(path.name)
        else:
            OUT.mkdir(exist_ok=True)
            path.write_text(svg)
    extra = sorted(p.name for p in OUT.glob("*.svg") if p.stem not in wanted)
    if check and (stale or extra):
        for name in stale:
            print(f"out of date: site/diagrams/icons/{name}")
        for name in extra:
            print(f"not in icons.json: site/diagrams/icons/{name}")
        print("Run: python3 site/diagrams/make_icons.py")
        return 1
    if not check:
        for name in extra:
            (OUT / name).unlink()
        print(f"{len(wanted)} icons written to {OUT.relative_to(HERE.parent.parent)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
