#!/usr/bin/env python3
"""Render every diagram of the documentation.

Each docs/diagrams/<name>.d2 is drawn with D2 into docs/images/diagrams/<name>.svg,
the file a page shows. The pictures are committed, so the site builds without D2.

    python3 site/diagrams/render.py            draw every diagram
    python3 site/diagrams/render.py <name>...  draw the ones named
    python3 site/diagrams/render.py --check    draw nothing; fail when a picture
                                               is missing, out of date or has
                                               no source, or when D2 is not the
                                               version below

D2 draws the same picture from the same source at the same version, so the check
compares bytes. Continuous integration runs the check with the version below.
"""

import subprocess
import sys
import tempfile
from pathlib import Path

D2_VERSION = "v0.10.1"

ROOT = Path(__file__).resolve().parents[2]
SOURCES = ROOT / "docs" / "diagrams"
PICTURES = ROOT / "docs" / "images" / "diagrams"


def d2_version() -> str:
    try:
        return subprocess.run(
            ["d2", "--version"], capture_output=True, text=True, check=True
        ).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return ""


def draw(source: Path, picture: Path) -> None:
    result = subprocess.run(
        ["d2", "--omit-version", source.name, str(picture)],
        cwd=source.parent,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        raise SystemExit(f"{source.relative_to(ROOT)}:\n{result.stderr}")


def main(arguments: list[str]) -> int:
    check = "--check" in arguments
    names = [a for a in arguments if not a.startswith("--")]
    version = d2_version()
    if version != D2_VERSION:
        print(
            f"D2 {D2_VERSION} is needed, found {version or 'none'}: "
            "see docs/development/documentation-site.md#diagrams"
        )
        return 1
    sources = sorted(SOURCES.glob("*.d2"))
    if names:
        sources = [s for s in sources if s.stem in names]
    problems = []
    with tempfile.TemporaryDirectory() as scratch:
        for source in sources:
            picture = PICTURES / f"{source.stem}.svg"
            if check:
                drawn = Path(scratch) / picture.name
                draw(source, drawn)
                if not picture.exists():
                    problems.append(f"missing: {picture.relative_to(ROOT)}")
                elif picture.read_bytes() != drawn.read_bytes():
                    problems.append(f"out of date: {picture.relative_to(ROOT)}")
            else:
                PICTURES.mkdir(parents=True, exist_ok=True)
                draw(source, picture)
                print(f"drew {picture.relative_to(ROOT)}")
    if check and not names:
        stems = {s.stem for s in sources}
        for picture in sorted(PICTURES.glob("*.svg")):
            if picture.stem not in stems:
                problems.append(f"no source: {picture.relative_to(ROOT)}")
    if problems:
        print("\n".join(problems))
        print("Run: python3 site/diagrams/render.py")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
