"""Fail a pull request that changes the product without changing its documentation.

Run by .github/workflows/documentation-updated.yml, which says what counts as the product and as the documentation,
and how a change that a reader cannot see is let through. Reads BASE_SHA, HEAD_SHA, HEAD_REF and LABELS from the
environment.
"""

import os
import subprocess
import sys

PRODUCT = ("crates/", "apps/", "migrations/", "frontend/", "deploy/")
DOCUMENTATION = ("docs/", "CHANGELOG.md")
LABEL = "documentation: unchanged"


def changed_files(base: str, head: str) -> list[str]:
    merge_base = subprocess.run(
        ["git", "merge-base", base, head], capture_output=True, text=True, check=True
    ).stdout.strip()
    out = subprocess.run(
        ["git", "diff", "--name-only", merge_base, head], capture_output=True, text=True, check=True
    ).stdout
    return [line for line in out.splitlines() if line]


def main() -> int:
    labels = [label for label in os.environ.get("LABELS", "").split(",") if label]
    if os.environ.get("HEAD_REF", "").startswith("dependabot/"):
        print("A dependency update from Dependabot: nothing to check.")
        return 0
    files = changed_files(os.environ["BASE_SHA"], os.environ["HEAD_SHA"])
    product = [f for f in files if f.startswith(PRODUCT)]
    documentation = [f for f in files if f.startswith(DOCUMENTATION)]
    if not product:
        print("The pull request does not change the product.")
        return 0
    if documentation:
        print(f"The product changes in {len(product)} files and the documentation in {len(documentation)}:")
        for name in documentation:
            print(f"  {name}")
        return 0
    if LABEL in labels:
        print(f'The product changes and the documentation does not; the label "{LABEL}" says a reader sees no change.')
        return 0
    print(f"The product changes in {len(product)} files and no page under docs/ changes, nor the changelog.")
    print("Every change of a specification and every feature updates the documentation first:")
    print("see docs/development/conventions.md, section 1, and the skill .claude/skills/hodor-documentation.")
    print(f'If a reader sees no change (a refactor, a test, a dependency), add the label "{LABEL}".')
    for name in product[:20]:
        print(f"  {name}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
