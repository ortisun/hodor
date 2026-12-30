#!/usr/bin/env bash
# Only repeat downloads. Stack startup, migrations and plan execution run once.
set -euo pipefail

case "${1:-}" in
  images)
    # Never substitute a registry image for the artifact from this run.
    docker image inspect "${HODOR_IMAGE:?load the conformance image first}" >/dev/null
    set -- docker compose -f compose.yaml pull --policy missing
    ;;
  browser) set -- npx playwright install --with-deps chromium ;;
  *) echo "Usage: bash prepare.sh images|browser" >&2; exit 2 ;;
esac

for delay in 10 30 90; do
  if "$@"; then exit 0; fi
  echo "::warning::Dependency installation failed. Retrying in ${delay}s." >&2
  sleep "$delay"
done
exec "$@"
