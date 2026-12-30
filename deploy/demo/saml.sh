#!/usr/bin/env bash
# Run from the repository root after the setup in docs/development/test-environments.md.
set -euo pipefail

echo "Check the fixed response corpus for both SAML roles."
cargo test --locked -p hodor-saml --test corpus

echo "Check signatures and encryption with the issuer fixtures."
if command -v xmlsec1 >/dev/null; then
  cargo test --locked -p hodor-saml --test issuer -- --include-ignored
else
  echo "Independent XML verification skipped. Install xmlsec1 1.3.14 for that check." >&2
  cargo test --locked -p hodor-saml --test issuer
fi

echo "Import Books metadata, exercise sign-in in both directions and check session revocation."
SAML_REVIEW_SECONDS=0 cargo test --locked -p hodor-server --test cross_tenant saml_ -- \
  --include-ignored --test-threads=2
