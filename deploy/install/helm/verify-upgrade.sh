#!/usr/bin/env bash
# Test exactly the signed registry artifacts. The publishing job also has
# the local chart archive, so compare its bytes with the downloaded chart.
set -euo pipefail
identity="https://github.com/${GITHUB_REPOSITORY:?}/.github/workflows/release.yml@refs/tags/v${VERSION:?}"
verify() {
  cosign verify "$1" --certificate-identity "$identity" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com > /dev/null
}

mkdir pulled
helm pull "${CHARTS:?}/hodor" --version "$VERSION" --destination pulled 2>&1 | tee pulled/chart.log
chart="pulled/hodor-$VERSION.tgz"
chart_digest="$(sed -n 's/^Digest: //p' pulled/chart.log)"
[[ "$chart_digest" =~ ^sha256:[0-9a-f]{64}$ ]]
verify "${CHARTS#oci://}/hodor@$chart_digest"
if [[ $# -eq 1 ]]; then cmp "$1" "$chart"; fi

index="$(docker buildx imagetools inspect "${IMAGE:?}:$VERSION" --format '{{json .Manifest}}' | jq -er .digest)"
verify "$IMAGE@$index"
# kind imports every manifest in the Docker archive. Pull just the runner's
# manifest from the verified index so other architectures are never missing.
case "$(uname -m)" in
  x86_64) arch=amd64 ;;
  aarch64|arm64) arch=arm64 ;;
  *) echo "Unsupported architecture" >&2; exit 1 ;;
esac
native="$(docker buildx imagetools inspect "$IMAGE@$index" --raw |
  jq -er --arg arch "$arch" '
    [.manifests[] | select(.platform.os == "linux" and .platform.architecture == $arch)]
    | if length == 1 then .[0].digest else error("expected one Linux manifest for " + $arch) end')"
[[ "$native" =~ ^sha256:[0-9a-f]{64}$ ]]
docker pull "$IMAGE@$native"
docker tag "$IMAGE@$native" "$IMAGE:$VERSION"
bash deploy/install/helm/test-upgrade.sh "$chart" "$IMAGE:$VERSION"
