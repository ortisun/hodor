# Supply chain: what Hodor is built from, and how it is checked

Hodor is built from code that other people wrote: Rust crates, the npm packages of the pages and consoles, and the GitHub Actions that build and test it. Any of them could be changed by someone who should not change it, or carry a license Hodor cannot ship. This page says what is checked, by what, and when. It answers Threat-General-15 of [the threat model](threat-model.md).

Every check below runs in continuous integration on every pull request. A pull request is merged only when they pass.

## Rust crates

The workspace uses Rust 1.101.0. The server, external authorization and certificate issuer images start from a Bookworm builder pinned by digest. Each copies `rust-toolchain.toml` and installs its toolchain with rustup before building. A fresh build needs access to the Rust distribution as well as the crate registry. When changing the toolchain, check the minimum Rust version in the workspace manifest and build all three images.

| Check | Tool | Fails when |
|---|---|---|
| Known vulnerabilities | `cargo deny check` | A crate in `Cargo.lock` has an advisory of the RustSec database that is not answered in `deny.toml` |
| Licenses | `cargo deny check` | A crate's license is not in the allowed list of `deny.toml` |
| Where crates come from | `cargo deny check` | A crate comes from anywhere but crates.io |
| Unused crates | `cargo machete` | A crate is named in a `Cargo.toml` and never used |
| The exact versions | `--locked` on every build | `Cargo.lock` does not match the manifests |

## npm packages

Three applications are built with npm: the hosted pages (`frontend/auth-ui`), the admin console (`frontend/admin-console`) and the design system showcase (`frontend/design-system/showcase`). The OpenID conformance runner in `deploy/conformance` and the SAML interoperability tests in `deploy/test-environment/saml` also use npm. Both stay outside the shipped image.

| Check | Tool | Fails when |
|---|---|---|
| Known vulnerabilities | `npm audit --audit-level=high` | A package has an advisory of high or critical severity |
| Licenses | `.github/scripts/supply_chain.py licenses` | A package's license is not allowed, as the next section says |
| The exact versions | `npm ci` | `package-lock.json` does not match `package.json` |

The hosted pages override `htmlparser2` only under `@astryxdesign/cli` → `linkedom`. The CLI builds the checked-in theme. When updating it, try removing the override, regenerate the lockfile and check `npm audit`, `npm run theme-check` and the build. The frontends use TypeScript 6 while `typescript-eslint` requires a version below 6.1.

### Which licenses are allowed

A package is either **shipped** or a **tool**. Shipped packages end up in what Hodor gives people: the code of the pages and consoles, and the fonts they carry. Tools build, test and check that code, and never leave the machine they run on. `package-lock.json` marks tools as `dev`.

| Kind | Allowed licenses |
|---|---|
| Shipped | The licenses `deny.toml` allows for crates: MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause, ISC, 0BSD, Zlib, Unicode-3.0. Also OFL-1.1, the license of the bundled fonts, which allows them to be shipped with software |
| Tool | Everything allowed for shipped packages, and also MPL-2.0, BlueOak-1.0.0, MIT-0, CC0-1.0 and CC-BY-4.0. These apply to files Hodor never ships, so their conditions on distribution never come into play |

A package without a license, or one whose license is an expression the script cannot read, fails the check. Adding a license to either list is a change to this page and to the script, in the same pull request.

## GitHub Actions

An action is code that runs in continuous integration with access to the repository. A tag such as `v4` can be moved by whoever controls the action's repository, and every run after that runs the new code.

- **Every action is named by the commit it runs**, such as `actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0`. The comment says which release that commit is. A commit cannot be moved.
- **`.github/scripts/supply_chain.py actions` fails** when a workflow names an action by anything but a full commit, a local action (`./…`) excepted.
- **Dependabot keeps them current.** Once a week it proposes a pull request that moves an action to the commit of its newest release, with the comment changed to match. Its pull requests go through the same checks as any other.

## What a release publishes

From 0.3.0, pushing the tag of a release, such as `v0.8.0`, runs the workflow `.github/workflows/release.yml`. It publishes these, all on the GitHub container registry, readable by anyone:

| What | Where |
|---|---|
| The image, for `linux/amd64` and `linux/arm64` | `ghcr.io/ortisun/hodor:<version>`, such as `ghcr.io/ortisun/hodor:0.8.0` |
| From 0.4.0, the image of [`hodor-ext-authz`](../operations/hodor-ext-authz.md), for the same architectures | `ghcr.io/ortisun/hodor-ext-authz:<version>` |
| From 0.4.0, the image of [`hodor-cert-manager-issuer`](../operations/hodor-cert-manager-issuer.md), for the same architectures | `ghcr.io/ortisun/hodor-cert-manager-issuer:<version>` |
| The Helm chart, as an OCI artifact | `oci://ghcr.io/ortisun/charts/hodor`, version `<version>` |

How the image is made and published:

- **Each architecture is built on a machine of its own architecture.** The two builds are then joined under one tag, so `docker pull` takes the right one.
- **The image carries its software bill of materials and its provenance**, as attestations next to it in the registry. The bill of materials lists every package in the image. The provenance says which workflow built it, from which commit.
- **The image and the chart are signed by the workflow, with no key kept anywhere.** [Sigstore](https://www.sigstore.dev/)'s `cosign` signs with a certificate made for this one run, which names the workflow and the tag. The signature is recorded in Sigstore's public transparency log, so a signature made in secret cannot pass.
- **The workflow refuses to publish a tag that differs from the version of the chart and of the binaries**, as continuous integration already refuses a chart whose version differs from the binaries'.

To check what you pulled before you run it:

```bash
cosign verify ghcr.io/ortisun/hodor:0.8.0 \
  --certificate-identity-regexp '^https://github[.]com/ortisun/hodor/[.]github/workflows/release[.]yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

The chart is checked the same way, at `ghcr.io/ortisun/charts/hodor:0.8.0`, and from 0.4.0 the images of `hodor-ext-authz` and `hodor-cert-manager-issuer`, at `ghcr.io/ortisun/hodor-ext-authz:<version>` and `ghcr.io/ortisun/hodor-cert-manager-issuer:<version>`. The three images are built, joined and signed by the same jobs, each from its own Dockerfile.

A pull request that changes the workflow or a Dockerfile runs the same builds for both architectures, and publishes and signs nothing. For a pull request from this repository, if the workspace version already has a release tag, the workflow also verifies and tests the artifacts in the registry with read-only access. This allows an installation check to run again without moving a tag or publishing another build.

The installation check verifies the chart digest and the server image index against the release tag's signing identity. It selects the runner's Linux manifest from that verified index, pulls it by digest, and loads only that manifest into a disposable kind cluster. Loading the index itself can make kind request platforms absent from the runner. The test installs the chart, upgrades it and checks the server and worker rollouts.

## Not checked yet

| What | When |
|---|---|
| The base images of the Dockerfile, named by tag rather than by digest. Dependabot does not update them | When a base image changes under a tag and breaks a build, or before 1.0.0 |
| Versions before 0.3.0 | They were never published. Build them from their tag |
