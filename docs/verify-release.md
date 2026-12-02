# Verifying a release

Every release tag `vX.Y.Z` publishes, from GitHub-hosted CI with no secrets:

- `miner-agent-linux-amd64`, `sandbox-ops-helper-linux-amd64`,
  `sandbox-host-observe-linux-amd64`, `mscomputer_miner-*.whl`,
  `python-requirements.lock`
- `SHA256SUMS`, plus a Sigstore bundle per file (keyless, GitHub OIDC)
- SLSA build provenance attestation

The release workflow signs only a commit on `main` whose `ci` workflow passed.
It builds in a job with read-only permissions and no signing identity (every
Python build input, including `hatchling`, comes from the hashed lock); a
separate job in the protected `release` environment re-checks the built files'
digests and that the tag still names the built commit, then signs and
publishes exactly those files.

Verify a downloaded binary:

```bash
sha256sum -c SHA256SUMS --ignore-missing
gh attestation verify miner-agent-linux-amd64 --repo misscomputer/mscomputer-miner
cosign verify-blob miner-agent-linux-amd64 \
  --bundle miner-agent-linux-amd64.sigstore.json \
  --certificate-identity-regexp '^https://github.com/misscomputer/mscomputer-miner/.github/workflows/release.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

Rebuild it yourself (reproducible: Go 1.24.11, `-trimpath`, `CGO_ENABLED=0`,
`-buildvcs=false`) and compare digests:

```bash
git checkout vX.Y.Z
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOFLAGS=-mod=readonly \
  go build -trimpath -buildvcs=false -ldflags='-s -w -buildid=' -o miner-agent ./cmd/miner-agent
sha256sum miner-agent
```

`cosign` checks that the file was signed by this repository's release
workflow for a `v*` tag; `gh attestation verify` checks the build provenance.
To also pin the exact tag, use
`--certificate-identity https://github.com/misscomputer/mscomputer-miner/.github/workflows/release.yml@refs/tags/vX.Y.Z`
instead of the regular expression.

## The installer pin

`scripts/miner-install/install.sh` pins a release tag (`PINNED_REF`) and the
digest of every artifact it installs: the agent (`PINNED_AGENT_SHA256`), the
host observer (`PINNED_OBSERVER_SHA256`), the sandbox-ops helper
(`PINNED_OPS_HELPER_SHA256`), the Python axon wheel (`PINNED_WHEEL_SHA256`) and
the Python dependency lock (`PINNED_LOCK_SHA256`). It builds each from source at
that tag with the same recipe as the release workflow, reads the dependency
lock from the tagged source (not from the checkout it runs from), and refuses
any artifact whose digest differs. The recipe embeds no commit or VCS data, so
each pinned digest equals the release asset of the same name; the release
workflow fails if the tagged `install.sh` pins anything else. To check the
pins yourself, verify the release as above, then compare:

```bash
grep '^readonly PINNED_' scripts/miner-install/install.sh
cat SHA256SUMS
```

To install a newer release than the one your checkout pins, verify its
`SHA256SUMS` as above and run `install.sh install` with `MC_INSTALL_REF=vX.Y.Z`
and `MC_INSTALL_SHA256SUMS=<path to that verified SHA256SUMS>` (or name each
digest with `MC_INSTALL_AGENT_SHA256`, `MC_INSTALL_OBSERVER_SHA256`,
`MC_INSTALL_OPS_HELPER_SHA256`, `MC_INSTALL_WHEEL_SHA256` and
`MC_INSTALL_LOCK_SHA256`). A missing or different digest refuses the build.
