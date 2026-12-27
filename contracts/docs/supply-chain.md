<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

**Parser fixture.** These lines are test inputs. Do not run them.

```sh
cosign verify-blob \
  --bundle SHA256SUMS.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/RS-Key/RS-Key/\.github/workflows/release-build\.yml@refs/tags/v.*$' \
  --certificate-github-workflow-ref refs/tags/<tag> \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-github-workflow-repository RS-Key/RS-Key \
  SHA256SUMS
gh attestation verify rs-key-<tag>-default.uf2 \
  --repo RS-Key/RS-Key \
  --signer-workflow RS-Key/RS-Key/.github/workflows/release-build.yml \
  --source-ref refs/tags/<tag>
rsk flash rs-key-<tag>-default.uf2    # the board in BOOTSEL
```
