<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

**Parser fixture.** These lines are test inputs. Do not run them.

```sh
rsk secure-boot load-key test-key.json &&
    rsk secure-boot status
rsk secure-boot harden && rsk secure-boot status
rsk secure-boot enable && rsk secure-boot status
rsk secure-boot status
rsk secure-boot lock && rsk secure-boot status
rsk otp burn --dry-run
rsk otp burn
rsk otp status
rsk secure-boot status
rsk otp rollback-require --dry-run
rsk otp rollback-require
```
