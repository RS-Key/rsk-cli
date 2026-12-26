# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors
"""Read the status JSON from an explicitly selected test environment."""

import json
import subprocess

result = subprocess.run(["rsk", "status", "--json"], check=True, capture_output=True, text=True)
print(sorted(json.loads(result.stdout)))
