#!/usr/bin/env python3
# Copyright 2026 Google LLC
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Compatibility entrypoint forwarding to harness/opensfi_cli.py verify.

Prefer invoking `./opensfi` directly for build, verify, boot, policy, and
footprint subcommands.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VENV_PY = ROOT / "upcic/.venv/bin/python"
CLI_SCRIPT = ROOT / "harness/opensfi_cli.py"


def main() -> int:
  py = str(VENV_PY) if VENV_PY.exists() else sys.executable
  args = sys.argv[1:]
  if any(a in {"-h", "--help"} for a in args):
    print(
        "Usage: harness/run_all.py [verify options...]\n\n"
        "Runs the verification suite (delegates to `./opensfi verify`).\n"
        "For full subcommands (list, build, verify, boot, policy, footprint), run:\n"
        "  ./opensfi -h\n"
    )
    os.execv(py, [py, str(CLI_SCRIPT), "verify", "-h"])
  os.execv(py, [py, str(CLI_SCRIPT), "verify", *args])
  return 0


if __name__ == "__main__":
  sys.exit(main())
