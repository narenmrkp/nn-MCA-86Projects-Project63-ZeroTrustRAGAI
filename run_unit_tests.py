#!/usr/bin/env python3

import sys
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent

raise SystemExit(
    subprocess.call(
        [
            sys.executable,
            "-m",
            "pytest",
            str(ROOT / "tests/test_phase9_unit.py"),
            "-v",
            "--tb=short"
        ],
        cwd=str(ROOT)
    )
)
