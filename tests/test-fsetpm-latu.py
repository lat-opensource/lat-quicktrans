#!/usr/bin/env python3
"""Run the shared emitter fixture, including FSETPM, LOCK and FNOP checks."""
from pathlib import Path
import runpy

runpy.run_path(str(Path(__file__).with_name("test-lats-zero-code.py")),
               run_name="__main__")
