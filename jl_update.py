#!/usr/bin/env python3
"""HiBy W4 USB DAC (JieLi AC792N) firmware updater for Linux. See README.md and jldfu/cli.py."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from jldfu.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
