#!/usr/bin/env python3
"""Linux updater for Qualcomm Bluetooth chips that use HID DFU (e.g. HiBy W4 in BT mode).

    qcc_update.py check FILE.bin     validate a firmware file (no device needed)
    qcc_update.py list               show connected devices
    qcc_update.py info               show the firmware version on the device
    qcc_update.py flash FILE.bin     upgrade (asks for confirmation)
    qcc_update.py abort              clear an interrupted upgrade
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from qccdfu.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
