"""Command line for the Qualcomm Bluetooth-chip updater (HiBy W4 BT and other QCC HID DFU devices)."""
import argparse
import sys
import time

from . import hidraw
from .trace import TracingTransport
from .upgrade_file import parse_upgrade_file, UpgradeFileError
from .upgrader import Upgrader, UpgradeError

NO_DEVICE_HELP = (
    "no Qualcomm DFU interface found.\n"
    "  For the HiBy W4: switch it to BT mode, set the power switch on the left side to the lower\n"
    "  (charging) position, and connect it by USB. It should appear as 'HiBy W4 BT' (0a12:4007).\n"
    "  If it is listed by lsusb but not here, check permissions on /dev/hidraw* (see 70-hiby.rules).")


FLASH_HINT = ("\n  The device keeps its old firmware until a new one is committed. Run 'qcc_update.py status':\n"
              "  if it reports a new image that is not committed, run flash again with the same file to\n"
              "  commit it; otherwise just run flash again.")


class RealEnv:
    def __init__(self):
        self.out = sys.stdout

    def find_devices(self):
        return hidraw.find_qcc_devices()

    def make_upgrader(self, dev, progress, log, trace=None):
        wrap = (lambda t: TracingTransport(t, trace)) if trace else None
        open_transport, present = hidraw.opener(dev.vid, dev.pid, wrap=wrap)
        return Upgrader(open_transport, present, progress=progress, log=log)

    def ask(self, prompt):
        return input(prompt)


def _say(env, msg=""):
    print(msg, file=env.out, flush=True)


def _pick_device(env):
    devs = env.find_devices()
    if not devs:
        raise SystemExit(_fail(env, NO_DEVICE_HELP))
    if len(devs) > 1:
        raise SystemExit(_fail(env, "more than one Qualcomm DFU device connected; unplug the others"))
    return devs[0]


def _fail(env, msg):
    _say(env, f"error: {msg}")
    return 1


def _describe(dev):
    return f"{dev.name} ({dev.vid:04x}:{dev.pid:04x}) on {dev.node}"


def _load(env, path):
    with open(path, "rb") as f:
        data = f.read()
    info = parse_upgrade_file(data)
    return data, info


def _file_summary(info):
    return (f"{info.magic} for {info.variant}, version {info.major}.{info.minor:02d}, "
            f"{len(info.partitions)} partitions, {info.size} bytes, signature {info.footer_len} bytes")


def _make(env, dev, args=None):
    start = time.monotonic()
    trace = getattr(args, "trace_file", None)

    def progress(pct):
        bar = "#" * (pct // 4)
        print(f"\r  [{bar:<25}] {pct:3d}%  {time.monotonic() - start:5.0f}s", end="", file=env.out,
              flush=True)
        if pct >= 100:
            print(file=env.out, flush=True)

    def log(msg):
        _say(env, f"  {msg}")

    if trace is not None:
        return env.make_upgrader(dev, progress, log, trace=trace)
    return env.make_upgrader(dev, progress, log)


def cmd_list(args, env):
    devs = env.find_devices()
    if not devs:
        _say(env, NO_DEVICE_HELP)
        return 1
    for d in devs:
        _say(env, f"{_describe(d)}  reports in/out/feature = "
                  f"{d.caps.input_len}/{d.caps.output_len}/{d.caps.feature_len} bytes")
    return 0


def cmd_check(args, env):
    try:
        _, info = _load(env, args.file)
    except (OSError, UpgradeFileError) as e:
        return _fail(env, str(e))
    _say(env, f"{args.file}: {_file_summary(info)}")
    return 0


def cmd_info(args, env):
    dev = _pick_device(env)
    major, minor, cfg = _make(env, dev, args).query_version()
    _say(env, f"{_describe(dev)}: firmware {major}.{minor:02d}, config version {cfg}")
    return 0


STATUS_TEXT = {
    0: "no upgrade pending (the running firmware is the committed one)",
    1: "image transferred, validation not finished (run 'abort', then flash again)",
    2: "image validated, waiting for the reboot step (run 'abort', then flash again)",
    3: "running a NEW image that is not committed yet; run 'flash' with the same file to commit it,\n"
       "         otherwise the chip may return to the old firmware on its next reboot",
}


def cmd_status(args, env):
    dev = _pick_device(env)
    resume = _make(env, dev, args).status()
    _say(env, f"{_describe(dev)}: resume point {resume}: {STATUS_TEXT.get(resume, 'unknown state')}")
    return 0


def cmd_abort(args, env):
    dev = _pick_device(env)
    _make(env, dev, args).abort()
    _say(env, f"{_describe(dev)}: upgrade state cleared")
    return 0


def cmd_flash(args, env):
    try:
        image, info = _load(env, args.file)
    except (OSError, UpgradeFileError) as e:
        return _fail(env, f"{args.file}: {e}")
    dev = _pick_device(env)
    up = _make(env, dev, args)
    major, minor, cfg = up.query_version()
    _say(env, f"device : {_describe(dev)}")
    _say(env, f"         running firmware {major}.{minor:02d} (config {cfg})")
    _say(env, f"file   : {args.file}")
    _say(env, f"         {_file_summary(info)}")
    if (info.major, info.minor) < (major, minor):
        _say(env, f"warning: this file ({info.major}.{info.minor:02d}) is older than the running firmware "
                  f"({major}.{minor:02d}). HiBy advises against downgrading; the chip decides whether it "
                  f"accepts it.")
    if up.status() == 3:
        # The device runs an image from an earlier, uncommitted upgrade; 'flash' would only commit
        # that image, so it must be this file's version.
        if (major, minor) != (info.major, info.minor):
            return _fail(env, f"the device is running an uncommitted {major}.{minor:02d} from an earlier "
                              f"upgrade, not this file's {info.major}.{info.minor:02d}. Run 'abort' first, "
                              f"then flash again")
        _say(env, "The device already runs this version from an interrupted upgrade; it will be committed.")
    _say(env, "The device checks the file's signature and variant itself and keeps the old firmware\n"
              "until the new one is committed. Keep the USB cable connected until this finishes.")
    if not args.yes:
        if env.ask("Type 'flash' to start: ").strip().lower() != "flash":
            _say(env, "cancelled, nothing was sent")
            return 1
    after = up.upgrade(image)
    if after is not None:
        if (after[0], after[1]) != (info.major, info.minor):
            return _fail(env, f"device reports firmware {after[0]}.{after[1]:02d} after the upgrade, "
                              f"expected {info.major}.{info.minor:02d}")
        _say(env, f"done: device committed the new firmware itself, now running "
                  f"{after[0]}.{after[1]:02d}")
        return 0
    try:
        major, minor, _ = up.query_version()
    except (OSError, UpgradeError) as e:
        _say(env, f"done: new firmware committed (could not read the version back: {e})")
        return 0
    if (major, minor) != (info.major, info.minor):
        return _fail(env, f"device reports firmware {major}.{minor:02d} after the upgrade, "
                          f"expected {info.major}.{info.minor:02d}")
    _say(env, f"done: new firmware committed, now running {major}.{minor:02d}")
    return 0


def main(argv=None, env=None):
    env = env or RealEnv()
    ap = argparse.ArgumentParser(prog="qcc_update.py", description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    traced = argparse.ArgumentParser(add_help=False)
    traced.add_argument("--trace", metavar="FILE", help="log every HID report to FILE")
    sub.add_parser("list", help="list connected Qualcomm DFU interfaces")
    c = sub.add_parser("check", help="validate an upgrade .bin file (no device needed)")
    c.add_argument("file")
    sub.add_parser("info", parents=[traced], help="show the firmware version on the device")
    f = sub.add_parser("flash", parents=[traced], help="upgrade the device with a .bin file")
    f.add_argument("file")
    f.add_argument("--yes", action="store_true", help="do not ask for confirmation")
    sub.add_parser("status", parents=[traced], help="read-only: show the device's upgrade state")
    sub.add_parser("abort", parents=[traced], help="clear an interrupted upgrade on the device")
    args = ap.parse_args(argv)
    handler = {"list": cmd_list, "check": cmd_check, "info": cmd_info,
               "flash": cmd_flash, "abort": cmd_abort, "status": cmd_status}[args.cmd]
    args.trace_file = None
    try:
        if getattr(args, "trace", None):
            try:
                args.trace_file = open(args.trace, "w")
            except OSError as e:
                return _fail(env, f"cannot open trace file {args.trace}: {e.strerror or e}")
        return handler(args, env)
    except SystemExit as e:
        return e.code
    except UpgradeError as e:
        return _fail(env, str(e))
    except PermissionError as e:
        return _fail(env, f"{e}. Run with sudo or install 70-hiby.rules.")
    except OSError as e:
        return _fail(env, f"device I/O failed: {e}" + (FLASH_HINT if args.cmd == "flash" else ""))
    except KeyboardInterrupt:
        _say(env, "\ninterrupted" + (FLASH_HINT if args.cmd == "flash" else ""))
        return 130
    finally:
        if args.trace_file:
            args.trace_file.close()
