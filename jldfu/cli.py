"""Updater for the JieLi USB DAC chip (AC792N) in the HiBy W4. Linux, no root needed with 70-hiby.rules.

  list                    show W4s in DAC mode and JieLi bootloaders
  check FILE.ufw          validate a firmware file and show what would be written (no device needed)
  enter-dfu               switch a W4 in DAC mode to update mode (asks first)
  info FILE.ufw           update mode only: start the loader in RAM, show flash chip and variant
  flash FILE.ufw          update mode only: write the firmware (asks first; --dry-run to only plan)

The chip's RAM loader is read from jl_firmware_upgrade_x86.dll, the only file needed from HiBy USB DFU
Tool 1.3.9. It is looked for in the default Wine install location, or pass --dll PATH.
"""
import argparse
import os
import sys
import time

from . import crypto, dacmode, device, flasher, loader, plan, ufw, usbfs
from .transport import CommandFailed, TransportError

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DLL_NAME = "jl_firmware_upgrade_x86.dll"
INIT_UFW = "JLdfuInit.ufw"
WINE_HIBY = "~/.wine/drive_c/Program Files (x86)/HiBy/HiBy USB DFU Tool"
BOOT_PRODUCT = "UBOOT1.00"
POWER_BUTTON_RESTART = ("Press and hold the power button for about 10 seconds to restart the W4 into the new firmware\n"
                        "  (unplugging is not enough: the battery keeps the chip running).")
EXPERIMENTAL_RESTART = ("Before flashing, press and hold the power button for about 10 seconds, then run\n"
                        "  enter-dfu again, so the flash starts from a clean bootloader instead of this loader.")
NOTHING_WRITTEN = ("Nothing was written to the W4's flash and its firmware is unchanged. To leave update mode,\n"
                   "  press and hold the power button for about 10 seconds.")
FLASH_INCOMPLETE = ("The flash is incomplete and the W4 stays in update mode. Run the same command again to\n"
                    "  finish the update, or use HiBy's tool. Don't restart the W4 until an update has completed.")
STILL_IN_UPDATE_MODE = ("The W4 stays in update mode. Run the same command again to finish the update\n"
                        "  (or use HiBy's tool). To leave update mode without updating, press and hold\n"
                        "  the power button for about 10 seconds.")


class CliError(Exception):
    pass


class RealEnv:
    def __init__(self):
        self.out = sys.stdout

    def read_file(self, path):
        with open(path, "rb") as f:
            return f.read()

    def exists(self, path):
        return os.path.exists(path)

    def dll_candidates(self):
        return [os.path.join(os.path.dirname(REPO), "JL", DLL_NAME),
                os.path.join(os.path.expanduser(WINE_HIBY), "JL", DLL_NAME)]

    def find_bootloaders(self):
        return usbfs.find_bootloaders()

    def open_bootloader(self, dev):
        return usbfs.open_bootloader(dev)

    def find_dacs(self):
        return dacmode.find_dacs()

    def open_dac(self, dev):
        return dacmode.open_dac(dev)

    def wait(self, find, timeout):
        return dacmode.wait_for(find, timeout)

    def ask(self, prompt):
        return input(prompt)


def _say(env, msg=""):
    print(msg, file=env.out, flush=True)


def _open_trace(path):
    return open(path, "w")


class Tracing:
    """Logs every SCSI command (raw and unscrambled CDB) to a file."""

    def __init__(self, inner, f):
        self.inner, self.f = inner, f

    def execute(self, cdb, data_out=None, data_in_len=0, timeout=None):
        try:
            p = crypto.unscramble_cdb(cdb).hex()
        except ValueError:
            p = ""
        n = len(data_out) if data_out is not None else data_in_len
        line = f"{time.time():.3f} {'out' if data_out is not None else 'in '} {n:6d} {bytes(cdb).hex()} {p}"
        try:
            r = self.inner.execute(cdb, data_out, data_in_len, timeout)
        except Exception as e:
            self.f.write(f"{line} -> {type(e).__name__}: {e}\n")
            self.f.flush()
            raise
        self.f.write(f"{line} -> ok {len(r)}\n")
        return r


# ---- inputs ----
def _dll_path(env, args):
    if getattr(args, "dll", None):
        return args.dll
    for p in env.dll_candidates():
        if env.exists(p):
            return p
    raise CliError(f"{DLL_NAME} was not found (looked in: {', '.join(env.dll_candidates())}).\n"
                   f"  It is the only file needed from HiBy USB DFU Tool 1.3.9: copy it anywhere and pass --dll PATH")


def _read(env, path):
    try:
        return env.read_file(path)
    except OSError as e:
        raise CliError(f"{path}: {e.strerror or e}") from None


def _firmware(env, path):
    try:
        return ufw.parse_ufw(_read(env, path))
    except ufw.UfwError as e:
        raise CliError(f"{path}: {e}") from None


def _loader(env, dll, chip):
    try:
        return loader.loader_for_chip(_read(env, dll), chip)
    except loader.LoaderError as e:
        raise CliError(f"{dll}: {e}") from None


def _summary(env, path, f, lay, ops):
    _say(env, f"file   : {path}")
    _say(env, f"         chip {f.chip}, variant {f.product_id}, flash image {len(f.image):#x} bytes")
    for r in f.resources:
        _say(env, f"         {r.name:<12} {len(r.data):#9x} bytes at {r.flash_addr:#x}")
    writes = sum(len(op.data) for op in ops if isinstance(op, plan.Write))
    erases = sum(1 for op in ops if isinstance(op, plan.Erase))
    checks = sum(1 for op in ops if isinstance(op, plan.Check))
    _say(env, f"plan   : flash 0x0..{lay.end:#x} ({erases} erases, {writes:#x} bytes written, {checks} CRC "
              f"checks); key_mac sector at {lay.key_mac:#x} is never touched")


# ---- devices ----
def _pick_bootloader(env):
    devs = env.find_bootloaders()
    if not devs:
        if env.find_dacs():
            raise CliError("the W4 is in normal DAC mode. Switch it to update mode first:\n"
                           "  jl_update.py enter-dfu")
        raise CliError("no JieLi bootloader (4c4a:2942) found. Connect the W4 by USB in DAC (UAC) mode and "
                       "run 'jl_update.py enter-dfu'")
    if len(devs) > 1:
        raise CliError("more than one JieLi bootloader connected; unplug the others")
    return devs[0]


def _check_inquiry(dev, chip):
    vendor, product = dev.inquiry()
    family = loader.CHIP_LOADERS[chip][0].upper()
    if (vendor, product) != (family, BOOT_PRODUCT):
        raise CliError(f"bootloader identifies as {vendor!r} {product!r}, expected {family!r} {BOOT_PRODUCT!r} "
                       f"for {chip}; refusing")
    return vendor, product


def _progress(env):
    start = time.monotonic()
    last = [-1]

    def cb(done, total, phase):
        pct = done * 100 // total
        if pct != last[0]:
            last[0] = pct
            print(f"\r  [{'#' * (pct // 4):<25}] {pct:3d}%  {time.monotonic() - start:5.0f}s", end="",
                  file=env.out, flush=True)
        if done >= total:
            print(file=env.out, flush=True)
    return cb


def _wrap(t, args):
    return Tracing(t, args.trace_file) if getattr(args, "trace_file", None) else t


# ---- commands ----
def cmd_list(args, env):
    found = False
    for d in env.find_dacs():
        found = True
        _say(env, f"{d.node}  32bb:0004  {d.product!r} in DAC mode (HID interface {d.interface})")
    for d in env.find_bootloaders():
        found = True
        _say(env, f"{d.node}  {d.vid:04x}:{d.pid:04x}  {d.product!r} update mode "
                  f"(interface {d.interface}, driver {d.driver or 'none'})")
    if not found:
        _say(env, "no HiBy W4 DAC or JieLi bootloader found")
    return 0 if found else 1


def cmd_check(args, env):
    f = _firmware(env, args.file)
    lay = plan.build_layout(f)
    _summary(env, args.file, f, lay, plan.flash_ops(lay, flasher.BUFFER_SIZE))
    try:
        dll = _dll_path(env, args)
        ld = _loader(env, dll, f.chip)
        _say(env, f"loader : {ld.version} from {dll} (verified)")
    except CliError as e:
        _say(env, f"warning: {e}")
    return 0


def cmd_enter_dfu(args, env):
    dacs = env.find_dacs()
    if not dacs:
        if env.find_bootloaders():
            _say(env, "already in update mode (4c4a:2942)")
            return 0
        raise CliError("no HiBy W4 in DAC mode (32bb:0004) found")
    if len(dacs) > 1:
        raise CliError("more than one W4 connected; unplug the others")
    d = dacs[0]
    with env.open_dac(d) as h:
        name, version = h.info(dacmode.KEY_NAME), h.info(dacmode.KEY_VERSION)
        _say(env, f"device : {name or d.product} on {d.node}, DAC firmware {version or '?'}")
        _say(env, "This restarts the W4's DAC chip into its JieLi bootloader (update mode). Nothing is\n"
                  "written. To leave update mode later without updating, press and hold the power button for about\n"
                  "10 seconds.")
        if not args.yes and env.ask("Type 'yes' to switch to update mode: ").strip().lower() != "yes":
            _say(env, "cancelled, nothing was sent")
            return 1
        h.enter_dfu()
    boots = env.wait(env.find_bootloaders, 20)
    if not boots:
        raise CliError("the bootloader (4c4a:2942) did not appear within 20 s")
    _say(env, f"update mode: bootloader 4c4a:2942 on {boots[0].node}. Next: jl_update.py flash FILE.ufw")
    return 0


def cmd_info(args, env):
    experimental = getattr(args, "loader", None)
    if experimental:
        if not args.file:
            raise CliError("with --loader, pass your firmware file too:\n"
                           "  jl_update.py info --loader LOADER FILE.ufw")
        f = _firmware(env, args.file)
        try:
            ld = loader.experimental_loader(_read(env, experimental))
        except loader.LoaderError as e:
            raise CliError(f"{experimental}: {e}") from None
        _say(env, f"experimental: using loader {ld.version} from {experimental} instead of HiBy's. "
                  "Read-only, nothing is written to flash.")
    else:
        dll = _dll_path(env, args)
        src = args.file
        if not src:
            init = os.path.join(os.path.dirname(dll), INIT_UFW)
            if not env.exists(init):
                raise CliError("info needs a config block from a firmware file; pass yours:\n"
                               "  jl_update.py info FILE.ufw")
            src = init
        f = _firmware(env, src)
        ld = _loader(env, dll, f.chip)
    bdev = _pick_bootloader(env)
    with env.open_bootloader(bdev) as t:
        dev = device.Device(_wrap(t, args))
        _check_inquiry(dev, f.chip)
        try:
            info = flasher.probe(dev, ld, f.isd_config,
                                 log=lambda m: _say(env, f"  {m}"))
        except (flasher.FlashError, TransportError, CommandFailed, loader.LoaderError) as e:
            if experimental:
                raise CliError(f"{e}\n  The experimental loader did not work. {EXPERIMENTAL_RESTART}") from None
            raise
    _say(env, f"bootloader : {bdev.node} {bdev.product!r}")
    _say(env, f"flash      : {info.flash_name} (type {info.flash_type}, id {info.flash_id:06x}), "
              f"buffer {info.buffer_size:#x}")
    _say(env, f"variant    : {info.product_id or 'unknown'} (from {info.product_source or '-'})")
    if experimental:
        _say(env, f"experimental loader {ld.version} answered every read-only query.\n"
                  f"{EXPERIMENTAL_RESTART}")
    else:
        _say(env, "The W4 stays in update mode: run 'flash', or press and hold the power button for "
                  "about 10 seconds to leave.")
    return 0


def cmd_flash(args, env):
    f = _firmware(env, args.file)
    lay = plan.build_layout(f)
    _summary(env, args.file, f, lay, plan.flash_ops(lay, flasher.BUFFER_SIZE))
    dll = _dll_path(env, args)
    ld = _loader(env, dll, f.chip)
    _say(env, f"loader : {ld.version} from {dll}")
    loader.upload_image(ld.data, f.isd_config)      # dry run too: the upload must fit the loader RAM
    if args.dry_run:
        _say(env, "dry run: nothing was sent to the device")
        return 0
    bdev = _pick_bootloader(env)
    with env.open_bootloader(bdev) as t:
        dev = device.Device(_wrap(t, args))
        vendor, product = _check_inquiry(dev, f.chip)
        _say(env, f"device : {bdev.node} {vendor} {product}")
        _say(env, "Before erasing anything the tool checks that the device is a "
                  f"{f.product_id}; a different variant is refused.\n"
                  "Keep the USB cable connected until this finishes (about 2 minutes).")
        if not args.yes and env.ask("Type 'flash' to start: ").strip().lower() != "flash":
            _say(env, "cancelled, nothing was sent")
            return 1
        try:
            info = flasher.flash(dev, f, ld, progress=_progress(env), log=lambda m: _say(env, f"  {m}"))
        except flasher.RestartFailed as e:
            raise CliError(f"{e}.\n  {POWER_BUTTON_RESTART}") from None
        except flasher.FlashError as e:
            raise CliError(f"{e}\n  {FLASH_INCOMPLETE if e.flash_changed else NOTHING_WRITTEN}") from None
        except (TransportError, CommandFailed) as e:
            raise CliError(f"{e}\n  {NOTHING_WRITTEN}") from None
    _say(env, f"done: {info.product_id} flashed and verified; waiting for the W4 to restart")
    try:
        dacs = env.wait(env.find_dacs, 30)
        if not dacs:
            _say(env, f"the W4 did not reappear as a USB DAC within 30 s. {POWER_BUTTON_RESTART}")
            return 0
        with env.open_dac(dacs[0]) as h:
            version = h.info(dacmode.KEY_VERSION)
    except OSError as e:
        _say(env, f"the flash succeeded, but jl_update.py could not read the W4's version afterwards ({e})")
        return 0
    _say(env, f"W4 is back in DAC mode, firmware version {version or '?'}")
    return 0


def main(argv=None, env=None):
    env = env or RealEnv()
    ap = argparse.ArgumentParser(prog="jl_update.py", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    dllopt = argparse.ArgumentParser(add_help=False)
    dllopt.add_argument("--dll", help=f"path to HiBy's {DLL_NAME}")
    traced = argparse.ArgumentParser(add_help=False)
    traced.add_argument("--trace", metavar="FILE", help="log every USB command to FILE")
    sub.add_parser("list", help="list connected W4 DACs and bootloaders")
    c = sub.add_parser("check", parents=[dllopt], help="validate a .ufw file (no device needed)")
    c.add_argument("file")
    e = sub.add_parser("enter-dfu", help="switch a W4 from DAC mode to update mode")
    e.add_argument("--yes", action="store_true", help="do not ask for confirmation")
    i = sub.add_parser("info", parents=[dllopt, traced], help="update mode: show flash chip and variant")
    i.add_argument("file", nargs="?", help="firmware .ufw to take the loader's config block from "
                                           "(optional if HiBy's JLdfuInit.ufw sits next to the DLL)")
    i.add_argument("--loader", metavar="FILE",
                   help="EXPERIMENTAL, read-only: try another known loader, e.g. wl83loader.bin from "
                        "JieLi's AC792N SDK, instead of the one in HiBy's DLL")
    fl = sub.add_parser("flash", parents=[dllopt, traced], help="update mode: write a .ufw firmware")
    fl.add_argument("file")
    fl.add_argument("--yes", action="store_true", help="do not ask for confirmation")
    fl.add_argument("--dry-run", action="store_true", help="check everything, send nothing")
    args = ap.parse_args(argv)
    handler = {"list": cmd_list, "check": cmd_check, "enter-dfu": cmd_enter_dfu, "info": cmd_info,
               "flash": cmd_flash}[args.cmd]
    args.trace_file = None
    try:
        if getattr(args, "trace", None):
            try:
                args.trace_file = _open_trace(args.trace)
            except OSError as e:
                raise CliError(f"cannot open trace file {args.trace}: {e.strerror or e}") from None
        return handler(args, env)
    except CliError as e:
        _say(env, f"error: {e}")
        return 1
    except (ufw.UfwError, plan.PlanError, loader.LoaderError, flasher.FlashError) as e:
        _say(env, f"error: {e}")
        return 1
    except PermissionError as e:
        _say(env, f"error: {e}. Install 70-hiby.rules (see README) or run with sudo.")
        return 2
    except (TransportError, CommandFailed, OSError) as e:
        _say(env, f"error: USB I/O failed: {e}")
        return 1
    except KeyboardInterrupt:
        _say(env, f"\ninterrupted. {STILL_IN_UPDATE_MODE if args.cmd == 'flash' else ''}")
        return 130
    finally:
        if args.trace_file:
            args.trace_file.close()
