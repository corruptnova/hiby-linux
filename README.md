# HiBy W4 firmware updaters for Linux

Unofficial Linux firmware updaters for the HiBy W4. They cover both chips in the W4, the JieLi AC792N USB DAC and the Qualcomm QCC518x Bluetooth chip. Everything here was reverse engineered from HiBy USB DFU Tool 1.3.9 for Windows.

> [!CAUTION]
> This software can brick your W4. Use it at your own risk.
>
> It writes firmware using protocols worked out by reverse engineering, not from vendor documentation. A bug, an interrupted update, the wrong file or a hardware revision I haven't seen can leave the W4 unable to start. There is no warranty of any kind. Nobody involved will repair or replace a device.
>
> The DAC updater has flashed one device so far, my W4 CYAN, rewriting DAC firmware 1.30 with the same version. In an offline test it also sends the same commands as a USB recording of HiBy's own tool.
>
> The Bluetooth updater has updated one device so far, my W4 CYAN, from 1.13 to 1.30.
>
> Only the HiBy W4 is supported. Other HiBy and TempoTec products in HiBy's tool are not.
>
> This project isn't affiliated with or endorsed by HiBy, Zhuhai JieLi Technology or Qualcomm. Using it may void your warranty. If you can't afford to lose the device, use HiBy's official Windows tool instead.

## Status

`qcc_update.py`: Bluetooth firmware, `.bin` files. Used on one W4 CYAN, BT 1.13 to 1.30.

`jl_update.py`: DAC firmware, `.ufw` files. `enter-dfu`, `info` and `flash` used on one W4 CYAN, DAC 1.30 to 1.30.

`hiby_probe.py`: Read-only query of name, chip and firmware version. Tested on a W4 CYAN with DAC firmware 1.00 and 1.30.

## Before you flash

Charge the W4 and keep the computer on mains power. Connect the W4 directly, not through a hub, and stop the computer from sleeping.

Use the firmware file HiBy publishes for your exact model and color. The CYAN and the standard colors use different DAC firmware. The tool checks this and refuses a mismatch, but don't rely on that alone.

Have a way to run HiBy's Windows tool, on a PC or in a VM with USB passthrough. That's the recovery path if this tool fails.

Run `check` first, and `flash --dry-run` for the DAC.

Don't touch the cable or the W4's buttons until the tool says it's done.

## Requirements

Linux with Python 3.9 or newer.

For the DAC updater you also need pycryptodome and one file from HiBy USB DFU Tool 1.3.9 for Windows, `jl_firmware_upgrade_x86.dll`. Nothing else from HiBy's tool is used.

### Why the DLL is needed

During an update, the DAC chip's built-in bootloader only loads a small program into RAM and starts it. That program is JieLi's loader, and it does the erasing, writing and checking of the flash. HiBy's tool carries the loader inside this DLL, encrypted.

The loader is JieLi's code, so it isn't included here. `jl_update.py` reads it from your copy of the DLL each time it runs, decrypts it and checks its SHA-256. It only accepts the loader that ships with HiBy USB DFU Tool 1.3.9, the one this tool was checked against.

The DLL is never run, so you don't need Wine. Installing HiBy's tool under Wine is just one way to get the file. `jl_update.py` looks for it in two places, in this order:

1. A `JL` folder next to this repository's folder. If the repository is `~/src/hiby-linux`, that's `~/src/JL/jl_firmware_upgrade_x86.dll`. You get this layout by copying the `JL` folder from HiBy's tool next to the repository, or by putting the repository inside HiBy's tool folder.
2. `~/.wine/drive_c/Program Files (x86)/HiBy/HiBy USB DFU Tool/JL/`, where HiBy's installer puts it under Wine.

If your copy is somewhere else, pass `--dll PATH`.

### Packages

Arch: `python-pycryptodome`  
Debian and Ubuntu: `python3-pycryptodome`  
pip: `pycryptodome`

### USB access

Install the udev rules once so you don't need sudo, then unplug and reconnect the W4.

```
sudo cp 70-hiby.rules /etc/udev/rules.d/ && sudo udevadm control --reload && sudo udevadm trigger
```

## Updating the Bluetooth firmware

1. On the W4, switch to BT mode. Set the power switch on the left to the lower charging position and connect it by USB. `lsusb` should show `0a12:4007 HiBy W4 BT`.
2. Check the file and the device.
   ```
   ./qcc_update.py check HiBy_W4_BT_1_30_1_RELEASE_20261013.bin
   ./qcc_update.py info
   ```
3. Flash. It shows the current and new version, then asks you to type `flash`.
   ```
   ./qcc_update.py flash HiBy_W4_BT_1_30_1_RELEASE_20261013.bin
   ```
4. Confirm with `./qcc_update.py info`. `./qcc_update.py status` shows any upgrade still pending.

The Bluetooth chip verifies the file's signature itself. It keeps the old firmware until the new one is committed, so an interrupted transfer leaves the old firmware running. If a later run says the chip is in the middle of an earlier upgrade, run `./qcc_update.py abort`.

Add `--trace FILE` to log every HID report.

## Updating the DAC firmware

1. Check the file. Nothing is sent to the W4.
   ```
   ./jl_update.py check HiBy_W4_CYAN_1_30_RELEASE_20261013.ufw
   ./jl_update.py flash --dry-run HiBy_W4_CYAN_1_30_RELEASE_20261013.ufw
   ```
2. Connect the W4 in DAC mode, with UAC2 selected, and switch it to update mode. It shows the name and version and asks first. The W4 restarts as the JieLi bootloader, `4c4a:2942`.
   ```
   ./jl_update.py enter-dfu
   ```
3. Optional and read-only, show the flash chip and which variant is installed. It only reads a config block from the firmware file.
   ```
   ./jl_update.py info HiBy_W4_CYAN_1_30_RELEASE_20261013.ufw
   ```
4. Flash. It asks you to type `flash` and takes about two minutes. At the end the W4 restarts and the tool reads back its version.
   ```
   ./jl_update.py flash HiBy_W4_CYAN_1_30_RELEASE_20261013.ufw
   ```

The W4 also has a UAC1 mode. These tools have only been tried with UAC2, which is also what HiBy's tool saw in the recording. Once the W4 is in update mode, the audio mode no longer matters.

To leave update mode without flashing, press and hold the power button for about 10 seconds. HiBy's guide calls this a forced shutdown. Unplugging isn't enough, the battery keeps the chip running.

Add `--trace FILE` to log every USB command.

### Experimental: JieLi's own loader

JieLi publishes a newer loader for this chip in its AC792N SDK, `sdk/cpu/wl83/tools/wl83loader.bin`. If it works, the DAC updater might not need HiBy's DLL at some point. It hasn't been tried on a W4 yet.

`info` can try it. It only reads from the device, and `flash` won't use it.

```
./jl_update.py info --loader wl83loader.bin HiBy_W4_CYAN_1_30_RELEASE_20261013.ufw
```

Only the exact build from the SDK is accepted, version `loader-$-@20260402-$6d2be1e`. Afterwards, press and hold the power button for about 10 seconds and run `enter-dfu` again before flashing.

### What the DAC updater checks

Before anything is erased, the loader is read back from RAM and compared. The flash chip and transfer buffer must match the ones this tool was checked with, a 16 MB Winbond W25Q128 and 32 KB. The variant on the device must match the file, for example `AC792N_W4_CYAN`.

The update writes "update in progress" markers first. If it's interrupted, the W4 stays in update mode and running `flash` again finishes it. The boot area and the last 32 bytes are written only after everything else is verified. Every byte is CRC checked again before the restart.

The per-device `key_mac` area at 0xFFF000 is never erased or written.

## If something goes wrong

DAC: The W4 stays in update mode. Run the same `flash` command again, or finish the update with HiBy's Windows tool.

Bluetooth: The old firmware keeps running until the new one is committed. Run `./qcc_update.py status`, then `abort` if needed and flash again.

If you hit a problem, please open an issue and attach the `--trace` log.

### Last resort if the DAC won't start at all

If the DAC firmware is so broken that the W4 never gets far enough for `enter-dfu`, the chip's built-in bootloader can still be reached. JieLi documents two ways for this chip family. Neither has been tried on a W4.

Opening the W4 can damage it and will likely void the warranty. Only connect the pins named here. Shorting anything else, especially the supply pin, can destroy the flash or the chip. If you aren't comfortable with that, contact HiBy support instead.

The first way needs the W4 opened. It only works if the W4's 16 MB flash is a separate 8-pin chip on the board, which hasn't been checked. Connect the W4 by USB and hold the flash chip's data-out pin to ground. On a W25Q128 that's pin 2 to pin 4. Switch the W4 off with a 10 second press of the power button, then turn it back on. The chip can't read its boot code, so it stays in its bootloader and shows up as `4c4a:2942`, WL83 UBOOT1.00. Release the pin, then run `jl_update.py flash` or HiBy's tool.

The second way is JieLi's forced upgrade tool, a USB dongle that goes between the computer and the device. It's meant for chips with the flash inside the package. Whether it supports this chip, and whether it reaches the DAC through the W4's USB port, is unknown.

## Supporting another device

Right now only the HiBy W4 is supported. Adding another device starts with data from someone who owns it. You don't need to send the device itself.

HiBy's tool also updates other HiBy and TempoTec products, the BD100 and TempoTec M1 among them. They use one of three chip families. Qualcomm Bluetooth chips use the same protocol as the W4's Bluetooth side and should be the easiest to add. JieLi DACs need a recording from each model, because the loader, flash chip and layout can differ. Airoha devices haven't been reverse engineered at all yet.

If you own one and want to help, open an issue or email me at corruptnova@proton.me with the following.

1. The device's name, model, color and firmware version.
2. The output of `lsusb -v -d VID:PID` in each mode the device has, plus `./hiby_probe.py` if it lists the device. Both only read from the device.
3. A link to the firmware file from HiBy that you'd use. Don't attach the file.
4. A USB recording of HiBy's own tool updating the device. This is the most useful part. It shows the exact commands, and it lets an offline test replay the official update before anything touches a real device. Making one means updating your device with HiBy's tool, with the same risk as any official update.
5. Later, testing. Once the recording replays correctly offline, you'd run the read-only commands on your device and then a real flash. The warning at the top applies to you then.

### Making a recording

Run HiBy's tool in a Windows VM with the device passed through over USB, and record on the Linux host. The tools here only read Linux usbmon recordings.

```
./capture_usb.sh my-device.pcap
```

Start it before connecting the device. Run the whole update in HiBy's tool, wait until the device restarts, then stop the recording with Ctrl-C. Record one device at a time.

The recording holds everything on that USB bus, keyboards included. Trim it to the device before sharing. The device gets a new number each time it restarts, so keep all of its numbers.

```
python3 tools/usbmon_pcap.py summary my-device.pcap
python3 tools/usbmon_pcap.py filter my-device.pcap trimmed.pcap 6,7,9
```

Don't attach the recording to a public issue. It contains the vendor's firmware and loader. Email me at corruptnova@proton.me instead and we'll sort out a private way to share it.

### Support levels

Each device is marked by how far it has been tested.

Replay-tested: The tool reproduces a recording of HiBy's official update, offline.

Flashed on real hardware: The tool has updated a real device.

Both of the W4's chips have been flashed on real hardware, and the DAC is replay-tested too.

## What isn't in this repo

HiBy's firmware files, HiBy's tool and its DLLs, the JieLi loader and USB captures aren't included. Get the firmware from HiBy. The DAC updater reads the loader from your copy of `jl_firmware_upgrade_x86.dll`.

## How it works

[docs/PROTOCOL_NOTES.md](docs/PROTOCOL_NOTES.md) has the reverse engineering notes. They cover HiBy's control protocol, Qualcomm's upgrade over HID, and the JieLi bootloader protocol with its crypto, file format and flash layout.

## Tests

```
python3 -m unittest discover -s tests -t .
```

Simulated chips cover most of the code. Some tests need real files and skip without them, the V1.30 firmware, HiBy's DLL and a USB capture of HiBy's tool at `captures/w4-cyan-dac-1.30-upgrade.pcap`. Set `JL_TEST_FW_DIR`, `HIBY_W4_BT_BIN` and `JL_TEST_DLL` to point at them. `tests/test_jl_oracle.py` replays the capture against the DAC flasher and checks every command and all 14.8 MB of encrypted data.

## License

Copyright 2026 corruptnova. This project is under the GNU General Public License version 3, see [LICENSE](LICENSE). You can use, change and share it, commercially too. If you share a changed version, you have to publish its source under the same license.

The license covers this repository only. HiBy's firmware and tools and JieLi's loader aren't part of it.

## Trademarks

HiBy, JieLi and Qualcomm are trademarks of their owners. They're named here only to say which hardware this works with.
