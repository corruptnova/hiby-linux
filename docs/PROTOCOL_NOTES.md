# HiBy USB DFU Tool 1.3.9: reverse-engineering notes for a Linux port

Source: static analysis (Ghidra 12.2 decompilation + strings) of the files HiBy USB DFU Tool 1.3.9 installs
(hibydfutools.exe, QCC/HidDfu.dll, JL/jl_firmware_upgrade_x86.dll, ...), plus USB captures of that tool.
Sections that say "observed" or "real hardware" were checked on a real W4 CYAN. Inferences are marked
**(?)**, **(unverified)** or **(inference)**, or worded as "likely" or "probably". The notes were written in
order; where a later section corrected an earlier one, the earlier one was updated to match.

## 1. Architecture

```
hibydfutools.exe  (Qt5 GUI, x64)
 ├─ hidapi.dll         enumerate HID devices, feature reports
 ├─ "hiby_hid" protocol  → name / MCU / version / reboot / enter-DFU   (section 3)
 ├─ HTTPS OTA lookup   → https://otaserver.hiby.com/app/ota/getOtaInfo (section 6)
 └─ spawns one helper per chip family (QProcess), parses its stdout:
      airoha/airoha.exe  (MFC, x86)  + btapi.dll        → Airoha RACE over USB HID
      QCC/QCC.exe        (x64)       + HidDfu.dll       → Qualcomm "upgrade" protocol over HID
      JL/JL.exe          (x86)       + jl_firmware_upgrade_x86.dll → JieLi, SCSI vendor cmds over USB mass storage
```

Helper command line (all three): `helper <fw_path> <vid> <pid> <usage> <usagePage>`.
The numbers are **hex without `0x`** (`QString::number(x, 16)`), e.g. `QCC.exe fw.bin 32bb 82 1 ff00`.
Special cases: `QCC.exe version ...` prints `version=<x>`; `JL.exe cmd_getJLDevInfo ...` is the DFU-device probe.

GUI parses helper stdout for: `write page: N / 100`, `FOTA done`, `FOTA done, wait loader update code ...`,
`not match`, `file load error`, `exit JL usb [X]` (drive letter, then ejected via PowerShell), `Error : ...`.

## 2. Supported device table (`FUN_14000a900`, `FUN_1400092a0`)

Match key is (VID, PID, usagePage, usage) of the HID interface.

| Handler | VID:PID | usagePage / usage | Notes |
|---|---|---|---|
| Airoha | 22E1:F00A | FF32 / 03 | |
| Airoha | 22E1:F00B | FF32 / 03 | also TempoTec M1, M1 SV (JL) |
| Airoha | 22E1:F00C | FF32 / 03 | |
| Airoha | 22E1:F00D | FF32 / 03 | |
| Airoha | 22E1:F00E | FF32 / 03 | |
| Airoha | 32BB:0004 | FF32 / 03 | also HiBy W4, W4 CYAN, BD100 (JL) |
| Airoha | 3302:51C0 | 000C / 01 | consumer-control interface |
| QCC | 0A12:4007 | FF00 / 01 | 0A12 = Qualcomm/CSR; table version "0.01" |
| QCC | 0A12:1243 | FF00 / 01 | |
| QCC | 0A12:1243 | 000C / 01 | |
| QCC | 32BB:0082 | FF00 / 01 | |

Devices in the "Airoha" rows are re-classified as **JieLi** when the hiby_hid MCU string (key 1) contains
`AC792` or `JL703` (`FUN_140008fd0`). JL.exe also carries a name table: `HIBY_W4`, `HIBY_W4_CYAN`
(`AC792N_W4_CYAN`), `HIBY_BD100`, `TEMPOTEC_M1`, `TEMPOTEC_M1_SV`, `AC792N_STORY`.

## 3. "hiby_hid" control protocol (in hibydfutools.exe)

Transport: HID **feature reports**, report ID `0x05`, 62 bytes (`0x3E`) including the report ID.
Send with `hid_send_feature_report`, read back with `hid_get_feature_report` (buf[0]=0x05).
Read loop: 1000 ms timeout, 10 ms poll, 3 attempts.

### Request (`FUN_140003ad0`)
```
off  size  field
0    1     0x05            report ID
1    4     command         u32 little-endian
5    ≤55   payload
60   1     0x00            v2 only
61   1     XOR(bytes 0..59) v2 only (v1: both zero)
```
The checksum is applied when the device protocol version starts with `2.`, or always for the version query.

### Response (`FUN_140004710`)
```
0     0x05
1..4  command echo (u32 LE, must match)
5     status: 0 SUCCESS, 1 INVALID_CMD, 2 INVALID_PARAM, 3 NOT_SUPPORTED,
              4 AUTH_REQUIRED, 5 AUTH_FAILED, 6 INTERNAL, 7 TIMEOUT (host retries), 8 CHECKSUM
6..59 data
60,61 u16 big-endian = XOR(bytes 0..59)  (so byte 60 is 0)
```
v1 devices: whole report is returned as-is, with no checksum or status checks.

### Commands
| cmd (u32) | payload | response | used for |
|---|---|---|---|
| `0x00000006` | none | data[0]=major, data[1]=minor (bytes 6,7) | protocol discovery; major<2 → v1 |
| `0x00000000` | `02 <key>` | ASCII JSON in data, e.g. `{"3":"1.30"}` (v1 and v2 replies as observed: section 7) | info query |
| `0x1000000A` | none | none read | reboot (Airoha & JL) |
| `0xAABB55FF` | none | none read | JL: enter DFU / uboot mode |

Info keys: `0` = device name, `1` = MCU (e.g. contains `AC792`), `3` = firmware version.
Parsing: drop NUL bytes, regex `\{[^}]+\}`, JSON object, value at key `str(key)`.

## 4. Chip back-ends

### 4a. Qualcomm (QCC.exe → HidDfu.dll, BlueSuite 3.2.1 "HidDfu"): fully decoded, implemented in `qccdfu`
- Report sizes come from HidP_GetCaps (longest report of each type + 1).
- Feature `03 01 02` = HID_CMD_CONNECTION_REQ; host then reads one input report, **byte 2 = status**
  (0 SUCCESS, 1 UNEXPECTED_ERROR, 2 ALREADY_CONNECTED, which gets one disconnect+reconnect, 3 IN_PROGRESS).
  Feature `03 01 07` = HID_CMD_DISCONNECT_REQ (no reply). Loader mode only: `03 04` clear status, `03 FF` reset.
- Output report: `[05][payload_len+3][opcode][payload_len BE16][payload][zero pad]`.
  Input report: `[06][len][opcode][len16][payload]`. Payload fields big-endian.
- Opcodes: 01 START_REQ, 02 START_CFM(status,…), 03 DATA_BYTES_REQ(count BE32, skip BE32),
  04 DATA([last_flag]+chunk), 07/08 ABORT_REQ/CFM, 0B TRANSFER_COMPLETE_IND, 0C TRANSFER_COMPLETE_RES(action),
  0E PROCEED_TO_COMMIT(action), 0F COMMIT_REQ, 10 COMMIT_CFM(action), 11 ERROR_IND(code BE16),
  12 COMPLETE_IND, 13 SYNC_REQ(file id), 14 SYNC_CFM(resume, file id, …), 15 START_DATA_REQ,
  16/17 IS_VALIDATION_DONE_REQ/CFM(delay ms BE16), 19/1A HOST_VERSION_REQ/CFM(major, minor, config), 1F ERROR_RES(code).
- `SYNC_REQ` file id is the **constant 0x01020304**; SYNC_CFM must echo it; resume point must be 0 or 3.
- Data: chunk = output_len − 6; `skip` is relative to the current file position (fseek SEEK_CUR);
  last_flag = 1 only on the packet that reaches end of file; 2 ms between packets (HID_DATA_SEND_WAIT_TIME_MS).
- Validation: repeat IS_VALIDATION_DONE_REQ, sleeping the CFM's delay, until TRANSFER_COMPLETE_IND (60 s cap).
  The W4 BT answered with opcode 0x22 instead, which isn't in the DLL's table
  (section 7, "First real BT flash").
- TRANSFER_COMPLETE_RES(0) → chip reboots; wait ≤60 s for it to vanish, reconnect (DLL: 10 × 2 s),
  connect → SYNC (resume 3) → START → PROCEED_TO_COMMIT(0) → COMMIT_REQ → COMMIT_CFM(0) → COMPLETE_IND → disconnect.
- ERROR_IND(code) → host answers ERROR_RES(code) and disconnects. Read timeout 70 s (HID_WAIT_TIME_MS).
- Version string from hidDfuGetFirmwareVersions: `major,minor,config;`.
- `.bin` = APPUHDR5 + PARTDATA… + APPUPFTR (256-byte signature). The DLL only checks the `.bin` extension.

### 4b. Airoha (airoha.exe → btapi.dll, Airoha RACE)
- `tasks.xml`/`command_dut.xml` hold the RACE command set; task `usbHidDfu` (class `UsbHidDfuTask`)
  takes a FOTA package and does FOTA + commit (`delayforFotaCommit 15000 ms`).
- RACE commands seen: `RACE_FOTA_GET_VERSION`, `RACE_APP_KEYCODE_REBOOT`, `RACE_NVKEY_*`, etc.
- Linux feasibility: **medium**. btapi.dll is large (2.5 MB, x86). The RACE FOTA flow needs RE
  (or prior public RACE research). The HID interface is page FF32 usage 03.

### 4c. JieLi (JL.exe → jl_firmware_upgrade_x86.dll): decoded with a USB capture, implemented in `jldfu`
- GUI sends hiby_hid `0xAABB55FF`. The device re-enumerates as a **USB mass-storage "uboot" disk**,
  and the DLL drives it with vendor SCSI commands (`jl_usb_scsi_windows`, `DeviceIoControl`).
- `JLdfuInit.ufw` (876 KB) is loaded for the probe. Firmware files are `.ufw` and contain
  PID/VID + chip name, which are checked against the device before flashing.
- Chips: AC790N/AC791N/AC792N (uboot banner `wl83uboot1.00`); keys/AES fields present in DLL.
- Linux: done. The command set, the crypto and the UFW format came from the DLL together with a USB
  capture of the official tool (the JieLi parts of section 7). SG_IO (`/dev/sgN`) refuses vendor opcodes
  without CAP_SYS_RAWIO, so `jldfu` speaks USB mass-storage bulk-only transport over usbfs instead.

## 5. Running the Windows helpers under Wine instead (shortcut)
Not pursued: both W4 chips now have native Linux updaters. It may still help for Airoha devices.

Each helper is a small console program with a clean CLI, so a hybrid is possible: a native Linux
front-end that does the hiby_hid part + OTA download, and calls helpers under Wine.
Requirements **(unverified)**: Wine must expose the real HID device (hidraw backend + udev
permissions on `/dev/hidraw*`). The 2026-12-18 log only listed Wine's virtual mouse/keyboard, so either
no device was plugged in or hidraw passthrough isn't active. JieLi SCSI pass-through under Wine is
unlikely to work for a USB disk.

## 6. OTA server
`POST https://otaserver.hiby.com/app/ota/getOtaInfo`, `application/x-www-form-urlencoded`,
fields `deviceModel, deviceNumber, languageCode, productName, versionNumber`.
Response JSON: `code`, `result` (`code 6` = "This version is newest"), and firmware fields
`fileName, downUrl, showNumber, packageSize, languageCode, md5Code, isDownVersion, describes,
versionNumber, productName`. The download is MD5-checked; files go to `<appdir>/download/`.

## 7. HiBy W4 specifics (observed on a real W4 CYAN, 2026-12-18)

The W4 has **two chips with separate firmware**, selected by the device's mode:

| Mode | USB ID (observed) | Chip | Firmware file (V1.30) | Update path |
|---|---|---|---|---|
| UAC (USB DAC) | `32bb:0004` "HiBy W4", high-speed, bcdDevice 1.01 | JieLi AC792N | `HiBy_W4_CYAN_1_30_RELEASE_20261013.ufw` (CYAN) / `HiBy_W4_1_30_...ufw` (other colors) | hiby_hid → JL uboot over SCSI |
| BT (power switch in lower/charging position) | hub `0a12:4010` → `0a12:4007` "HiBy W4 BT", full-speed, bcdDevice 30.29 | Qualcomm QCC518x | `HiBy_W4_BT_1_30_1_RELEASE_20261013.bin` (same for all colors) | Qualcomm HID upgrade (section 4a) |

### USB interfaces in UAC mode, DAC firmware 1.00
Firmware 1.30 moved the control interface to #3, with an endpoint (next section).
- if0/if1: UAC2 audio (EP3 OUT isochronous)
- **if2: vendor HID (page FF32, see the probe below), 0 endpoints, HID descriptor 19 bytes.**
  Linux `usbhid` rejects it (`couldn't find an input interrupt endpoint`), so **no hidraw node exists**.
  Talk to it with usbfs control transfers: SET_REPORT `21 09 0305 0002`, GET_REPORT `A1 01 0305 0002`, 62 bytes.
  `hiby_probe.py` does exactly this, read-only.
- if3: consumer-control HID (media keys), bound to usbhid → `/dev/hidrawN`. Not used by the tool.

### USB layouts seen in DAC mode (all UAC2: audio interfaces use protocol 0x20)
Every DAC enumeration in the recording was `32bb:0004`, bcdDevice 1.01, high-speed, UAC2:
- DAC firmware 1.00: if0 audio control, if1 playback streaming, **if2 HiBy control HID (FF32, no
  endpoint, no kernel driver)**, if3 consumer-control HID.
- DAC firmware 1.30: if0 audio control, if1 playback streaming, if2 a second streaming interface with
  an IN endpoint, **if3 HiBy control HID (FF32, interrupt endpoint, usbhid bound)**, if4 consumer control.
The W4 also offers UAC1 mode, which hasn't been observed. It may change the interface layout, or
even the product ID. HiBy's device table only knows `32bb:0004` with usage page FF32, and our tools
find the control interface by its FF32 report descriptor, not by its number.

### Probe results on a real W4 CYAN (UAC mode, DAC firmware 1.00, 2026-12-18)
- if2 report descriptor: `06 32 ff 09 03 a1 01 85 05 09 00 75 08 95 3d b2 02 01 c0`
  (page FF32, usage 3, report ID 5, 61-byte feature report).
- **Speaks protocol v1** (firmware 1.30 speaks v2, see "W4 DAC firmware 1.30 on real hardware").
  cmd 6 (protocol version) returned stale bytes (the report descriptor) instead
  of a reply, so the host falls back to v1, as the Windows tool does. v1 replies are short and have no
  checksum: `00 00 00 00` + JSON.
- Key 0 = `HiBy W4 CYAN`, key 1 (MCU) = `AC7923B`, key 3 (firmware) = `1.00`.
- BT mode seen in the kernel log: hub `0a12:4010` with `0a12:4007` "HiBy W4 BT" (bcdDevice 30.29) behind
  it; hid-generic binds it, so a hidraw node exists.

### W4 BT mode, real device (2026-12-18)
- HID descriptor (`0a12:4007`, page FF00 usage 1): output ID1 62 B, **output ID5 254 B**, input ID2 16 B,
  **input ID6 12 B**, **feature ID3 62 B**, feature ID4 62 B → in/out/feature lengths 17/255/63
  (data chunk = 249 bytes).
- `qcc_update.py info` trace (works without sudo once 70-hiby.rules is installed):
  ```
  F> 03 01 02 (+60 zero bytes)                  connect
  I< 06 01 00 00 00 (+8 zero bytes)             status 0 = success, arrives as input report 6
  O> 05 03 19 00 00 (+250 zero bytes)           HOST_VERSION_REQ
  I< 06 09 1a 00 06 00 01 00 0d 00 01 ...       HOST_VERSION_CFM: 1.13, config 1
  F> 03 01 07 (+60 zero bytes)                  disconnect
  ```
- Running BT firmware 1.13; V1.30 file header accepts any 1.x with config 1 or 2.

### First real BT flash, 1.13 → 1.30 (2026-12-18, `~/w4-bt-flash.log`)
- SYNC_CFM `00 01 02 03 04 05` (resume 0, id echoed, trailing byte 5). START_CFM `00 06 66`.
- The chip requested exactly 2,226,568 bytes (= file size), mostly 180 bytes per DATA_BYTES_REQ, with some
  8/12/28-byte header reads; never used the skip field. Last-packet flag on the final 76-byte packet.
  Transfer took 88 s.
- Validation: first IS_VALIDATION_DONE_REQ → CFM delay 100 ms. Second → **opcode 0x22, no payload**,
  which is not in HidDfu.dll's table (the DLL would also have failed here). The tool (at the time) stopped
  and disconnected.
- The chip then rebooted twice (USB gone at 14:35:09 and 14:35:13) and **committed the new image by
  itself**: afterwards `info` = 1.30 and SYNC resume point = 0 (nothing pending). The user's device shows
  BT 1.30.1.
- The tool now treats 0x22 as "device completes the upgrade itself": disconnect, wait for the reboot(s),
  reconnect, SYNC. Resume 0 → read the version and verify it; resume 3 → normal commit. Still unknown:
  whether the chip waits for the host's disconnect, and the official name of 0x22.

### Qualcomm `.bin`
`APPUHDR5`, device variant `QCC518Xx`, followed by `PARTDATA` sections: the standard Qualcomm upgrade-file
format, fed byte-for-byte through UPGRADE_DATA_BYTES_REQ / UPGRADE_DATA.

### JieLi `.ufw` format (decoded)
Scrambling: XOR with the CRC16-CCITT LFSR keystream, seed `0xFFFF`
(`k = (k<<1) ^ (0x1021 if k & 0x8000 else 0)`, output `k & 0xFF`), **restarted for each structure**.
CRC16 below = CRC16-CCITT/XModem (poly 0x1021, init 0).

```
0x000  header, 0x40 bytes (scrambled as one block)
  +00 u16 CRC16(header[2:0x40])          (verified on all 3 files)
  +02 u16 crc of something else (?)
  +04 u32 total file size                (verified)
  +08 u16 record count: 12 (W4) / 11 (JLdfuInit)
  +0A u16 4                              (?)
  +0C u32 0x200                          (?)
  +10 char[] chip name "AC792N"
0x040  record table, count × 0x50 bytes (each entry scrambled on its own)
  +00 u16 type   +02 u16 index   +04 u16 CRC16 of the record data (after decryption)   +06 u16 0
  +08 u32 file offset   +0C u32 length   +10 u32 aligned length   +14 u32 0   +18 u32 (?)
  +1C u32 flash address   +20 u32 region size   +24 char[28] name   +40 char[16] file name
0x400  record data, stored raw (the CRC matches the file bytes) or XOR'd per 32-byte chunk with
       the LFSR, key 0xF181 ^ (file offset >> 2)
```
Only the flash image (type 0x00, `flash.bin`, stored raw) and the type 0x32 resource packs are written
to flash. Some of the 12 W4 CYAN V1.30 records: `0x00` flash image 0x34D000 B at file offset 0x400 ·
`0x32` LOGOPACKRES 0xB5E0 B (flash 0xDCD000) · `0x32` UIPACKRES 0x18D90 B (flash 0xDFF000) ·
`0x64` 0x2F9ED B · `0x37` 0x60 B · `0xFB` 5 B · `0xA1` 0x90 B. The rest are listed under "JieLi protocol,
fully decoded". An early comparison of six of the records found CYAN and standard differing in the
flash image and in record `0xA1`, which is likely the product-ID block that `JL_getUfwPidVid` compares
with the device ("dfu file not match"). `jldfu` compares the product ID in the image header instead.

### JieLi uboot command layer (jl_firmware_upgrade_x86.dll, partial)
- Exports are behind jump stubs: `JL_loadUfwData`=0x1012a680, `JL_getUfwPidVid`=0x1012a600,
  `JL_queryDevicePidVid`=0x1012ad40, `JL_upgradeDevice`=0x1012b140, `JL_getChipDeviceName`=0x1012a310.
- SCSI I/O: `IOCTL_SCSI_PASS_THROUGH_DIRECT` (0x4D014) in 0x10139eb0 / 0x1013a550 / 0x1013aa50 / 0x1013b1f0.
- Command blocks are 16 bytes. Before sending, the DLL may put CRC16(cdb[0:12]) into cdb[12:14] and a random
  byte into cdb[15], and in one mode passes the CDB through a transform (0x1010b4b0, the scrambling
  described in the next section).
  So the AC792N ("wl83uboot1.00") uses the FB/FC/FD opcode family that kagaimiq documented for older
  chips, plus an F5 01 handshake, but only its ROM stage is plain: once the loader runs, command blocks
  are scrambled and data is encrypted with a session key. AC792N isn't in jl-uboot-tool's support table.
- The next step was a USB capture of a real update (Windows VM + USB passthrough, host `usbmon`),
  matched against this code: see "Official upgrade, captured".

### JieLi DLL, deeper (2026-12-18)
**Device discovery (JL.exe + DLL).** JL.exe reads the chip name from the `.ufw` (`JL_getChipDeviceName`
→ "AC792N"), then walks drive letters from `C:` calling `JL_queryDeviceDesc(letter)` until the description
contains that name. The DLL opens `\\?\X:` and uses `IOCTL_STORAGE_QUERY_PROPERTY` (requires BusType 7 =
USB), parses the SCSI vendor/product strings and matches chip codes. Probe mode (`JL.exe cmd_getJLDevInfo`)
loads `JLdfuInit.ufw` instead of the firmware.

**Obfuscated strings.** 16-byte hex constants XOR'd with `52 A4 69 F3 E6 ED DA 95 0B 37 4F BF 7E FC F8 F0`:
`\\?\`, `LOADER`, `uboot1.00`, `JLDGAUTH`, `WorkEvent`, `dllEvent`, `jielikeji2010ipo` (the AES-128
master key of the F5 01 session, used in FUN_1010b870), chip codes `wl80 wl82 wl83 br21 br22 br23
br25 br27 br28 br29 br30 br36 br50 bd19 bd29 bd47 bd49 sh54`. The AC792N family code is **wl83** (`wl83uboot1.00`).

**Command blocks** (16-byte CDB, IOCTL_SCSI_PASS_THROUGH_DIRECT, sense 0x20 bytes, timeout from object):
- Opcodes from the protocol object constructor (FUN_1012c460): **0xFB write, 0xFC control, 0xFD read**,
  i.e. the same family as kagaimiq's UBOOT protocol. Defaults: buffer 0x2000, sector 0x1000,
  block 0x10000, page 0x100.
- Three ways a CDB leaves the host (FUN_10139eb0 and siblings):
  1. plain: optional fixed byte at cdb[14], random byte in cdb[15] if 0;
  2. **scrambled** (FUN_1010b4b0, when FUN_1010b720() is true): if cdb[11..14] == 0 they get a session
     counter (BE32, seeded `rand() & 0xFF`), else cdb[14] = random if 0; `chk = CRC-8/Maxim(cdb[0..14])`
     (reflected poly 0x8C, init 0) → cdb[15]; then cdb[1..14] ^= JieLi LFSR keystream seeded with
     `(chk << 8) | (~chk & 0xFF)`. Byte 0 (opcode) stays clear.
  3. **keyed** (object flag +0x68): cdb[12..13] = CRC-16/CCITT(cdb[0..11]); if a session key is set,
     cdb[2..13] are transformed with it (FUN_100e6ab0); cdb[14..15] = CRC-16(cdb[0..13]).
  With the W4, the capture shows way 1 before the loader starts and way 2 after it. Way 3 wasn't seen.
- JieLi LFSR (FUN_100e5420 + FUN_100e4a50): `out = k & 0xFF; k = (k << 1) ^ (0x1021 if k & 0x8000)`,
  optional `k ^= addr >> 2` seed tweak. It's the same keystream as the `.ufw` scrambling.
- `JLDGAUTH` is used in FUN_10136b70 / FUN_10136e60 (probably an authentication step). It never
  appeared on the wire with the W4, where the handshake is F5 01.

**Observed on the real W4 CYAN (2026-12-18, `~/w4-jl-capture.pcap`, HiBy tool in a Windows VM):**
- The tool's HID traffic matches the decode byte for byte: cmd 6 (stale reply, so v1), keys 0 and 3, then
  `05 ff 55 bb aa …` = enter DFU (0xAABB55FF). It never queried key 1; the W4 CYAN is in the legacy table.
- Bootloader: **`4c4a:2942`**, full-speed, strings "WL83UBOOT1.00", one mass-storage interface (usb-storage).
  SCSI INQUIRY: removable, vendor **`WL83`**, product **`UBOOT1.00`**. No medium (sense 02/3A), so it's a
  command channel only.
- **Leaving update mode without flashing:** unplugging/replugging the USB cable keeps it in the bootloader
  (the W4 has a battery, so the chip keeps running). **Pressing and holding the power button**, about 10 s (HiBy's documented forced shutdown)
  brought it back as the normal DAC `32bb:0004` about 9 s later. The software exit is `FC 0C` (run app),
  found in the capture of the official upgrade below.
- HiBy's `JL\JL.exe` is 32-bit and needs the **x86** VC++ 2015-2022 runtime (MSVCP140/VCRUNTIME140). The
  installer ships only x64 copies, so on a clean Windows the helper fails to load ("Process crashed") and
  no JieLi command is ever sent.

### Official upgrade, captured (W4 CYAN DAC 1.00 → 1.30, 2026-12-18 15:18:52–15:21:33)
Capture: `captures/w4-cyan-dac-1.30-upgrade.pcap` (usbmon, W4 devices only; bootloader = dev 10).
Decoder: `tools/jl_capture.py captures/... 10`. The upgrade succeeded.

1. **ROM stage, plain CDBs:** `FB 06 <addr BE32> <len BE16> 00 <crc16> …` writes 62 × 512 B to RAM
   0x103000–0x10AC00 (31 KB loader); `FD 07 <addr> <len>` reads each block back; then
   `FB 08 00 10 30 00 00 01` = jump to 0x103000, arg 1. Reply `fb 08 …`.
2. **Loader stage, scrambled CDBs** (CRC-8 in byte 15, LFSR over bytes 1..14; bytes 11..14 = session
   counter BE32, e.g. 0x364, 0x365 … confirmed on every command):
   `F5 01` (in 256, session handshake), `FC 0A` (in 16, flash ID), `FC 14` (in 16, buffer size),
   `FC 85` (out 256, start of isd_config.ini), `FC 86` (in 512, flash header and file table), all
   decoded below. This whole sequence ran three times (JL.exe probe + upgrade). The third run is the
   upgrade. Its loader upload differs in some blocks because the upload ends with an isd_config.ini:
   the firmware's for the upgrade, JLdfuInit.ufw's for JL.exe's probe ("JieLi details settled").
3. **Flash:** per 4 KB sector `FB 01 <addr>` erase + `FC 13 <addr> <len>` checksum; writes
   `FB 04 <addr BE32> <len BE16> 00 <crc16 BE> …`, mostly 32 KB (0x8000). 461 writes, 14.8 MB in total
   (more than the 3.8 MB file: the 0xFF gaps between the image and the resource packs are written too),
   covering 0x0–0xE18000. **The boot area 0x0–0x5000 is written last, and the final write is 32 bytes at
   0x5000**: app_dir_head, image[0x5000:0x5020]. Writing it last completes the new firmware. Then every
   region is verified with `FC 13`.
4. **Exit:** `FC 0C 00 00 07 D0` = run app after 2000 ms. No reply; the device re-enumerated as the
   DAC 32bb:0004 four seconds later.

**Replies and payloads**, unsolved at first, are now decoded: see "JieLi protocol, fully decoded" below.
(Replies use the F5 01 session key with AES; FB 04 payloads are the image encrypted per address; the
loader comes from a DLL resource plus `isd_config.ini`.)

### JieLi protocol, fully decoded from the capture + DLL (2026-12-18)
Verified offline against `captures/w4-cyan-dac-1.30-upgrade.pcap` with `tools/jl_session_test.py`,
`tools/jl_decode_session.py`; every claim below reproduces recorded bytes exactly.

**Ciphers**
- `jl_lfsr(data, key, addr=0)`: `key ^= addr >> 2` if addr; per byte `out = k & 0xFF; k = (k<<1) ^ (0x1021 if k&0x8000)`.
- CDB scramble: CRC-8/Maxim(cdb[0..14]) → cdb[15]; cdb[1..14] ^= jl_lfsr(key = chk<<8 | ~chk&0xFF).
  cdb[11..14] = session counter (BE32) when zero. ROM-stage (before FB 08) CDBs are plain.
- Reply without session (F5 01): `jl_lfsr(buf[:-1], key from buf[-1])`.
- **Session**: F5 01 + 8-byte host nonce (cdb[2:10]) → 256-B reply; seed = nonce + reply[0x80:0x88];
  `crc_key = CRC16-XMODEM(seed)`; `key = jl_lfsr(AES128_ECB(b"jielikeji2010ipo", seed), 0x1124, addr=0x2020)`.
  Per 16-B block at address A: `IV(A)` = 4 words: `v=A; repeat 4: c=CRC16(v as LE32); v=(c<<16|c)^0x20201124`.
  Reply: `AES-CBC-decrypt(key, IV(A))` then `jl_lfsr(·, crc_key, A)`. Data out: inverse (lfsr then encrypt).
  The CBC is one block at a time, each with its own IV(A), with no chaining between blocks. It is
  equivalent to AES-ECB on block XOR IV(A).
  A = flash address for FB 04 payloads, 0 for command replies.
- Strings in the DLL: hex XOR `52 A4 69 F3 E6 ED DA 95 0B 37 4F BF 7E FC F8 F0`.

**Loader** (ROM stage): DLL resource `LOADER` #0x7A (wl83) decrypted with `jl_lfsr` per 32-B chunk,
key `0x7117 ^ ((0x7117 + off) >> 2)` → `JLFV` container (header + 32-B entries, each `jl_lfsr(·, 0xFFFF)`);
entry `data` (type 1, 0x7800 B; `version` = "loader-$-@20251202-$7033eef"). Upload =
`data` + image file `isd_config.ini` (0x2D3 B) zero-padded to 512, via `FB 06 <addr BE32> <0x200 BE16> 00
<crc16 LE> …` to 0x103000+, `FD 07` read-back of each block, `FB 08 00 10 30 00 00 01` (jump, arg 1).

**UFW**: header 0x40 + 12 × 0x50-byte entries (`jl_lfsr(·,0xFFFF)` each): type, idx, crc16, off, len,
aligned len, then u32 fields (… flash addr, region size) and a name. Record data is either RAW (crc
matches file bytes) or **encrypted with `jl_lfsr` per 32-B chunk, key `0xF181 ^ (file_offset >> 2)`**
(same key in CYAN, standard and JLdfuInit files). W4 CYAN V1.30:
type 0x00 image→0x0 (RAW, 0x34D000) · 0x32 `LOGOPACKRES`→0xDCD000 (region 0x32000) ·
0x32 `UIPACKRES`→0xDFF000 (region 0x200000) · 0x37/0x34/0xFB/0xA1 metadata (not flashed) ·
0x64 `sd_update2.bin` (not flashed) · 0xFF trailer.
Image file table at image+0x20 (32-B entries, `jl_lfsr(·,0xFFFF)`): `uboot.boot` 0xA0, `isd_config.ini`
0x4630 (0x2D3), `app_dir_head` 0x5000, `key_mac` 0xFFF000 (never touched). Image header [0x10:0x20] =
product ID `AC792N_W4_CYAN` (variant check).

**Session sequence after the jump** (loader stage, all scrambled):
F5 01 handshake → FC 0A (flash ID: type 3 SPI NOR, ID 0xEF4018 W25Q128) → FC 14 (buffer 0x8000) →
FC 85 out 256 = `crc16(isd_config[:32]) LE + isd_config[:32] + zeros` → FC 86 in 512 = 4 B + current
flash header (**compare product ID** before writing) → FC 0A, FC 14, FC 84 (in 16, rejected: CHECK
CONDITION 05/24) → FD 05 read 0x0+0x4000 → markers: for sectors 0x5000, 0x0…0x4000, 0x5000: FB 01 erase 4K, FC 13 blank check, FB 04 76-B
marker at +0x80 (template `05 11 25 20 06 70 ff×6 00×4 00 10 00 00` + product ID + ff…, sent plain since
len%16≠0), FC 13 → erase 0x6000–0xE18000 (4K to 64K boundary, FB 00 64K blocks, 4K tail; each + FC 13
blank checks of ≤0x8000) → write flash image 0x6000–0xE18000 in 0x8000 chunks (image, 0xFF fill,
LOGOPACKRES, 0xFF, UIPACKRES; image bytes 0x34CFF0..F6 (image end − 16) patched to `dll\0 20\0`) → boot area: erase
0x0–0x5000, write image[0:0x5000]; erase 0x5000, write 0x5020–0x6000 → FC 13 verify all →
FB 04 image[0x5000:0x5020] (app_dir_head) → FC 13 verify all → **FC 0C 00 00 07 D0** (run app, 2 s).
FB 04 cdb: `<addr BE32> <len BE16> 00 <crc16 BE> …` (CRC of the plain data); FC 13 cdb `<addr> <len>` →
reply `fc 13 <crc16 BE>`. (FB 06 in the ROM stage is the odd one out: its CRC is little-endian.)

**Earlier open questions, now answered by the capture:** CDB mode = scrambled after the jump (plain in
the ROM stage); the handshake is F5 01 (JLDGAUTH wasn't seen on the wire); the full command sequence is
above; the software exit is FC 0C, and pressing and holding the power button also leaves update mode.

### JieLi details settled while building `jldfu` (2026-12-18)
- **Marker** (76 B, DLL code at 0x10121ef7): `u32 0x20251105`, `u16 CRC16(marker[6:0x4C])`, ff×6,
  `u32 0`, `u32 0x1000`, then a 28-byte product field: image[0x10:0x20] with trailing 0xFF turned
  into 0x00 (FUN_100e3430), bytes 16..26 0xFF, byte 27 = 0 (the code that parses the type-0 record).
  Written at +0x80 of sectors 0x5000, 0x0…0x4000, 0x5000.
- **Tool stamp**: a DLL global built at load time (FUN_10129ef0): `"dll\0"` + 2 version chars `"20\0"`.
  Its first 8 bytes are written over image[len−16 : len−8], which is 0xFF in the `.ufw`.
- **FC 86** reply = 4 bytes + flash header (0x20) + the image file table **from entry 2 on**; it is not
  a contiguous flash read. To identify the device, use the FD 05 read of 0x0+0x4000 instead: header
  product ID at 0x10, or if the header is blank (interrupted update), the marker at 0x80.
- **Command counter**: the recording has two gaps (0x135→0x137, 0x138→0x13A), each right after a
  Windows TEST UNIT READY. The other 142 TURs cause no gap, so these were most likely the DLL retrying
  a command. The loader accepts the gaps, so it does not require consecutive counters.
- **UFW record table** fields: +0x1C flash address, +0x20 region size, +0x24 name, +0x40 file name
  (flash.bin, info.log, uboot.version, LOGOPACKRES, UIPACKRES, isd_config.ini, ota.bin, script.ver,
  version.ver, farg.cfg, blimit.bin, tail.bin). Only flash.bin (type 0, at 0) and type-0x32 packs
  are written. The flash end is the end of the last pack, rounded up to 4 KB (0xE18000 for the W4).
- **JLFV** (loader container): header `"JLFV" u16 u16 u32 total u32 count u32 3`; 32-byte entries
  `u16 type, u16 CRC16, u32 offset, u32 length, u32 flags, name[16]`.
- JL.exe's probe uploads the loader with `JLdfuInit.ufw`'s isd_config.ini (variant AC792N_STORY). Its
  first 32 bytes, the part FC 85 sends, equal the W4 firmware's.
- Implemented in `jldfu` (`jl_update.py`). `tests/test_jl_oracle.py` replays the recording:
  every one of the 2,241 vendor commands matches, with 14.8 MB of identical ciphertext.

### First DAC flash with jl_update.py (W4 CYAN, 1.30 to 1.30, 2026-12-19)
`enter-dfu` (v2 HID report) then `flash` on the real W4: 147 s, 2,242 SCSI commands, every CRC check
passed. Only two non-OK results: FC 84 rejected with sense 05/24 as in HiBy's run, and FC 0C ending in
a USB protocol error as the chip restarted. The W4 re-enumerated as 32bb:0004 and reported 1.30. A few
seconds later it was gone from USB, then showed up again as a new device later. Whether a replug was
needed isn't recorded. Afterwards: name HiBy W4 CYAN, MCU AC7923B, firmware 1.30, read with
hiby_probe.py on the 1.30 layout.

### JieLi's AC792N SDK and docs (read 2026-12-19, for recovery options)
Sources: gitee.com/Jieli-Tech/fw-AC792_SDK (branch release/AC792N_SDK_V3, Apache-2.0), its doc/ folder,
and doc.zh-jieli.com/Tools/zh-cn/dev_tools/forced_upgrade/.
- Platform `wl83` covers AC7921A–AC7926A, including the W4's AC7923B. Toolchain: JieLi clang
  (/opt/jieli/pi32v2), Linux supported. Boot code (`uboot.boot`) and the RAM loader (`wl83loader.bin`)
  ship as binaries only.
- The SDK's own download command matches what we reverse engineered: `isd_download isd_config.ini -gen2
  -tonorflash -dev wl83 -boot 0x103000 -div1 -wait 300 -uboot uboot.boot -app app.bin ... -output-ufw`.
  The default isd_config has `CHIP_NAME=AC792N`, `PID=AC792N_STORY`, `VID=0.01`, the same fields our
  variant check reads. Reserved areas have `_OPT` 0 = erase on download, 1 = don't touch, 2 = protect.
- The Windows download script can pass a customer key (`-key JL_792N-XXXX.key`, or `-key1/-mkey`). That
  suggests products can be keyed, which would explain the encrypted-looking image. If the W4 is keyed,
  custom boot code would need HiBy's key (inference).
- ROM stub table (`maskrom_stubs.ld`): active entries include `dec_isd_cfg_ini` and SM4/PBKDF2-SM3
  crypto. `usb_slave_mode` (0xf9fb8), `chip_reset` and AES are listed but commented out. The loader
  RAM area is 0x103000–0x11f100, matching the upload address.
- Forced upgrade: JieLi sells a "forced upgrade tool 4.0" USB dongle placed between PC and device. It
  resets the chip (power cut, or the user presses the device's button) and sends a "usbkey" handshake
  on the USB lines during reset, which puts the ROM in download mode. Other handshakes: ispkey, and
  uartkey on LDOIN (newer chips) or PB05. The pages name other chips (BR28, AC697x, AC608N) and not
  the AC792N, so support for it is unconfirmed. Dev boards instead have a burn key held at power-on;
  the pin isn't named in the README, the dev-board manual or the hardware design guide (it would be
  in the board schematics, not read). The guide confirms the chip runs from an external SPI flash.
- "OTA file in internal flash triggers entry into loader" (doc/文档): the app writes an `ota.bin`
  loader to a reserved flash area and calls `update_push_inflash_loader_handle(ota_addr, opt, priv)`.
  That stores upgrade parameters in flash, and in RAM if opt != 0. After a reboot, boot code runs the
  loader instead of the app until `update_parm_push_inflash_loader_clear()` is called after a
  successful update. The loader gets norflash read/write/erase APIs. The W4's `.ufw` carries an
  `ota.bin` record (type 0x64), which HiBy's USB tool doesn't flash.
- JieLi's AC792N development guide (doc.zh-jieli.com KDocs, "AC792N开发-入门到进阶开发指导文档") and its
  system-update page (doc.zh-jieli.com/AC792/zh-cn/wifi_video_master/module_example/system/update.html):
  boot chain is maskrom, uboot, then the app. App-driven upgrades come in two kinds. Double bank: the new
  image goes to a second code area and an interrupted upgrade keeps the old one running. Single bank:
  an `otaloader` (`ota.bin` plus `sd_update2.bin`) is written to flash, and uboot checks an upgrade
  record on every reset and runs otaloader until the upgrade finishes. The guide warns that an
  interrupted single-bank upgrade leaves the device unbootable until a successful re-upgrade. The W4's
  `.ufw` carries both `ota.bin` and `sd_update2.bin`, so its firmware was likely built single-bank
  (inference). That concerns upgrades run by the app; the USB bootloader path we use isn't covered.
  Customer keys are optional per product: `-key JL_792N-XXXX.key`, or `-key1`/`-mkey` "secondary keys",
  with which "the SDK does not run without authorisation". Whether the W4 is keyed is unknown.
  Nothing found on forced-download entry, D+/D- conditions or the WL83UBOOT device. Unread pages that
  may cover it: 7.44 "UBOOT使用说明" (UBOOT usage), 7.1 power on/off, FAQ 7.2.2 "PD8 pulled high at
  power-on causes an abnormal reset" (PD8 may be a strap pin, unconfirmed).
- JieLi's power on/off page (doc.zh-jieli.com/AC792/zh-cn/wifi_video_master/module_example/system/
  power_on_off.html) and UBOOT page (…/system/UBOOT使用说明.html): every power-on, wake-up and reset
  goes maskrom, then uboot, then app. The firmware-burn port is HUSB DP/DM, which maskrom unlocks.
  Reset sources include a hardware long-press reset (PINR): times of 1/2/4/8/16 s on any IO except PF/PR, and
  "PD01 … enables long-press reset by default" in hardware. The W4's 10-second power hold is probably
  this, which would reset the chip even with hung firmware (inference). PD08 is MCLR, an active-low
  reset input pulled up at power-on and disabled by the latest SDK's uboot. It isn't a boot-mode pin.
  A FAQ notes that after soft-off a device may fail "to enter download mode" on power-up, consistent
  with maskrom checking for the forced-upgrade handshake on USB at reset. No page documents a GPIO,
  key or app flag that makes uboot enter USB download mode, or a fallback when the app is invalid.
  Uboot variants in the SDK: uboot.boot, uboot.boot_debug, uboot_no_ota.boot(_debug).
- Entering download mode, from JieLi's quick start (doc.zh-jieli.com/AC792/zh-cn/wifi_video_master/
  getting_started/preparation/update.html, section 1.3 "USB下载程序"): on the dev board, hold the
  `update` key while switching power off, power on again, release. The PC then shows a drive and the
  disk "WL83 UBOOT1.00 USB Device", the same identity as the W4's 4c4a:2942 bootloader. Other ways:
  a blank chip or flash enters download mode by itself when USB is plugged in. For external-flash
  packages, short the flash's MISO to GND, plug in USB and power on, then remove the short. For
  internal-flash packages, use JieLi's forced-upgrade tool. Firmware with USB slave mode can switch
  to download mode while running, which is what HiBy's enter-DFU command does. So a W4 whose
  firmware won't start has a documented way back in, if its 16 MB flash is a separate chip: open it,
  hold the flash's DO/MISO line (pin 2 on an 8-pin W25Q128) to GND through a reset, then release.
  Whether the AC7923B's flash is external or in-package isn't confirmed. JieLi's chip selection
  table (doc/硬件资料/AC792N系列芯片选型表 xlsx in the SDK) or a look inside the W4 would tell.
  The crypto page (system/crypto.html) only covers AES/SHA acceleration, nothing on firmware keys.
- `sdk/cpu/wl83/tools/wl83loader.bin` (36,032 bytes, sha256 b2a48064…0461) is a JLFV container like
  the DLL's LOADER resource, but without the DLL's outer per-32-byte layer. Its `data` entry is version
  `loader-$-@20260402-$6d2be1e`, 0x8C00 bytes (sha256 56bc163b…). HiBy's DLL has
  `loader-$-@20251202-$7033eef`, 0x7800 bytes. They are different builds and don't share a common
  prefix. Whether the newer loader speaks the same protocol to our host code is untested. Upload with
  the W4's isd_config is 0x9000 bytes, RAM 0x103000–0x10C000, inside the loader area that ends at
  0x11F100. `jl_update.py info --loader FILE` can try it read-only; its hash is pinned in
  `loader.EXPERIMENTAL_LOADERS`, and `flash` has no such option.
  Tried on the real W4 on 2026-12-19, read-only. The 72-block upload, the read-back and the jump all worked,
  and F5 01 returned 256 bytes that decode with the no-session scheme. The FC 0A reply was a normal 16
  bytes, but it deciphers to garbage with our session keys. So the newer loader keeps the command
  framing and handshake but derives its session keys or reply cipher differently. Supporting it would
  mean reverse engineering a host tool that knows the new scheme, such as the SDK's isd_download.exe
  (the ROM stub table lists SM4 and PBKDF2-HMAC-SM3).

### W4 DAC firmware 1.30 on real hardware (2026-12-18, `jl_update.py`)
- 1.30 changed the DAC's USB layout: interfaces 0–2 audio, **#3 vendor HID (usage page FF32,
  report IDs 5 feature / 6 out / 7 in, interrupt endpoint 0x81, usbhid bound, hidraw node)**,
  #4 consumer control. Under 1.00 the control interface was #2 with no endpoint.
- 1.30 speaks **hiby_hid v2**: cmd 6 → `05 06000000 00 02 00 …` (status 0, version 2.0), BE16 XOR
  checksum at 0x3C. Requests without the v2 checksum get status 8 (ERROR_CHECKSUM). Info:
  `{"0":"HiBy W4 CYAN"}`, `{"1":"AC7923B"}`, `{"3":"1.30"}` at byte 6.
- `jl_update.py enter-dfu` (v2 report `05 ff55bbaa …` with checksum 0xBE at [0x3D]) switched the W4
  to the bootloader (`4c4a:2942`). `jl_update.py info` then ran the loader. It reported flash type 3
  id EF4018, buffer 0x8000, variant AC792N_W4_CYAN, and FC 84 was rejected with sense 05/24 as in
  HiBy's run. usbfs bulk-only transport works as a normal user with the uaccess rule.

## 8. Linux tool layout
1. hiby_hid (sections 2 and 3): done, in `hiby_probe.py` (read-only) and `jldfu/dacmode.py`. Python with
   usbfs control transfers instead of hidapi, because under DAC firmware 1.00 the control interface has
   no endpoint and the kernel creates no hidraw node for it.
2. QCC back-end: done (`qccdfu`, section 4a), over hidraw.
3. Airoha back-end: not started. RE `UsbHidDfuTask` in btapi.dll, or try airoha.exe under Wine first.
4. JieLi back-end: done (`jldfu`). It speaks bulk-only transport over usbfs instead of
   SG_IO, because SG_IO refuses vendor opcodes without CAP_SYS_RAWIO.
5. udev rules: done (`70-hiby.rules`). usbfs access for the hiby_hid devices (32bb:0004, 22e1:f00a–f00e,
   3302:51c0) and the JieLi bootloader (4c4a:2942), hidraw access for the Qualcomm devices.

Key function addresses (hibydfutools.exe): packet build `0x140003ad0`, send+recv `0x140004170`,
response check `0x140004710`, protocol discovery `0x140004c50`, info query `0x140003830`,
device table `0x14000a900`, JL legacy table `0x1400092a0`, JL detection `0x140008fd0`,
helper launch `0x14001bcf0`.
