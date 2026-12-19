"""Host side of the Qualcomm upgrade protocol, following CHidDfuDeviceApplication::DoDeviceUpgrade.

Sequence (fresh upgrade):
  connect -> SYNC_REQ(0x01020304) -> SYNC_CFM(resume=0) -> START_REQ -> START_CFM(status 0)
  START_DATA_REQ, then answer each DATA_BYTES_REQ(count, skip) with DATA([last_flag] + chunk)
  IS_VALIDATION_DONE_REQ until TRANSFER_COMPLETE_IND (IS_VALIDATION_DONE_CFM carries a retry delay)
  TRANSFER_COMPLETE_RES(0) -> device reboots into the new image
  reconnect -> SYNC_REQ -> SYNC_CFM(resume=3) -> START_REQ -> START_CFM
  PROCEED_TO_COMMIT(0) -> COMMIT_REQ -> COMMIT_CFM(0) -> COMPLETE_IND -> disconnect

The transport object must provide input_len / output_len / feature_len (report sizes including the
report ID byte), set_feature(bytes), write(bytes), read(timeout) -> bytes (raises TimeoutError), close().
"""
import time
from dataclasses import dataclass

from . import protocol as p

RESUME_NAMES = {0: "start", 1: "pre-validate", 2: "pre-reboot", 3: "post-reboot"}


class UpgradeError(Exception):
    def __init__(self, message, code=None):
        super().__init__(message)
        self.code = code


@dataclass
class Settings:
    read_timeout_s: float = 70.0        # HID_WAIT_TIME_MS
    abort_timeout_s: float = 5.0        # waiting for ABORT_CFM after Ctrl-C
    data_send_wait_s: float = 0.002     # HID_DATA_SEND_WAIT_TIME_MS
    validation_time_s: float = 60.0     # HID_VALIDATION_TIME_MS
    restart_delay_s: float = 60.0       # HID_RESTART_DELAY_SEC
    reconnect_attempts: int = 30
    reconnect_interval_s: float = 2.0
    post_reboot_sessions: int = 3


class Upgrader:
    def __init__(self, open_transport, device_present=None, *, settings=None, log=None,
                 progress=None, sleep=time.sleep, clock=time.monotonic):
        self._open_transport = open_transport
        self._device_present = device_present
        self.settings = settings or Settings()
        self._log = log or (lambda msg: None)
        self._progress = progress or (lambda pct: None)
        self._sleep = sleep
        self._clock = clock
        self.t = None
        self.connected = False

    # ---- public operations ------------------------------------------------------
    def query_version(self):
        """UPGRADE_HOST_VERSION_REQ -> (major, minor, config_version)."""
        self._open()
        try:
            self._connect()
            self._send(p.HOST_VERSION_REQ)
            msg = self._expect(p.HOST_VERSION_CFM)
            return p.be16(msg.payload, 0), p.be16(msg.payload, 2), p.be16(msg.payload, 4)
        finally:
            self._finish()

    def status(self):
        """Read-only: UPGRADE_SYNC_REQ -> resume point (0 nothing pending, 3 new image not committed)."""
        self._open()
        try:
            self._connect()
            return self._sync()
        finally:
            self._finish()

    def abort(self):
        """Clear an interrupted upgrade on the device (UPGRADE_ABORT_REQ / CFM)."""
        self._open()
        try:
            self._connect()
            self._send(p.ABORT_REQ)
            self._expect(p.ABORT_CFM)
        finally:
            self._finish()

    def upgrade(self, image):
        image = bytes(image)
        self._open()
        try:
            self._connect()
            resume = self._sync()
            if resume not in (p.RESUME_START, p.RESUME_POST_REBOOT):
                raise UpgradeError(
                    f"device is in the middle of an earlier upgrade (resume point {resume}, "
                    f"{RESUME_NAMES.get(resume, '?')}); run the 'abort' command first, then retry")
            self._start()
            if resume == p.RESUME_START:
                try:
                    self._transfer(image)
                    ended_with = self._validate()
                except KeyboardInterrupt:
                    self._log("interrupted: aborting the upgrade on the device")
                    self._abort_quietly()
                    raise
                if ended_with == p.SELF_COMPLETE_IND:
                    self._log("device validated the image and will finish the upgrade itself; "
                              "waiting for it to reboot")
                    self._finish()
                else:
                    self._log("transfer complete, device is rebooting into the new image")
                    self._send(p.TRANSFER_COMPLETE_RES, b"\x00")
                    self.connected = False
                    self._close()
                self._wait_for_reboot()
                resume = self._reconnect_and_sync()
                if ended_with == p.SELF_COMPLETE_IND and resume == p.RESUME_START:
                    self._send(p.HOST_VERSION_REQ)
                    msg = self._expect(p.HOST_VERSION_CFM)
                    version = (p.be16(msg.payload, 0), p.be16(msg.payload, 2), p.be16(msg.payload, 4))
                    self._log(f"device committed the new image itself, now running "
                              f"{version[0]}.{version[1]:02d}")
                    return version
                if resume != p.RESUME_POST_REBOOT:
                    raise UpgradeError(
                        f"device came back after reboot at resume point {resume} instead of 3 "
                        "(post-reboot); the new image was probably not accepted. "
                        "Check the running version with the 'info' command.")
                self._start()
            else:
                self._log("device already rebooted into the new image; committing")
            self._commit()
            self._log("upgrade committed")
            return None
        finally:
            self._finish()

    # ---- protocol steps -----------------------------------------------------------
    def _connect(self, retry=True):
        self.t.set_feature(p.connection_request(self.t.feature_len))
        report = self._read_input()
        status = report[2] if len(report) > 2 else None
        if status == 0:
            self.connected = True
            return
        if status == 2 and retry:
            self._log("device reports an existing connection; reconnecting")
            self.t.set_feature(p.disconnection_request(self.t.feature_len))
            return self._connect(retry=False)
        raise UpgradeError("connection refused by device: "
                           + p.CONNECTION_STATUS_NAMES.get(status, f"status {status}"))

    def _sync(self):
        self._send(p.SYNC_REQ, p.FILE_IDENTIFIER.to_bytes(4, "big"))
        msg = self._expect(p.SYNC_CFM)
        resume = msg.payload[0] if msg.payload else None
        ident = p.be32(msg.payload, 1)
        if ident != p.FILE_IDENTIFIER:
            raise UpgradeError(f"unexpected file identifier 0x{ident:08x} in UPGRADE_SYNC_CFM")
        self._log(f"sync ok, resume point {resume} ({RESUME_NAMES.get(resume, '?')})")
        return resume

    def _start(self):
        self._send(p.START_REQ)
        msg = self._expect(p.START_CFM)
        if msg.payload and msg.payload[0] != 0:
            raise UpgradeError(f"UPGRADE_START_CFM reported failure status {msg.payload[0]}")

    def _transfer(self, image):
        total = len(image)
        chunk = p.data_chunk_size(self.t.output_len)
        pos, last_pct = 0, -1
        self._send(p.START_DATA_REQ)
        while True:
            msg = self._expect(p.DATA_BYTES_REQ)
            count, skip = p.be32(msg.payload, 0), p.be32(msg.payload, 4)
            if count == 0:
                raise UpgradeError("device requested 0 bytes")
            pos += skip
            while count:
                data = image[pos:pos + min(chunk, count)]
                if not data:
                    raise UpgradeError("device requested data beyond the end of the file")
                pos += len(data)
                count -= len(data)
                last = pos >= total
                self._send(p.DATA, bytes([1 if last else 0]) + data)
                pct = pos * 100 // total
                if pct != last_pct:
                    last_pct = pct
                    self._progress(pct)
                if last:
                    return
                if count:
                    self._sleep(self.settings.data_send_wait_s)

    def _validate(self):
        """Returns TRANSFER_COMPLETE_IND (host drives reboot + commit) or SELF_COMPLETE_IND."""
        deadline = self._clock() + self.settings.validation_time_s
        while True:
            self._send(p.IS_VALIDATION_DONE_REQ)
            msg = self._read_message()
            if msg.opcode in (p.TRANSFER_COMPLETE_IND, p.SELF_COMPLETE_IND):
                return msg.opcode
            if msg.opcode != p.IS_VALIDATION_DONE_CFM:
                self._unexpected(msg, p.TRANSFER_COMPLETE_IND)
            if self._clock() >= deadline:
                raise UpgradeError("device failed to validate data")
            delay_ms = p.be16(msg.payload, 0)
            self._log(f"device is validating the image, retry in {delay_ms} ms")
            self._sleep(delay_ms / 1000)

    def _commit(self):
        self._send(p.PROCEED_TO_COMMIT, b"\x00")
        self._expect(p.COMMIT_REQ)
        self._send(p.COMMIT_CFM, b"\x00")
        self._expect(p.COMPLETE_IND)

    def _wait_for_reboot(self):
        if self._device_present is None:
            return
        deadline = self._clock() + self.settings.restart_delay_s
        while self._clock() < deadline and self._device_present():
            self._sleep(1.0)

    def _reopen_after_reboot(self):
        last_error = None
        for attempt in range(1, self.settings.reconnect_attempts + 1):
            if self._device_present is None or self._device_present():
                try:
                    self._open()
                    self._log(f"reconnected after reboot (attempt {attempt})")
                    return
                except OSError as e:
                    last_error = e
            self._sleep(self.settings.reconnect_interval_s)
        raise UpgradeError(f"device did not come back after reboot ({last_error}). It will keep "
                           "running the old firmware until an upgrade is committed.")

    def _reconnect_and_sync(self):
        """Reopen after a reboot and sync. The W4 BT re-enumerated twice, 4 s apart, so a session
        that dies right after reconnecting is retried rather than treated as a failure."""
        for attempt in range(1, self.settings.post_reboot_sessions + 1):
            self._reopen_after_reboot()
            try:
                self._connect()
                return self._sync()
            except (OSError, UpgradeError) as e:
                if attempt == self.settings.post_reboot_sessions:
                    raise UpgradeError(f"could not talk to the device after its reboot: {e}")
                self._log(f"device went away again after reconnecting ({e}); waiting")
                self.connected = False
                self._close()
                self._wait_for_reboot()

    def _abort_quietly(self):
        try:
            self._send(p.ABORT_REQ)
            for _ in range(16):
                if self._read_message(self.settings.abort_timeout_s).opcode == p.ABORT_CFM:
                    break
        except (OSError, UpgradeError):
            pass

    # ---- transport helpers --------------------------------------------------------
    def _open(self):
        self.t = self._open_transport()
        self.connected = False

    def _close(self):
        if self.t is not None:
            self.t.close()
            self.t = None

    def _finish(self):
        if self.t is not None and self.connected:
            try:
                self.t.set_feature(p.disconnection_request(self.t.feature_len))
            except OSError:
                pass
            self.connected = False
        self._close()

    def _send(self, opcode, payload=b""):
        self.t.write(p.encode_message(opcode, payload, self.t.output_len))

    def _read_input(self, timeout=None):
        """Next input report with the upgrade report ID; one deadline covers any skipped reports."""
        timeout = self.settings.read_timeout_s if timeout is None else timeout
        deadline = self._clock() + timeout
        while True:
            remaining = deadline - self._clock()
            if remaining <= 0:
                raise UpgradeError(f"no response from device within {timeout:g} s")
            try:
                report = self.t.read(timeout=remaining)
            except TimeoutError:
                raise UpgradeError(f"no response from device within {timeout:g} s")
            if report and report[0] == p.INPUT_REPORT_ID:
                return report

    def _read_message(self, timeout=None):
        """Next non-empty upgrade message; one deadline covers empty or foreign reports."""
        timeout = self.settings.read_timeout_s if timeout is None else timeout
        deadline = self._clock() + timeout
        while True:
            remaining = deadline - self._clock()
            if remaining <= 0:
                raise UpgradeError(f"no response from device within {timeout:g} s")
            try:
                msg = p.decode_message(self._read_input(remaining))
            except ValueError as e:
                raise UpgradeError(f"malformed report from device: {e}")
            if msg is not None:
                return msg

    def _expect(self, opcode):
        msg = self._read_message()
        if msg.opcode != opcode:
            self._unexpected(msg, opcode)
        return msg

    def _unexpected(self, msg, expected):
        if msg.opcode == p.ERROR_IND:
            code = p.be16(msg.payload, 0)
            try:
                self._send(p.ERROR_RES, code.to_bytes(2, "big"))
            except OSError:
                pass
            self._finish_connection_only()
            raise UpgradeError(f"device reported error 0x{code:02x} ({p.error_name(code)})", code)
        raise UpgradeError(f"unexpected {p.opcode_name(msg.opcode)} from device "
                           f"(expected {p.opcode_name(expected)})")

    def _finish_connection_only(self):
        if self.connected:
            try:
                self.t.set_feature(p.disconnection_request(self.t.feature_len))
            except OSError:
                pass
            self.connected = False
