"""Test double: the device side of Qualcomm's upgrade-over-HID protocol.

Behaviour follows what HidDfu.dll expects from the chip (see docs/PROTOCOL_NOTES.md):
connection status in byte 2 of an input report, SYNC_CFM with resume point + file id,
DATA_BYTES_REQ(count, skip), IS_VALIDATION_DONE_CFM(delay) / TRANSFER_COMPLETE_IND,
reboot after TRANSFER_COMPLETE_RES, then COMMIT_REQ / COMPLETE_IND after the reboot.
"""
from collections import deque

from qccdfu import protocol as p


class FakeTransport:
    def __init__(self, dev):
        self.dev = dev
        self.input_len = dev.input_len
        self.output_len = dev.output_len
        self.feature_len = dev.feature_len
        self.alive = True
        self.closed = False

    def _check(self):
        if not self.alive:
            raise OSError("device gone")

    def set_feature(self, data):
        self._check()
        assert len(data) == self.feature_len, f"feature report length {len(data)}"
        self.dev.on_feature(bytes(data))

    def write(self, data):
        self._check()
        assert len(data) == self.output_len, f"output report length {len(data)}"
        self.dev.on_output(bytes(data))

    def read(self, timeout):
        self._check()
        if not self.dev.queue:
            raise TimeoutError("no input report")
        return self.dev.queue.popleft()

    def close(self):
        self.closed = True


class FakeQccDevice:
    def __init__(self, image_len, *, report_len=64, block=1000, skips=None,
                 validation_delays=1, validation_delay_ms=100, connect_statuses=(),
                 resume_point=p.RESUME_START, post_reboot_resume=p.RESUME_POST_REBOOT,
                 version=(1, 30, 1), error_on=None, sync_id=p.FILE_IDENTIFIER,
                 reboot_absent_checks=2, failed_opens_after_reboot=0,
                 self_complete=False, self_complete_resume=p.RESUME_START, new_version=None,
                 extra_reboots=0):
        self.image_len = image_len
        self.input_len = self.output_len = self.feature_len = report_len
        self.block = block
        self.skips = dict(skips or {})
        self.validation_delays = validation_delays
        self.validation_delay_ms = validation_delay_ms
        self.connect_statuses = deque(connect_statuses)
        self.resume_point = resume_point
        self.post_reboot_resume = post_reboot_resume
        self.version = version
        self.error_on = error_on          # (opcode, error_code)
        self.sync_id = sync_id
        self.reboot_absent_checks = reboot_absent_checks
        self.failed_opens_after_reboot = failed_opens_after_reboot

        # Newer Qualcomm firmware (seen on the W4 BT, fw 1.13): after validation it answers
        # with opcode 0x22 and then reboots, swaps and commits by itself once the host disconnects.
        self.self_complete = self_complete
        self.self_complete_resume = self_complete_resume
        self.new_version = new_version
        self.pending_self_reboot = False
        self.extra_reboots = extra_reboots     # vanish again right after the first re-enumeration

        self.queue = deque()
        self.events = []                  # ("feature", cmd) / ("msg", opcode, payload)
        self.chunks = []                  # (absolute position, data, last_flag)
        self.pos = 0
        self.outstanding = 0
        self.requests = 0
        self.connected = False
        self.rebooting = False
        self.reboots = 0
        self.committed = False
        self.transport = None
        self.opens = 0

    # --- what the upgrader's open_transport / device_present callables see -------
    def open(self):
        self.opens += 1
        if self.rebooting:
            raise OSError("not enumerated yet")
        if self.failed_opens_after_reboot and self.reboots:
            self.failed_opens_after_reboot -= 1
            raise OSError("hidraw node not ready")
        self.transport = FakeTransport(self)
        return self.transport

    def device_present(self):
        if self.rebooting:
            if self.reboot_absent_checks > 0:
                self.reboot_absent_checks -= 1
                return False
            self.rebooting = False
        return True

    # --- helpers -----------------------------------------------------------------
    def opcodes_sent(self):
        return [e[1] for e in self.events if e[0] == "msg"]

    def received_image(self):
        return b"".join(data for _, data, _ in self.chunks)

    def _reply(self, opcode, payload=b""):
        report = bytearray(self.input_len)
        report[0] = p.INPUT_REPORT_ID
        report[1] = len(payload) + 3
        report[2] = opcode
        report[3:5] = len(payload).to_bytes(2, "big")
        report[5:5 + len(payload)] = payload
        self.queue.append(bytes(report))

    def _request_more(self):
        n = min(self.block, self.image_len - self.pos)
        skip = self.skips.pop(self.requests, 0)
        self.requests += 1
        self.pos += skip
        n = min(n, self.image_len - self.pos)
        self.outstanding = n
        self._reply(p.DATA_BYTES_REQ, n.to_bytes(4, "big") + skip.to_bytes(4, "big"))

    # --- host -> device ----------------------------------------------------------
    def on_feature(self, data):
        assert data[0] == p.FEATURE_REPORT_ID and data[1] == 0x01
        if self.extra_reboots and self.reboots:
            self.extra_reboots -= 1
            self.rebooting = True
            self.reboot_absent_checks = 2
            self.transport.alive = False
            raise OSError("device disconnected")
        cmd = data[2]
        self.events.append(("feature", cmd))
        if cmd == p.HID_CMD_CONNECTION_REQ:
            status = self.connect_statuses.popleft() if self.connect_statuses else 0
            report = bytearray(self.input_len)
            report[0] = p.INPUT_REPORT_ID
            report[1] = 1
            report[2] = status
            self.queue.append(bytes(report))
            self.connected = status == 0
        elif cmd == p.HID_CMD_DISCONNECT_REQ:
            self.connected = False
            if self.pending_self_reboot:
                self.pending_self_reboot = False
                self._reboot(self.self_complete_resume)
                if self.self_complete_resume == p.RESUME_START:
                    self._apply_commit()

    def _reboot(self, resume):
        self.reboots += 1
        self.rebooting = True
        self.connected = False
        self.resume_point = resume
        self.queue.clear()
        if self.transport:
            self.transport.alive = False

    def _apply_commit(self):
        self.committed = True
        self.resume_point = p.RESUME_START
        if self.new_version:
            self.version = self.new_version

    def on_output(self, data):
        assert data[0] == p.OUTPUT_REPORT_ID
        assert self.connected, "message sent while not connected"
        n = int.from_bytes(data[3:5], "big")
        assert data[1] == n + 3
        opcode, payload = data[2], data[5:5 + n]
        self.events.append(("msg", opcode, payload))

        if self.error_on and opcode == self.error_on[0]:
            self._reply(p.ERROR_IND, self.error_on[1].to_bytes(2, "big"))
            self.error_on = None
            return

        if opcode == p.SYNC_REQ:
            assert payload == p.FILE_IDENTIFIER.to_bytes(4, "big")
            self._reply(p.SYNC_CFM, bytes([self.resume_point]) + self.sync_id.to_bytes(4, "big") + b"\x03")
        elif opcode == p.START_REQ:
            self._reply(p.START_CFM, b"\x00\x00\x64")
        elif opcode == p.START_DATA_REQ:
            self._request_more()
        elif opcode == p.DATA:
            last, chunk = payload[0], payload[1:]
            assert 0 < len(chunk) <= self.outstanding, "host sent more than requested"
            self.chunks.append((self.pos, bytes(chunk), last))
            self.pos += len(chunk)
            self.outstanding -= len(chunk)
            if self.outstanding == 0 and self.pos < self.image_len:
                self._request_more()
        elif opcode == p.IS_VALIDATION_DONE_REQ:
            if self.validation_delays:
                self.validation_delays -= 1
                self._reply(p.IS_VALIDATION_DONE_CFM, self.validation_delay_ms.to_bytes(2, "big"))
            elif self.self_complete:
                self.pending_self_reboot = True
                self._reply(0x22)
            else:
                self._reply(p.TRANSFER_COMPLETE_IND)
        elif opcode == p.TRANSFER_COMPLETE_RES:
            assert payload == b"\x00"
            self._reboot(self.post_reboot_resume)
        elif opcode == p.PROCEED_TO_COMMIT:
            assert payload == b"\x00"
            self._reply(p.COMMIT_REQ)
        elif opcode == p.COMMIT_CFM:
            assert payload == b"\x00"
            self._apply_commit()
            self._reply(p.COMPLETE_IND)
        elif opcode == p.HOST_VERSION_REQ:
            major, minor, cfg = self.version
            self._reply(p.HOST_VERSION_CFM, major.to_bytes(2, "big") + minor.to_bytes(2, "big") + cfg.to_bytes(2, "big"))
        elif opcode == p.ABORT_REQ:
            self.resume_point = p.RESUME_START
            self.pos = 0
            self._reply(p.ABORT_CFM)
        elif opcode == p.ERROR_RES:
            pass
        else:
            raise AssertionError(f"fake device got unexpected opcode {opcode:#x}")
