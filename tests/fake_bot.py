"""USB bulk-only-transport device in front of a SCSI target (e.g. FakeJl), at the usbfs-call level."""
import errno
import struct

from jldfu.transport import CommandFailed, TransportError

EP_OUT, EP_IN = 0x01, 0x81
SENSE_NO_SENSE = bytes(18)


class FakeBotIo:
    def __init__(self, target, inquiry=b"WL83    UBOOT1.00       1.00"):
        self.target, self.inquiry = target, inquiry
        self.cbw = None
        self.out = bytearray()
        self.inq = b""
        self.status = None
        self.sense = SENSE_NO_SENSE
        self.calls = []
        self.halted = set()
        self.gone = False

    def _run(self):
        tag, dlen, flags, _, _ = struct.unpack_from("<IIBBB", self.cbw, 4)
        cdb = bytes(self.cbw[15:31])
        data_in = flags & 0x80
        try:
            if cdb[0] == 0x03:
                result, self.sense = self.sense[:dlen], SENSE_NO_SENSE
            elif cdb[0] == 0x12:
                result = (bytes([0x00, 0x80, 0x02, 0x02, 0x20, 0, 0, 0]) + self.inquiry)[:dlen]
            else:
                result = self.target.execute(cdb, None if data_in else bytes(self.out),
                                             dlen if data_in else 0, None)
            self.status = 0
        except CommandFailed as e:
            result, self.status, self.sense = b"", 1, e.sense.ljust(18, b"\0")[:18]
            if data_in and dlen:
                self.halted.add(EP_IN)          # real devices stall the data-in pipe here
        except TransportError:
            self.gone = True                    # accepted the command, then left the bus
            return
        assert len(result) <= dlen, "target returned more data than requested"
        self.inq = bytes(result) if data_in else b""
        self.residue = dlen - (len(result) if data_in else len(self.out))

    def bulk(self, ep, data_or_len, timeout_ms):
        self.calls.append((ep, data_or_len if isinstance(data_or_len, int) else len(data_or_len)))
        if self.gone:
            raise OSError(errno.ENODEV, "No such device")
        if ep in self.halted:
            raise OSError(errno.EPIPE, "Broken pipe")
        if ep == EP_OUT:
            data = bytes(data_or_len)
            if self.cbw is None:
                assert len(data) == 31 and data[:4] == b"USBC", "expected a CBW"
                self.cbw, self.out, self.status = data, bytearray(), None
                dlen, flags = struct.unpack_from("<IB", data, 8)
                if flags & 0x80 or dlen == 0:
                    self._run()
            else:
                self.out += data
                if len(self.out) == struct.unpack_from("<I", self.cbw, 8)[0]:
                    self._run()
            return len(data)
        n = data_or_len
        if self.inq:
            chunk, self.inq = self.inq[:n], self.inq[n:]
            return chunk
        assert self.status is not None, "CSW read before the command ran"
        tag = struct.unpack_from("<I", self.cbw, 4)[0]
        csw = struct.pack("<4sIIB", b"USBS", tag, max(self.residue, 0), self.status)
        self.cbw = None
        return csw[:n]

    def clear_halt(self, ep):
        self.halted.discard(ep)

    def reset_recovery(self):
        self.cbw, self.inq = None, b""
        self.halted.clear()
