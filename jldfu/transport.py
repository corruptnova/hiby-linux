"""Transport interface used by jldfu.device: one SCSI command per call.

    execute(cdb: bytes (16), data_out: bytes | None = None, data_in_len: int = 0,
            timeout: float | None = None) -> bytes      # data-in stage (b"" for none/out)

Implementations: jldfu.usbfs.BotTransport (USB mass-storage bulk-only transport over usbfs),
tests/fake_jl.FakeJl (simulated device).
"""


class TransportError(OSError):
    """The command could not be delivered or answered (device gone, USB error, timeout).
    delivered is False when the device never received the command block."""

    def __init__(self, message, delivered=True):
        super().__init__(message)
        self.delivered = delivered


class CommandFailed(Exception):
    """The device answered with CHECK CONDITION."""

    def __init__(self, status, sense=b""):
        self.status, self.sense = status, bytes(sense)
        key = self.sense[2] & 0x0F if len(self.sense) > 2 else None
        asc = self.sense[12] if len(self.sense) > 12 else None
        super().__init__(f"command failed (status {status}, sense key {key}, ASC {asc})")
