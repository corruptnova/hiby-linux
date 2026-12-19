"""Transport wrapper that logs every HID report in hex (F> feature, O> output, I< input)."""
import time

from . import protocol as p


def _hex(b):
    return " ".join(f"{x:02x}" for x in b)


class TracingTransport:
    def __init__(self, inner, out, clock=time.monotonic):
        self.inner = inner
        self.out = out
        self.clock = clock
        self.start = clock()
        self.input_len = inner.input_len
        self.output_len = inner.output_len
        self.feature_len = inner.feature_len

    def _line(self, text):
        self.out.write(f"{self.clock() - self.start:9.3f} {text}\n")
        if hasattr(self.out, "flush"):
            self.out.flush()

    def _report(self, tag, data, keep):
        b = bytes(data)
        if tag == "O>" and len(b) > 5 and b[2] == p.DATA:
            n = p.be16(b, 3) - 1
            text = f"{_hex(b[:6])} ... ({n} data bytes, last={b[5]})"
        else:
            end = len(b.rstrip(b"\0"))
            end = max(end, min(keep, len(b)))
            text = _hex(b[:end]) + (f" (+{len(b) - end} zero bytes)" if end < len(b) else "")
        self._line(f"{tag} {text}")

    def set_feature(self, data):
        self._report("F>", data, 3)
        self.inner.set_feature(data)

    def write(self, data):
        self._report("O>", data, 5)
        self.inner.write(data)

    def read(self, timeout):
        try:
            data = self.inner.read(timeout)
        except TimeoutError:
            self._line("I< timeout")
            raise
        self._report("I<", data, 5)
        return data

    def close(self):
        self._line("close")
        self.inner.close()
