"""Qualcomm upgrade file (.bin) structure check.

Layout: a chain of [tag(8)][length BE32][body] sections:
  APPUHDR5  header: device variant (8 chars), upgrade major/minor (BE16), compatibility lists ...
  PARTDATA  one per partition: partition number (BE32), then partition data
  APPUPFTR  footer: signature (256 bytes for RSA-2048), must be last
The device verifies the signature itself; this check only catches truncated or wrong files
before anything is sent. HidDfu.dll itself only checks the ".bin" extension.
"""
import struct
from dataclasses import dataclass, field


class UpgradeFileError(ValueError):
    pass


@dataclass
class Partition:
    partition: int
    offset: int
    length: int


@dataclass
class UpgradeFileInfo:
    magic: str
    variant: str
    major: int
    minor: int
    size: int
    partitions: list = field(default_factory=list)
    footer_len: int = 0


def parse_upgrade_file(data):
    data = bytes(data)
    if len(data) < 12 or not data.startswith(b"APPUHDR"):
        raise UpgradeFileError("not a Qualcomm upgrade file (expected APPUHDR header)")
    info = None
    off = 0
    while off < len(data):
        if off + 12 > len(data):
            raise UpgradeFileError(f"truncated section header at offset {off:#x}")
        tag = data[off:off + 8]
        (length,) = struct.unpack_from(">I", data, off + 8)
        body_off = off + 12
        if body_off + length > len(data):
            raise UpgradeFileError(f"truncated {tag.decode('latin-1')} section at offset {off:#x}")
        body = data[body_off:body_off + length]
        if info is None:
            if len(body) < 14:
                raise UpgradeFileError("APPUHDR header too short")
            major, minor = struct.unpack_from(">HH", body, 8)
            info = UpgradeFileInfo(magic=tag.decode("latin-1"),
                                   variant=body[:8].rstrip(b"\0").decode("latin-1"),
                                   major=major, minor=minor, size=len(data))
        elif tag == b"PARTDATA":
            if length < 4:
                raise UpgradeFileError(f"PARTDATA section at {off:#x} too short")
            info.partitions.append(Partition(struct.unpack_from(">I", body)[0], off, length))
        elif tag == b"APPUPFTR":
            info.footer_len = length
            if body_off + length != len(data):
                raise UpgradeFileError("data found after the APPUPFTR footer")
            return info
        else:
            raise UpgradeFileError(f"unknown section {tag!r} at offset {off:#x}")
        off = body_off + length
    raise UpgradeFileError("missing APPUPFTR footer (file incomplete?)")
