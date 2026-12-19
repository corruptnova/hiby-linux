"""Qualcomm "upgrade" protocol over HID, as implemented by HidDfu.dll (BlueSuite 3.2.1).

Framing (CUpgradeProtocolMsg / HidDfuSendMsg / HidDfuReceiveMsg):
  host -> device, output report:  [05][payload_len+3][opcode][payload_len BE16][payload][zero pad]
  device -> host, input report:   [06][len][opcode][payload_len BE16][payload][...]
  control, feature report 0x03:   [03][01][02] connect, [03][01][07] disconnect
Multi-byte fields inside payloads are big-endian.
"""
from dataclasses import dataclass

OUTPUT_REPORT_ID = 0x05
INPUT_REPORT_ID = 0x06
FEATURE_REPORT_ID = 0x03

HID_CMD_CONNECTION_REQ = 0x02
HID_CMD_DISCONNECT_REQ = 0x07

# Opcodes (CHidDfuDeviceApplication opcode map)
START_REQ = 0x01
START_CFM = 0x02
DATA_BYTES_REQ = 0x03
DATA = 0x04
ABORT_REQ = 0x07
ABORT_CFM = 0x08
TRANSFER_COMPLETE_IND = 0x0B
TRANSFER_COMPLETE_RES = 0x0C
PROCEED_TO_COMMIT = 0x0E
COMMIT_REQ = 0x0F
COMMIT_CFM = 0x10
ERROR_IND = 0x11
COMPLETE_IND = 0x12
SYNC_REQ = 0x13
SYNC_CFM = 0x14
START_DATA_REQ = 0x15
IS_VALIDATION_DONE_REQ = 0x16
IS_VALIDATION_DONE_CFM = 0x17
HOST_VERSION_REQ = 0x19
HOST_VERSION_CFM = 0x1A
ERROR_RES = 0x1F
# Not in HidDfu.dll's table. Sent by the HiBy W4 BT (QCC518x, fw 1.13) instead of
# TRANSFER_COMPLETE_IND after validation; the chip then rebooted, swapped and committed the new
# image by itself once the host disconnected (observed 2026-12-18, 1.13 -> 1.30). Seen on that one
# flash only, so its name and meaning are inferred, not confirmed.
SELF_COMPLETE_IND = 0x22

OPCODE_NAMES = {
    START_REQ: "UPGRADE_START_REQ", START_CFM: "UPGRADE_START_CFM",
    DATA_BYTES_REQ: "UPGRADE_DATA_BYTES_REQ", DATA: "UPGRADE_DATA",
    ABORT_REQ: "UPGRADE_ABORT_REQ", ABORT_CFM: "UPGRADE_ABORT_CFM",
    TRANSFER_COMPLETE_IND: "UPGRADE_TRANSFER_COMPLETE_IND",
    TRANSFER_COMPLETE_RES: "UPGRADE_TRANSFER_COMPLETE_RES",
    PROCEED_TO_COMMIT: "UPGRADE_PROCEED_TO_COMMIT", COMMIT_REQ: "UPGRADE_COMMIT_REQ",
    COMMIT_CFM: "UPGRADE_COMMIT_CFM", ERROR_IND: "UPGRADE_ERROR_IND",
    COMPLETE_IND: "UPGRADE_COMPLETE_IND", SYNC_REQ: "UPGRADE_SYNC_REQ",
    SYNC_CFM: "UPGRADE_SYNC_CFM", START_DATA_REQ: "UPGRADE_START_DATA_REQ",
    IS_VALIDATION_DONE_REQ: "UPGRADE_IS_VALIDATION_DONE_REQ",
    IS_VALIDATION_DONE_CFM: "UPGRADE_IS_VALIDATION_DONE_CFM",
    HOST_VERSION_REQ: "UPGRADE_HOST_VERSION_REQ", HOST_VERSION_CFM: "UPGRADE_HOST_VERSION_CFM",
    ERROR_RES: "UPGRADE_ERROR_RES",
    SELF_COMPLETE_IND: "opcode 0x22 (device completes the upgrade itself)",
}

ERROR_NAMES = {
    0x00: "UPGRADE_HOST_SUCCESS",
    0x01: "UPGRADE_HOST_OEM_VALIDATION_SUCCESS",
    0x10: "UPGRADE_HOST_ERROR_INTERNAL_ERROR_DEPRECATED",
    0x11: "UPGRADE_HOST_ERROR_UNKNOWN_ID",
    0x12: "UPGRADE_HOST_ERROR_BAD_LENGTH_DEPRECATED",
    0x13: "UPGRADE_HOST_ERROR_WRONG_VARIANT",
    0x14: "UPGRADE_HOST_ERROR_WRONG_PARTITION_NUMBER",
    0x15: "UPGRADE_HOST_ERROR_PARTITION_SIZE_MISMATCH",
    0x16: "UPGRADE_HOST_ERROR_PARTITION_TYPE_NOT_FOUND_DEPRECATED",
    0x17: "UPGRADE_HOST_ERROR_PARTITION_OPEN_FAILED",
    0x18: "UPGRADE_HOST_ERROR_PARTITION_WRITE_FAILED_DEPRECATED",
    0x19: "UPGRADE_HOST_ERROR_PARTITION_CLOSE_FAILED_DEPRECATED",
    0x1A: "UPGRADE_HOST_ERROR_SFS_VALIDATION_FAILED",
    0x1B: "UPGRADE_HOST_ERROR_OEM_VALIDATION_FAILED_DEPRECATED",
    0x1C: "UPGRADE_HOST_ERROR_UPDATE_FAILED",
    0x1D: "UPGRADE_HOST_ERROR_APP_NOT_READY",
    0x1E: "UPGRADE_HOST_ERROR_LOADER_ERROR",
    0x1F: "UPGRADE_HOST_ERROR_UNEXPECTED_LOADER_MSG",
    0x20: "UPGRADE_HOST_ERROR_MISSING_LOADER_MSG",
    0x21: "UPGRADE_HOST_ERROR_BATTERY_LOW",
    0x22: "UPGRADE_HOST_ERROR_INVALID_SYNC_ID",
    0x23: "UPGRADE_HOST_ERROR_IN_ERROR_STATE",
    0x24: "UPGRADE_HOST_ERROR_NO_MEMORY",
    0x25: "UPGRADE_HOST_ERROR_SQIF_ERASE",
    0x31: "UPGRADE_HOST_ERROR_BAD_LENGTH_TOO_SHORT",
    0x32: "UPGRADE_HOST_ERROR_BAD_LENGTH_UPGRADE_HEADER",
    0x33: "UPGRADE_HOST_ERROR_BAD_LENGTH_PARTITION_HEADER",
    0x34: "UPGRADE_HOST_ERROR_BAD_LENGTH_SIGNATURE",
    0x35: "UPGRADE_HOST_ERROR_BAD_LENGTH_DATAHDR_RESUME",
    0x38: "UPGRADE_HOST_ERROR_OEM_VALIDATION_FAILED_HEADERS",
    0x39: "UPGRADE_HOST_ERROR_OEM_VALIDATION_FAILED_UPGRADE_HEADER",
    0x3A: "UPGRADE_HOST_ERROR_OEM_VALIDATION_FAILED_PARTITION_HEADER1",
    0x3B: "UPGRADE_HOST_ERROR_OEM_VALIDATION_FAILED_PARTITION_HEADER2",
    0x3C: "UPGRADE_HOST_ERROR_OEM_VALIDATION_FAILED_PARTITION_DATA",
    0x3D: "UPGRADE_HOST_ERROR_OEM_VALIDATION_FAILED_FOOTER",
    0x3E: "UPGRADE_HOST_ERROR_OEM_VALIDATION_FAILED_MEMORY",
    0x40: "UPGRADE_HOST_ERROR_PARTITION_CLOSE_FAILED",
    0x41: "UPGRADE_HOST_ERROR_PARTITION_CLOSE_FAILED_HEADER",
    0x48: "UPGRADE_HOST_ERROR_PARTITION_TYPE_NOT_MATCHING",
    0x49: "UPGRADE_HOST_ERROR_PARTITION_TYPE_TWO_DFU",
    0x50: "UPGRADE_HOST_ERROR_PARTITION_WRITE_FAILED_HEADER",
    0x51: "UPGRADE_HOST_ERROR_PARTITION_WRITE_FAILED_DATA",
    0x58: "UPGRADE_HOST_ERROR_FILE_TOO_SMALL",
    0x59: "UPGRADE_HOST_ERROR_FILE_TOO_BIG",
    0x65: "UPGRADE_HOST_ERROR_INTERNAL_ERROR_1",
    0x66: "UPGRADE_HOST_ERROR_INTERNAL_ERROR_2",
    0x67: "UPGRADE_HOST_ERROR_INTERNAL_ERROR_3",
    0x68: "UPGRADE_HOST_ERROR_INTERNAL_ERROR_4",
    0x69: "UPGRADE_HOST_ERROR_INTERNAL_ERROR_5",
    0x6A: "UPGRADE_HOST_ERROR_INTERNAL_ERROR_6",
    0x6B: "UPGRADE_HOST_ERROR_INTERNAL_ERROR_7",
    # 0x80 and 0x81 are warnings in Qualcomm's table but treated as fatal here, the safe choice.
    # 0x81 (sync id differs) shouldn't occur, since the sync id is a constant.
    0x80: "UPGRADE_HOST_WARN_APP_CONFIG_VERSION_INCOMPATIBLE",
    0x81: "UPGRADE_HOST_WARN_SYNC_ID_IS_DIFFERENT",
}

CONNECTION_STATUS_NAMES = {
    0: "UPGRADE_STATUS_SUCCESS",
    1: "UPGRADE_STATUS_UNEXPECTED_ERROR",
    2: "UPGRADE_STATUS_ALREADY_CONNECTED_WARNING",
    3: "UPGRADE_STATUS_IN_PROGRESS",
}

# Resume points reported in UPGRADE_SYNC_CFM
RESUME_START = 0
RESUME_PRE_VALIDATE = 1
RESUME_PRE_REBOOT = 2
RESUME_POST_REBOOT = 3

# HidDfu sends this constant as the file identifier in UPGRADE_SYNC_REQ
FILE_IDENTIFIER = 0x01020304


@dataclass(frozen=True)
class Message:
    opcode: int
    payload: bytes


def be16(b, off=0):
    return int.from_bytes(b[off:off + 2], "big")


def be32(b, off=0):
    return int.from_bytes(b[off:off + 4], "big")


def encode_message(opcode, payload, report_len):
    payload = bytes(payload)
    if 5 + len(payload) > report_len:
        raise ValueError(f"payload of {len(payload)} bytes does not fit a {report_len}-byte report")
    report = bytearray(report_len)
    report[0] = OUTPUT_REPORT_ID
    report[1] = len(payload) + 3
    report[2] = opcode
    report[3:5] = len(payload).to_bytes(2, "big")
    report[5:5 + len(payload)] = payload
    return bytes(report)


def decode_message(report):
    """The upgrade message in an input report, or None for empty reports and reports with another
    report ID (the interface may send others, e.g. consumer keys)."""
    if len(report) < 5 or report[0] != INPUT_REPORT_ID or report[1] == 0:
        return None
    declared = be16(report, 3)
    if 5 + declared > len(report):
        raise ValueError(f"input report declares {declared} payload bytes but carries {len(report) - 5}")
    return Message(opcode=report[2], payload=bytes(report[5:5 + declared]))


def data_chunk_size(output_report_len):
    # 5 header bytes + 1 last-packet flag (SendUpgradeData: report_len - 6)
    return output_report_len - 6


def _feature(cmd, feature_len):
    report = bytearray(feature_len)
    report[0:3] = bytes([FEATURE_REPORT_ID, 0x01, cmd])
    return bytes(report)


def connection_request(feature_len):
    return _feature(HID_CMD_CONNECTION_REQ, feature_len)


def disconnection_request(feature_len):
    return _feature(HID_CMD_DISCONNECT_REQ, feature_len)


def opcode_name(op):
    return OPCODE_NAMES.get(op, f"opcode 0x{op:02x}")


def error_name(code):
    return ERROR_NAMES.get(code, f"unknown error 0x{code:02x}")
