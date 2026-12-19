import unittest

from qccdfu import protocol as p


class EncodeTests(unittest.TestCase):
    def test_upgrade_message_layout_matches_hiddfu(self):
        # CUpgradeProtocolMsg + HidDfuSendMsg: [05][len+3][opcode][len BE16][payload] padded
        report = p.encode_message(p.SYNC_REQ, b"\x01\x02\x03\x04", report_len=64)
        self.assertEqual(len(report), 64)
        self.assertEqual(report[:9], bytes([0x05, 0x07, 0x13, 0x00, 0x04, 1, 2, 3, 4]))
        self.assertEqual(report[9:], bytes(55))

    def test_message_without_payload(self):
        report = p.encode_message(p.START_REQ, b"", report_len=16)
        self.assertEqual(report[:5], bytes([0x05, 0x03, 0x01, 0x00, 0x00]))

    def test_payload_that_does_not_fit_is_rejected(self):
        with self.assertRaises(ValueError):
            p.encode_message(p.DATA, bytes(60), report_len=64)

    def test_data_chunk_size_leaves_room_for_header_and_flag(self):
        self.assertEqual(p.data_chunk_size(64), 58)

    def test_connection_and_disconnection_feature_reports(self):
        self.assertEqual(p.connection_request(8), bytes([3, 1, 2, 0, 0, 0, 0, 0]))
        self.assertEqual(p.disconnection_request(4), bytes([3, 1, 7, 0]))


class DecodeTests(unittest.TestCase):
    def test_decode_input_report(self):
        report = bytes([0x06, 0x08, 0x14, 0x00, 0x05, 0x00, 1, 2, 3, 4]) + bytes(54)
        msg = p.decode_message(report)
        self.assertEqual(msg.opcode, p.SYNC_CFM)
        self.assertEqual(msg.payload, bytes([0, 1, 2, 3, 4]))

    def test_decode_empty_report_has_no_message(self):
        self.assertIsNone(p.decode_message(bytes([0x06, 0x00]) + bytes(62)))

    def test_decode_refuses_declared_length_beyond_report(self):
        # was clamped once; a malformed report is now an error (none occurred in the real W4 flash log)
        report = bytes([0x06, 0x08, 0x02, 0xff, 0xff, 0x00])
        with self.assertRaises(ValueError):
            p.decode_message(report)

    def test_big_endian_field_helpers(self):
        self.assertEqual(p.be16(b"\x00\x21"), 0x21)
        self.assertEqual(p.be32(b"\x00\x00\x10\x00", 0), 0x1000)


class NameTests(unittest.TestCase):
    def test_error_and_opcode_names(self):
        self.assertEqual(p.error_name(0x21), "UPGRADE_HOST_ERROR_BATTERY_LOW")
        self.assertEqual(p.opcode_name(0x0E), "UPGRADE_PROCEED_TO_COMMIT")
        self.assertIn("0x99", p.error_name(0x99))


class InputReportChecks(unittest.TestCase):
    def test_other_report_ids_are_not_protocol_messages(self):
        self.assertIsNone(p.decode_message(bytes([0x02, 0x05, 0x14, 0x00, 0x01, 0x00]) + bytes(10)))

    def test_declared_payload_longer_than_report_is_refused(self):
        with self.assertRaises(ValueError):
            p.decode_message(bytes([0x06, 0x09, 0x14, 0x00, 0x40]) + bytes(12))


if __name__ == "__main__":
    unittest.main()
