"""python -m unittest discover -s tests -v   (no Docker needed)"""
import os, struct, sys, tempfile, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from lab import modbus as M
from lab.policy import Policy
from lab.pcap_audit import audit

POL = Policy({"allowed_units": [1], "default": {"allow_fc": [1, 2, 3, 4], "read_ranges": {"3": [0, 199]}},
              "roles": {"10.0.0.20": {"allow_fc": [3, 6, 16], "write_ranges": [0, 99]}}})


class PolicyTests(unittest.TestCase):
    def test_read_allowed(self): self.assertEqual(POL.check("10.0.0.10", 1, M.pdu_read(3, 0, 10)), (True, "allow"))
    def test_write_denied_default(self): self.assertEqual(POL.check("10.0.0.10", 1, M.pdu_write_single(6, 0, 1))[1], "fc_denied")
    def test_unknown_fc(self): self.assertEqual(POL.check("10.0.0.10", 1, bytes([0x5A, 0, 0]))[1], "fc_denied")
    def test_qty(self): self.assertEqual(POL.check("10.0.0.10", 1, M.pdu_read(3, 0, 2000))[1], "qty_range")
    def test_addr(self): self.assertEqual(POL.check("10.0.0.10", 1, M.pdu_read(3, 5000, 10))[1], "addr_range")
    def test_unit(self): self.assertEqual(POL.check("10.0.0.10", 7, M.pdu_read(3, 0, 1))[1], "unit_denied")
    def test_role_write_ok(self): self.assertTrue(POL.check("10.0.0.20", 1, M.pdu_write_single(6, 10, 1))[0])
    def test_role_write_range(self): self.assertEqual(POL.check("10.0.0.20", 1, M.pdu_write_single(6, 500, 1))[1], "write_range")
    def test_role_fc22_denied(self): self.assertEqual(POL.check("10.0.0.20", 1, M.pdu_mask_write(1, 0, 0))[1], "fc_denied")
    def test_fc16_bytecount(self):
        bad = bytearray(M.pdu_write_multi_regs(1, [1, 2])); bad[5] = 9
        self.assertEqual(POL.check("10.0.0.20", 1, bytes(bad))[1], "bad_pdu_len")


class FramingTests(unittest.TestCase):
    def test_adu_layout(self):
        a = M.adu(0x1234, 1, M.pdu_read(3, 0, 10)); self.assertEqual(a, bytes.fromhex("12340000000601030000000a"))
        self.assertEqual(M.parse_header(a), (0x1234, 0, 6, 1))


def _pkt(src, dst, sp, dp, seq, flags, payload):
    tcp = struct.pack(">HHIIBBHHH", sp, dp, seq, 0, 5 << 4, flags, 65535, 0, 0) + payload
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 0, 0, 64, 6, 0, bytes(src), bytes(dst)) + tcp
    return b"\x00" * 12 + b"\x08\x00" + ip


class PcapTests(unittest.TestCase):
    def test_split_frame_is_reassembled(self):
        w = M.adu(1, 1, M.pdu_write_single(6, 5, 7)); r = M.adu(2, 1, M.pdu_read(3, 0, 1))
        pk = [_pkt((1, 1, 1, 1), (2, 2, 2, 2), 4000, 502, 99, 0x02, b""),
              _pkt((1, 1, 1, 1), (2, 2, 2, 2), 4000, 502, 100, 0x18, r + w[:7]),    # read + first 7 bytes of write
              _pkt((1, 1, 1, 1), (2, 2, 2, 2), 4000, 502, 100 + len(r) + 7, 0x18, w[7:]),
              _pkt((1, 1, 1, 1), (2, 2, 2, 2), 4000, 502, 100 + len(r) + 7, 0x18, w[7:])]   # retransmission
        f = tempfile.NamedTemporaryFile(suffix=".pcap", delete=False)
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for p in pk: f.write(struct.pack("<IIII", 0, 0, len(p), len(p)) + p)
        f.close()
        res = audit(f.name); os.unlink(f.name)
        self.assertEqual(res["by_fc"], {3: 1, 6: 1}); self.assertEqual(res["write_or_diag_frames"], 1)

if __name__ == "__main__":
    unittest.main()
