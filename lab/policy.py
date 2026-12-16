"""Application-layer security policy for Modbus/TCP (default-deny allow-list).

check(src, unit, pdu) -> (allowed, reason).  Reasons are stable strings used in logs and analysis.
Policy file (JSON):
  allowed_units : [1]
  default       : {allow_fc:[...], read_ranges:{"1":[lo,hi],...}}   applies to every source
  roles         : {"<src ip>": {allow_fc:[...], write_ranges:[lo,hi]}} overrides default for that source
"""
import json
import struct
from .modbus import MAX_QTY, WRITE_FCS


class Policy:
    def __init__(self, d):
        self.units = set(d.get("allowed_units", [1]))
        self.default_fc = set(d["default"]["allow_fc"])
        self.read_ranges = {int(k): tuple(v) for k, v in d["default"].get("read_ranges", {}).items()}
        self.roles = {ip: {"fc": set(r["allow_fc"]), "wr": tuple(r.get("write_ranges", (0, 0)))}
                      for ip, r in d.get("roles", {}).items()}

    @classmethod
    def load(cls, path):
        with open(path) as f:
            return cls(json.load(f))

    def check(self, src, unit, pdu):
        if unit not in self.units:
            return False, "unit_denied"
        if not pdu:
            return False, "empty_pdu"
        fc = pdu[0]
        role = self.roles.get(src)
        allowed = role["fc"] if role else self.default_fc
        if fc not in allowed:
            return False, "fc_denied"
        try:
            if fc in (1, 2, 3, 4):
                if len(pdu) != 5:
                    return False, "bad_pdu_len"
                addr, qty = struct.unpack(">HH", pdu[1:5])
                if qty < 1 or qty > MAX_QTY[fc]:
                    return False, "qty_range"
                lo, hi = self.read_ranges.get(fc, (0, 65535))
                if addr < lo or addr + qty - 1 > hi:
                    return False, "addr_range"
            elif fc in WRITE_FCS:
                lo, hi = role["wr"] if role else (0, -1)
                if fc in (5, 6):
                    if len(pdu) != 5:
                        return False, "bad_pdu_len"
                    addr, qty = struct.unpack(">HH", pdu[1:5]); qty = 1
                elif fc in (15, 16):
                    if len(pdu) < 6:
                        return False, "bad_pdu_len"
                    addr, qty, bc = struct.unpack(">HHB", pdu[1:6])
                    if len(pdu) != 6 + bc or qty < 1 or (fc == 16 and bc != 2 * qty):
                        return False, "bad_pdu_len"
                else:
                    return False, "fc_denied"
                if addr < lo or addr + qty - 1 > hi:
                    return False, "write_range"
        except struct.error:
            return False, "bad_pdu_len"
        return True, "allow"
