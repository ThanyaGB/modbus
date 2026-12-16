"""Wire-level audit of Modbus/TCP requests in classic-pcap captures (pure Python, no tshark needed).

For every TCP flow towards port 502 the client->server byte stream is REASSEMBLED by sequence number and
then parsed into MBAP frames, so split / pipelined requests are counted correctly (this is exactly what a
Wireshark 'mbtcp' dissector with 'Reassemble' enabled shows).  Output: counts per function code.

usage: python -m lab.pcap_audit results/pcaps  -> results/pcap_audit.json
"""
import glob, json, os, struct, sys
from collections import defaultdict

WRITE = {5, 6, 15, 16, 21, 22, 23}


def read_pcap(path):
    with open(path, "rb") as f:
        gh = f.read(24)
        if len(gh) < 24: return
        magic = struct.unpack("<I", gh[:4])[0]
        if magic in (0xA1B2C3D4, 0xA1B23C4D): end = "<"
        elif magic in (0xD4C3B2A1, 0x4D3CB2A1): end = ">"
        else: raise ValueError("not a classic pcap: %s (use 'tcpdump -w', not pcapng)" % path)
        lt = struct.unpack(end + "I", gh[20:24])[0]
        while True:
            ph = f.read(16)
            if len(ph) < 16: break
            _, _, caplen, _ = struct.unpack(end + "IIII", ph)
            yield lt, f.read(caplen)


def tcp_segments(path, port=502):
    for lt, d in read_pcap(path):
        if lt == 1:   off = 14; et = struct.unpack(">H", d[12:14])[0]
        elif lt == 113: off = 16; et = struct.unpack(">H", d[14:16])[0]
        elif lt == 101 or lt == 228: off = 0; et = 0x0800
        else: continue
        if et == 0x8100: off += 4; et = struct.unpack(">H", d[off - 2:off])[0]
        if et != 0x0800 or len(d) < off + 20: continue
        ip = d[off:]; ihl = (ip[0] & 15) * 4
        if ip[9] != 6: continue
        total = struct.unpack(">H", ip[2:4])[0]
        src, dst = ip[12:16], ip[16:20]
        tcp = ip[ihl:total]
        if len(tcp) < 20: continue
        sp, dp, seq = struct.unpack(">HHI", tcp[:8]); doff = (tcp[12] >> 4) * 4; flags = tcp[13]
        if dp != port: continue
        yield (src, sp, dst, dp), seq, flags, tcp[doff:]


def audit(path, port=502):
    flows = defaultdict(lambda: {"isn": None, "segs": {}})
    for key, seq, flags, payload in tcp_segments(path, port):
        fl = flows[key]
        if flags & 0x02: fl["isn"] = (seq + 1) & 0xFFFFFFFF
        if payload: fl["segs"].setdefault(seq, payload)
    counts, frames, malformed = defaultdict(int), 0, 0
    for fl in flows.values():
        if not fl["segs"]: continue
        nxt = fl["isn"] if fl["isn"] is not None else min(fl["segs"])
        stream = bytearray()
        for seq in sorted(fl["segs"], key=lambda s: (s - nxt) & 0xFFFFFFFF):
            rel = (seq - nxt) & 0xFFFFFFFF
            if rel > len(stream) + (1 << 20): continue
            p = fl["segs"][seq]
            if rel <= len(stream): stream += p[len(stream) - rel:]
            else: break                                  # gap (lost segment): stop at the hole
        i = 0
        while len(stream) - i >= 8:
            tid, pid, ln, unit = struct.unpack(">HHHB", bytes(stream[i:i + 7]))
            if pid != 0 or ln < 2 or ln > 254: malformed += 1; break
            if len(stream) - i < 6 + ln: break
            counts[stream[i + 7]] += 1; frames += 1; i += 6 + ln
    wr = sum(c for fc, c in counts.items() if fc in WRITE or fc == 8)
    return {"frames": frames, "by_fc": dict(sorted(counts.items())), "write_or_diag_frames": wr, "malformed_streams": malformed}


if __name__ == "__main__":
    d = sys.argv[1] if len(sys.argv) > 1 else "results/pcaps"
    out = {os.path.basename(p)[:-5]: audit(p) for p in sorted(glob.glob(os.path.join(d, "*.pcap")))}
    dst = os.path.join(os.path.dirname(d.rstrip("/")), "pcap_audit.json")
    json.dump(out, open(dst, "w"), indent=2)
    for k, v in out.items(): print("%-22s frames=%-5d write/diag=%-4d by_fc=%s" % (k, v["frames"], v["write_or_diag_frames"], v["by_fc"]))
