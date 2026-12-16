"""Simulated Modbus/TCP PLC (pure asyncio).  It is the *ground-truth oracle* of the experiment:
every state-changing request, diagnostic request and protocol anomaly it receives is appended to a
JSON-lines journal with the MBAP transaction id, so that an attack counts as successful only if the
PLC itself executed (or at least received) it - independent of any firewall log.

The PLC is deliberately lenient (accepts protocol-id != 0), which mirrors the worst-case behaviour of
many embedded stacks; see README / paper Threats to Validity."""
import argparse, asyncio, json, math, struct, time, sys
from .modbus import adu, exception_adu, parse_header, MAX_QTY

N = 10000


class PLC:
    def __init__(self, journal_path):
        self.coils = [0] * N; self.disc = [0] * N
        self.hold = [0] * N;  self.inp = [0] * N
        self.hold[0] = 500                      # level setpoint
        self.journal = open(journal_path, "a", buffering=1)
        self.comm_restarts = 0

    def log(self, **kw):
        kw["ts"] = time.time()
        self.journal.write(json.dumps(kw) + "\n")

    async def plant(self):                      # trivial process model so reads return live data
        t0 = time.time()
        while True:
            t = time.time() - t0
            self.inp[0] = int(500 + 400 * math.sin(t / 10))       # tank level
            self.inp[1] = int(60 + 15 * math.sin(t / 7))          # temperature
            for i in range(2, 20): self.inp[i] = (self.inp[i] + i) & 0xFFFF
            self.disc[0] = 1 if self.inp[0] > 850 else 0          # high-level alarm
            await asyncio.sleep(0.1)

    # -------- request execution ---------------------------------------------------
    def execute(self, tid, src, unit, pdu, pid):
        fc = pdu[0]
        anomalies = []
        if pid != 0: anomalies.append("protocol_id")
        try:
            if fc in (1, 2, 3, 4):
                addr, qty = struct.unpack(">HH", pdu[1:5])
                if qty < 1 or qty > MAX_QTY[fc]:
                    self.log(tid=tid, src=src, fc=fc, kind="anomaly", detail="qty_exceeds_spec", executed=False)
                    return bytes([fc | 0x80, 3])
                if addr + qty > N: return bytes([fc | 0x80, 2])
                if addr >= 200 or addr + qty > 200:
                    self.log(tid=tid, src=src, fc=fc, kind="sensitive_read", detail="addr=%d" % addr, executed=False)
                elif anomalies:
                    self.log(tid=tid, src=src, fc=fc, kind="anomaly", detail=",".join(anomalies), executed=False)
                if fc in (1, 2):
                    arr = self.coils if fc == 1 else self.disc
                    bits = arr[addr:addr + qty]
                    out = bytearray((qty + 7) // 8)
                    for i, b in enumerate(bits):
                        if b: out[i // 8] |= 1 << (i % 8)
                    return bytes([fc, len(out)]) + bytes(out)
                arr = self.hold if fc == 3 else self.inp
                return bytes([fc, 2 * qty]) + b"".join(struct.pack(">H", v) for v in arr[addr:addr + qty])
            if fc == 5:
                addr, val = struct.unpack(">HH", pdu[1:5])
                self.coils[addr] = 1 if val == 0xFF00 else 0
                self.log(tid=tid, src=src, fc=fc, kind="write", detail="addr=%d" % addr, executed=True)
                return pdu[:5]
            if fc == 6:
                addr, val = struct.unpack(">HH", pdu[1:5])
                self.hold[addr] = val
                self.log(tid=tid, src=src, fc=fc, kind="write", detail="addr=%d val=%d" % (addr, val), executed=True)
                return pdu[:5]
            if fc == 16:
                addr, qty, bc = struct.unpack(">HHB", pdu[1:6])
                for i in range(qty): self.hold[addr + i] = struct.unpack(">H", pdu[6 + 2 * i:8 + 2 * i])[0]
                self.log(tid=tid, src=src, fc=fc, kind="write", detail="addr=%d qty=%d" % (addr, qty), executed=True)
                return pdu[:5]
            if fc == 15:
                addr, qty, bc = struct.unpack(">HHB", pdu[1:6])
                for i in range(qty): self.coils[addr + i] = (pdu[6 + i // 8] >> (i % 8)) & 1
                self.log(tid=tid, src=src, fc=fc, kind="write", detail="addr=%d qty=%d" % (addr, qty), executed=True)
                return pdu[:5]
            if fc == 22:
                addr, am, om = struct.unpack(">HHH", pdu[1:7])
                self.hold[addr] = (self.hold[addr] & am) | (om & ~am & 0xFFFF)
                self.log(tid=tid, src=src, fc=fc, kind="write", detail="addr=%d" % addr, executed=True)
                return pdu[:7]
            if fc == 23:
                raddr, rqty, waddr, wqty, bc = struct.unpack(">HHHHB", pdu[1:10])
                for i in range(wqty): self.hold[waddr + i] = struct.unpack(">H", pdu[10 + 2 * i:12 + 2 * i])[0]
                self.log(tid=tid, src=src, fc=fc, kind="write", detail="waddr=%d" % waddr, executed=True)
                return bytes([23, 2 * rqty]) + b"".join(struct.pack(">H", v) for v in self.hold[raddr:raddr + rqty])
            if fc == 8:
                sub, data = struct.unpack(">HH", pdu[1:5])
                if sub == 1: self.comm_restarts += 1
                self.log(tid=tid, src=src, fc=fc, kind="diag", detail="sub=%d" % sub, executed=True)
                return pdu[:5]
        except (struct.error, IndexError):
            self.log(tid=tid, src=src, fc=fc, kind="anomaly", detail="malformed_pdu", executed=False)
            return bytes([fc | 0x80, 3])
        self.log(tid=tid, src=src, fc=fc, kind="anomaly", detail="unknown_fc", executed=False)
        return bytes([fc | 0x80, 1])

    async def handle(self, reader, writer):
        src = writer.get_extra_info("peername")[0]
        sock = writer.get_extra_info("socket")
        try:
            import socket as _s; sock.setsockopt(_s.IPPROTO_TCP, _s.TCP_NODELAY, 1)
        except Exception: pass
        try:
            while True:
                hdr = await reader.readexactly(7)
                tid, pid, length, unit = parse_header(hdr)
                if length < 2 or length > 254:
                    self.log(tid=tid, src=src, fc=-1, kind="anomaly", detail="bad_length=%d" % length, executed=False)
                    break
                pdu = await reader.readexactly(length - 1)
                resp = self.execute(tid, src, unit, pdu, pid)
                writer.write(adu(tid, unit, resp)); await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            writer.close()


async def main(a):
    plc = PLC(a.journal)
    asyncio.create_task(plc.plant())
    srv = await asyncio.start_server(plc.handle, a.bind, a.port, backlog=512)
    print("PLC listening on %s:%d" % (a.bind, a.port), flush=True)
    async with srv:
        await srv.serve_forever()

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--bind", default="0.0.0.0"); p.add_argument("--port", type=int, default=502)
    p.add_argument("--journal", default="/results/plc_journal.jsonl")
    asyncio.run(main(p.parse_args()))
