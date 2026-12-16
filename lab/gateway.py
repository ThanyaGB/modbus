"""Modbus/TCP deep-packet-inspection gateway (transparent TCP proxy).

Two inspection modes share ONE policy engine (lab/policy.py) so that they differ in exactly one
dimension - stream handling - which makes the comparison an ablation:

  stream : (proposed) reassembles the TCP byte stream into MBAP frames, validates MBAP
           (protocol id == 0, 2 <= length <= 254), evaluates every ADU against the policy, forwards
           allowed ADUs one at a time, answers denied ones with a Modbus exception, and RESETS the
           connection on framing violations (the stream cannot be re-synchronised safely).
  packet : emulates a stateless per-packet filter (e.g. a kernel string/u32 match or a Snort rule
           without stream reassembly): every TCP read() chunk is treated as the start of one ADU; only the
           first ADU in the chunk is examined; chunks shorter than 8 bytes are passed (fail-open);
           MBAP fields are not validated.

Transparent operation: iptables REDIRECT sends tcp/502 to this process; the real destination is recovered
with SO_ORIGINAL_DST.  A text control channel (default 0.0.0.0:9100) exposes MODE / LOG / LOGALLOWED / STATS / RESET.
"""
import argparse, asyncio, json, os, socket, struct, sys, time
from .modbus import adu, exception_adu, summarize, read_frame
from .policy import Policy

SO_ORIGINAL_DST = 80
EXC = {"fc_denied": 1, "unit_denied": 1, "empty_pdu": 3, "bad_pdu_len": 3, "qty_range": 3,
       "addr_range": 2, "write_range": 2}


class State:
    def __init__(self):
        self.mode = "stream"; self.log_allowed = True; self.logf = None; self.n_log = 0
        self.reset()

    def reset(self):
        self.conns = 0; self.frames = 0; self.allowed = 0; self.blocked = 0; self.resets = 0
        self.dec_ns = 0; self.by_reason = {}

    def set_log(self, path):
        if self.logf: self.logf.close()
        self.logf = open(path, "a", buffering=1 << 16) if path and path != "-" else None

    def rec(self, **kw):
        if self.logf:
            kw["ts"] = time.time(); kw["mode"] = self.mode
            self.logf.write(json.dumps(kw, separators=(",", ":")) + "\n")

    def stats(self):
        if self.logf: self.logf.flush()
        return dict(mode=self.mode, conns=self.conns, frames=self.frames, allowed=self.allowed,
                    blocked=self.blocked, resets=self.resets, decision_ns=self.dec_ns,
                    by_reason=self.by_reason, cpu_s=time.process_time(), wall=time.time())


def original_dst(sock, fallback):
    try:
        o = sock.getsockopt(socket.SOL_IP, SO_ORIGINAL_DST, 16)
        port = struct.unpack(">H", o[2:4])[0]
        ip = socket.inet_ntoa(o[4:8])
        return ip, port
    except OSError:
        return fallback


def _nodelay(w):
    s = w.get_extra_info("socket")
    if s is not None:
        try: s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError: pass


def verdict(S, pol, src, tid, unit, pdu, t0, extra=None):
    ok, why = pol.check(src, unit, pdu)
    S.dec_ns += time.perf_counter_ns() - t0
    S.frames += 1
    S.by_reason[why] = S.by_reason.get(why, 0) + 1
    if ok: S.allowed += 1
    else: S.blocked += 1
    if S.logf and (not ok or S.log_allowed):
        fc, addr, qty = summarize(pdu)
        S.rec(src=src, tid=tid, unit=unit, fc=fc, addr=addr, qty=qty, verdict="allow" if ok else "deny",
              reason=why, dec_us=round((time.perf_counter_ns() - t0) / 1000, 2))
    return ok, why


async def stream_session(S, pol, src, cr, cw, ur, uw):
    buf = bytearray()
    while True:
        chunk = await cr.read(65536)
        if not chunk: return
        buf += chunk
        while len(buf) >= 7:
            t0 = time.perf_counter_ns()
            tid, pid, length, unit = struct.unpack(">HHHB", bytes(buf[:7]))
            if pid != 0 or length < 2 or length > 254:
                S.dec_ns += time.perf_counter_ns() - t0; S.frames += 1; S.blocked += 1; S.resets += 1
                S.by_reason["mbap_invalid"] = S.by_reason.get("mbap_invalid", 0) + 1
                S.rec(src=src, tid=tid, unit=unit, fc=None, verdict="reset", reason="mbap_invalid",
                      detail="pid=%d len=%d" % (pid, length))
                return                                   # close both sockets
            total = 6 + length
            if len(buf) < total: break
            frame = bytes(buf[:total]); del buf[:total]
            pdu = frame[7:]
            ok, why = verdict(S, pol, src, tid, unit, pdu, t0)
            if ok:
                uw.write(frame); await uw.drain()
                resp = await read_frame(ur)
                cw.write(resp)
            else:
                cw.write(exception_adu(tid, unit, pdu[0] if pdu else 0, EXC.get(why, 1)))
            await cw.drain()


async def packet_session(S, pol, src, cr, cw, ur, uw):
    async def down():                                    # upstream -> client, raw relay
        try:
            while True:
                d = await ur.read(65536)
                if not d: break
                cw.write(d); await cw.drain()
        except (ConnectionError, OSError): pass
        finally: cw.close()
    task = asyncio.create_task(down())
    try:
        while True:
            chunk = await cr.read(65536)
            if not chunk: return
            t0 = time.perf_counter_ns()
            if len(chunk) < 8:                           # cannot see a function code: fail-open
                S.dec_ns += time.perf_counter_ns() - t0; S.frames += 1; S.allowed += 1
                S.by_reason["short_chunk_pass"] = S.by_reason.get("short_chunk_pass", 0) + 1
                S.rec(src=src, tid=None, fc=None, verdict="allow", reason="short_chunk_pass", bytes=len(chunk))
                uw.write(chunk); await uw.drain(); continue
            tid, pid, length, unit = struct.unpack(">HHHB", chunk[:7])
            pdu = chunk[7:6 + length]                    # NB: no validation of pid/length
            ok, why = verdict(S, pol, src, tid, unit, pdu, t0)
            if ok:
                uw.write(chunk); await uw.drain()
            else:
                cw.write(exception_adu(tid, unit, pdu[0] if pdu else 0, EXC.get(why, 1))); await cw.drain()
    finally:
        task.cancel()


async def handle(S, pol, fallback, cr, cw):
    src = cw.get_extra_info("peername")[0]
    dst = original_dst(cw.get_extra_info("socket"), fallback)
    S.conns += 1
    _nodelay(cw)
    try:
        ur, uw = await asyncio.open_connection(*dst)
    except OSError:
        cw.close(); return
    _nodelay(uw)
    try:
        fn = stream_session if S.mode == "stream" else packet_session
        await fn(S, pol, src, cr, cw, ur, uw)
    except (asyncio.IncompleteReadError, asyncio.TimeoutError, ConnectionError, OSError, ValueError):
        pass
    finally:
        for w in (cw, uw):
            try: w.close()
            except Exception: pass


async def control(S, r, w):
    try:
        line = (await r.readline()).decode().strip().split(None, 1)
        cmd = line[0].upper() if line else ""; arg = line[1] if len(line) > 1 else ""
        if cmd == "MODE": S.mode = arg.strip().lower(); out = {"ok": True, "mode": S.mode}
        elif cmd == "LOG": S.set_log(arg.strip()); out = {"ok": True}
        elif cmd == "LOGALLOWED": S.log_allowed = arg.strip() in ("1", "true", "on"); out = {"ok": True}
        elif cmd == "RESET": S.reset(); out = {"ok": True}
        elif cmd == "STATS": out = S.stats()
        else: out = {"ok": False, "error": "unknown command"}
        w.write((json.dumps(out) + "\n").encode()); await w.drain()
    finally:
        w.close()


async def main(a):
    S = State(); S.mode = a.mode
    pol = Policy.load(a.policy)
    fallback = (a.upstream.split(":")[0], int(a.upstream.split(":")[1]))
    await asyncio.start_server(lambda r, w: handle(S, pol, fallback, r, w), a.bind, a.port, backlog=1024)
    await asyncio.start_server(lambda r, w: control(S, r, w), a.ctl_bind, a.ctl_port)
    print("gateway: %s mode, listening %s:%d, control %s:%d" % (S.mode, a.bind, a.port, a.ctl_bind, a.ctl_port), flush=True)
    await asyncio.Event().wait()

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--bind", default="0.0.0.0"); p.add_argument("--port", type=int, default=5020)
    p.add_argument("--ctl-bind", default="0.0.0.0"); p.add_argument("--ctl-port", type=int, default=9100)
    p.add_argument("--policy", default=os.path.join(os.path.dirname(__file__), "policy.json"))
    p.add_argument("--upstream", default="172.20.2.10:502")
    p.add_argument("--mode", default="stream", choices=["stream", "packet"])
    asyncio.run(main(p.parse_args()))
