"""Experiment runners executed INSIDE the client containers (or locally in --local mode).

  effect : run the attack / legitimate catalogue for one role (attacker | scada | engws)
  load   : closed-loop latency / throughput test, k concurrent connections, FC03 reads
"""
import argparse, asyncio, csv, json, os, random, socket, struct, sys, time
import numpy as np
from . import modbus as M
from .attacks import CATALOG, TID_BASE, attempt
from . import gwctl


def hostport(s):
    h, p = s.rsplit(":", 1); return h, int(p)


def cmd_effect(a):
    random.seed(a.seed)
    target = hostport(a.target)
    names = [n for n, v in CATALOG.items() if v[2] == a.role]
    tid = TID_BASE[a.role] + a.tid_offset
    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    with open(a.out, "w") as f:
        for rep in range(a.reps):
            order = names[:]; random.shuffle(order)          # randomised order within each repetition
            for n in order:
                tid += 2          # pipelined attacks use tid and tid+1
                ts = time.time()
                outcome, ms = attempt(n, tid, target, a.src_ip, a.timeout)
                f.write(json.dumps(dict(config=a.config, role=a.role, attack=n, rep=rep, tid=tid,
                                        outcome=outcome, ms=round(ms, 3), ts=ts)) + "\n")
    print("effect/%s: %d attempts -> %s" % (a.role, a.reps * len(names), a.out))


async def worker(host, port, src_ip, n, tid0, lat):
    r, w = await asyncio.open_connection(host, port, local_addr=(src_ip, 0) if src_ip else None)
    s = w.get_extra_info("socket"); s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    pdu = M.pdu_read(3, 0, 10)
    pc = time.perf_counter_ns
    for i in range(n):
        req = M.adu((tid0 + i) & 0xFFFF, 1, pdu)
        t0 = pc()
        w.write(req)
        hdr = await r.readexactly(7)
        ln = struct.unpack(">H", hdr[4:6])[0]
        await r.readexactly(ln - 1)
        lat.append(pc() - t0)
    w.close()


async def one_run(host, port, src_ip, k, total):
    lat = []
    per = total // k
    t0 = time.perf_counter()
    await asyncio.gather(*[worker(host, port, src_ip, per, 100 * j, lat) for j in range(k)])
    return np.array(lat, dtype=np.int64), time.perf_counter() - t0


def gw_stats(a):
    if not a.gw: return None
    try:
        h, p = hostport(a.gw); return gwctl.send(h, p, "STATS")
    except Exception:
        return None


def cmd_load(a):
    host, port = hostport(a.target)
    ks = [int(x) for x in a.ks.split(",")]
    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    raw_k = set(int(x) for x in a.raw_ks.split(",") if x)
    raw_rows = []
    with open(a.out, "w", newline="") as f:
        wr = csv.writer(f)
        wr.writerow(["config", "k", "run", "n", "mean_ms", "p50_ms", "p95_ms", "p99_ms", "max_ms", "throughput_rps",
                     "gw_frames", "gw_cpu_s", "gw_decision_ns"])
        asyncio.run(one_run(host, port, a.src_ip, 2, 200))      # warm-up
        for k in ks:
            for run in range(a.runs):
                s0 = gw_stats(a)
                lat, dur = asyncio.run(one_run(host, port, a.src_ip, k, a.requests))
                s1 = gw_stats(a)
                ms = lat / 1e6
                gf = gc = gd = ""
                if s0 and s1:
                    gf, gc, gd = s1["frames"] - s0["frames"], round(s1["cpu_s"] - s0["cpu_s"], 6), s1["decision_ns"] - s0["decision_ns"]
                wr.writerow([a.config, k, run, len(ms), round(ms.mean(), 4), round(float(np.percentile(ms, 50)), 4),
                             round(float(np.percentile(ms, 95)), 4), round(float(np.percentile(ms, 99)), 4),
                             round(ms.max(), 4), round(len(ms) / dur, 1), gf, gc, gd])
                if k in raw_k and run < a.raw_runs:
                    raw_rows += [(a.config, k, run, round(x, 4)) for x in ms[:: max(1, len(ms) // 500)]]
            f.flush()
            print("load k=%d done" % k, flush=True)
    if raw_rows:
        with open(os.path.join(os.path.dirname(a.out), "raw_latency.csv"), "w", newline="") as f:
            w2 = csv.writer(f); w2.writerow(["config", "k", "run", "latency_ms"]); w2.writerows(raw_rows)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    sp = p.add_subparsers(dest="cmd", required=True)
    e = sp.add_parser("effect")
    e.add_argument("--config", required=True); e.add_argument("--role", required=True, choices=list(TID_BASE))
    e.add_argument("--target", required=True); e.add_argument("--src-ip", default=None)
    e.add_argument("--reps", type=int, default=30); e.add_argument("--seed", type=int, default=42)
    e.add_argument("--tid-offset", type=int, default=0); e.add_argument("--timeout", type=float, default=1.0); e.add_argument("--out", required=True)
    l = sp.add_parser("load")
    l.add_argument("--config", required=True); l.add_argument("--target", required=True)
    l.add_argument("--src-ip", default=None); l.add_argument("--ks", default="1,2,4,8,16,32")
    l.add_argument("--runs", type=int, default=30); l.add_argument("--requests", type=int, default=2000)
    l.add_argument("--gw", default=None, help="gateway control host:port for CPU/decision stats")
    l.add_argument("--raw-ks", default="1"); l.add_argument("--raw-runs", type=int, default=5)
    l.add_argument("--out", required=True)
    a = p.parse_args()
    {"effect": cmd_effect, "load": cmd_load}[a.cmd](a)
