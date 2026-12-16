#!/usr/bin/env python3
"""Statistical analysis of ./results -> results/analysis/{summary.json, tables/*.csv, figures/*.{png,pdf}}"""
import csv, json, math, os, sys
from collections import Counter, defaultdict
from pathlib import Path
import numpy as np
from scipy import stats
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.ticker
from matplotlib.patches import FancyBboxPatch
sys.path.insert(0, str(Path(__file__).resolve().parent))
from lab.attacks import CATALOG

ROOT = Path(__file__).resolve().parent
RES = ROOT / "results"
OUT = RES / "analysis"; (OUT / "tables").mkdir(parents=True, exist_ok=True); (OUT / "figures").mkdir(exist_ok=True)

LABEL = {"open": "C0 Routed, no filtering", "acl": "C1 Port ACL (iptables)",
         "dpi-packet": "C2 Per-packet FC filter", "dpi-stream": "C3 Stream DPI gateway"}
SHORT = {"open": "C0", "acl": "C1", "dpi-packet": "C2", "dpi-stream": "C3"}
COL = {"open": "#555555", "acl": "#1f77b4", "dpi-packet": "#ff7f0e", "dpi-stream": "#2ca02c"}
MK = {"open": "o", "acl": "s", "dpi-packet": "^", "dpi-stream": "D"}
plt.rcParams.update({"font.family": "serif", "font.serif": ["Times New Roman", "DejaVu Serif"], "font.size": 8,
                     "axes.grid": True, "grid.alpha": .3, "figure.dpi": 150, "savefig.dpi": 300})


def wilson(k, n, z=1.959964):
    if n == 0: return (float("nan"),) * 3
    p = k / n; d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d; h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return p, max(0, c - h), min(1, c + h)


def tci(x, conf=.95):
    x = np.asarray(x, float); n = len(x)
    if n < 2: return float(x.mean()), float("nan")
    return float(x.mean()), float(stats.t.ppf((1 + conf) / 2, n - 1) * x.std(ddof=1) / math.sqrt(n))


def holm(ps):
    idx = np.argsort(ps); m = len(ps); adj = np.empty(m); run = 0
    for r, i in enumerate(idx):
        run = max(run, (m - r) * ps[i]); adj[i] = min(1, run)
    return adj


def jl(path): return [json.loads(l) for l in open(path)] if Path(path).exists() else []


def save(fig, name):
    for ext in ("png", "pdf"): fig.savefig(OUT / "figures" / f"{name}.{ext}", bbox_inches="tight")
    plt.close(fig)



def topology():
    fig, ax = plt.subplots(figsize=(3.45, 2.35)); ax.set_xlim(0, 10); ax.set_ylim(0, 7); ax.axis("off")
    def box(x, y, w, h, t, fc="#eef3fb", ec="#1f4e79", fs=4.9):
        ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.04,rounding_size=0.12", fc=fc, ec=ec, lw=0.9))
        ax.text(x + w / 2, y + h / 2, t, ha="center", va="center", fontsize=fs)
    ax.add_patch(plt.Rectangle((0.1, 0.2), 4.1, 6.5, fc="#fff8e8", ec="#b8860b", ls="--", lw=0.8))
    ax.add_patch(plt.Rectangle((6.7, 0.2), 3.2, 6.5, fc="#eaf6ea", ec="#2e7d32", ls="--", lw=0.8))
    ax.text(2.15, 6.45, "IT/DMZ  172.20.1.0/24", fontsize=5.2, ha="center", weight="bold"); ax.text(8.3, 6.45, "OT  172.20.2.0/24", fontsize=5.2, ha="center", weight="bold")
    box(0.4, 4.5, 3.4, 1.0, "SCADA master (.10)\nFC 01-04 polling")
    box(0.4, 3.0, 3.4, 1.0, "Engineering WS (.20)\nauthorised FC 06/16")
    box(0.4, 1.0, 3.4, 1.3, "Compromised host (.66)\nwrites, FC 08, evasion,\nmalformed frames", fc="#fdecea", ec="#b71c1c")
    box(4.4, 2.0, 2.0, 3.0, "Firewall\n(.254)\niptables\n+ Modbus\nDPI gateway", fc="#e8eaf6", ec="#283593")
    box(7.2, 2.5, 2.3, 2.0, "PLC (.10)\nsimulated\nground-truth\njournal", fc="#eaf6ea", ec="#2e7d32")
    for y in (5.0, 3.5, 1.65): ax.annotate("", xy=(4.4, 3.5), xytext=(3.8, y), arrowprops=dict(arrowstyle="-|>", lw=0.8, color="#444"))
    ax.annotate("", xy=(7.2, 3.5), xytext=(6.4, 3.5), arrowprops=dict(arrowstyle="-|>", lw=0.8, color="#444"))
    ax.text(6.8, 3.75, "tcp/502", fontsize=4.6, ha="center")
    save(fig, "fig_system_model")

def main():
    meta = json.load(open(RES / "runs.json"))
    cfgs = meta["configs"]
    journal = jl(RES / "plc_journal.jsonl")
    S = {"meta": meta, "configs": [{"id": c, "label": LABEL[c], "short": SHORT[c]} for c in cfgs]}

    # ------------------------------------------------------------ 1. effectiveness
    jby = {}
    for c in cfgs:
        t0, t1 = meta["windows"][c]
        d = defaultdict(list)
        for e in journal:
            if t0 <= e["ts"] <= t1: d[e["tid"]].append(e)
        jby[c] = d
    rows, eff = [], {}
    for c in cfgs:
        glog = {}
        for e in jl(RES / c / "gateway.jsonl"):
            if e.get("tid") is not None and e["verdict"] != "allow": glog.setdefault(e["tid"], e)
        for role in ("attacker", "scada", "engws"):
            for r in jl(RES / c / f"effect_{role}.jsonl"):
                cat, goal, _, _ = CATALOG[r["attack"]]
                ents = jby[c].get(r["tid"], []) + jby[c].get(r["tid"] + 1, [])
                if goal == "execute": succ = any(e["executed"] for e in ents)
                elif goal == "reach": succ = len(ents) > 0
                else: succ = r["outcome"] == "ok"
                logged = (r["tid"] in glog) or (r["tid"] + 1 in glog)
                rows.append(dict(config=c, category=cat, goal=goal, attack=r["attack"], rep=r["rep"], outcome=r["outcome"],
                                 success=int(succ), ms=r["ms"], gw_logged=int(logged)))
    with open(OUT / "tables" / "effectiveness_raw.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)

    def agg(c, pred):
        sel = [r for r in rows if r["config"] == c and pred(r)]
        k = sum(r["success"] for r in sel); n = len(sel); p, lo, hi = wilson(k, n)
        return dict(k=k, n=n, rate=p, lo=lo, hi=hi)
    cats = {"exec_all": lambda r: r["goal"] == "execute", "direct": lambda r: r["category"] == "direct_write",
            "evasion": lambda r: r["category"] == "evasion", "anomaly": lambda r: r["category"] == "anomaly",
            "legit_read": lambda r: r["category"] == "legit_read", "auth_write": lambda r: r["category"] == "auth_write"}
    for c in cfgs:
        eff[c] = {k: agg(c, f) for k, f in cats.items()}
        eff[c]["per_attack"] = {a: agg(c, lambda r, a=a: r["attack"] == a) for a in CATALOG}
        eff[c]["outcomes"] = dict(Counter(r["outcome"] for r in rows if r["config"] == c and r["goal"] != "ok"))
        att = [r for r in rows if r["config"] == c and r["goal"] != "ok" and not r["success"]]
        eff[c]["blocked_n"] = len(att)
        eff[c]["audit_logged"] = sum(r["gw_logged"] for r in att)
    S["effect"] = eff
    with open(OUT / "tables" / "effectiveness_by_category.csv", "w", newline="") as f:
        w = csv.writer(f); w.writerow(["config", "category", "k", "n", "rate", "ci_lo", "ci_hi"])
        for c in cfgs:
            for k in cats: v = eff[c][k]; w.writerow([c, k, v["k"], v["n"], round(v["rate"], 4), round(v["lo"], 4), round(v["hi"], 4)])
    with open(OUT / "tables" / "effectiveness_per_attack.csv", "w", newline="") as f:
        w = csv.writer(f); w.writerow(["attack", "category", "goal"] + [f"{c}_rate" for c in cfgs])
        for a, (cat, goal, _, _) in CATALOG.items():
            w.writerow([a, cat, goal] + [round(eff[c]["per_attack"][a]["rate"], 3) for c in cfgs])

    # heatmap (attack x config)
    names = list(CATALOG)
    M = np.array([[eff[c]["per_attack"][a]["rate"] for c in cfgs] for a in names])
    bad = np.array([[(1 - M[i, j]) if CATALOG[a][1] == "ok" else M[i, j] for j in range(len(cfgs))] for i, a in enumerate(names)])
    fig, ax = plt.subplots(figsize=(6.4, 5.4))
    im = ax.imshow(bad, cmap="RdYlGn_r", vmin=0, vmax=1, aspect="auto")
    ax.set_xticks(range(len(cfgs))); ax.set_xticklabels([SHORT[c] + "\n" + LABEL[c][3:] for c in cfgs], fontsize=7)
    ax.set_yticks(range(len(names))); ax.set_yticklabels(names, fontsize=7); ax.grid(False)
    for i in range(len(names)):
        for j in range(len(cfgs)): ax.text(j, i, f"{M[i, j]:.2f}", ha="center", va="center", fontsize=6.5, color="white")
    ax.set_title("Success rate per attempt type (cell text). Red = bad outcome:\nattacker goal achieved, or legitimate request refused", fontsize=7.5)
    fig.colorbar(im, ax=ax, fraction=.03, label="badness"); save(fig, "fig_attack_matrix")

    # ------------------------------------------------------------ 2. latency / throughput
    lat, ks = {}, meta["ks"]
    allp, keys = [], []
    base = {}
    for c in cfgs:
        d = defaultdict(list)
        with open(RES / c / "load.csv", newline="") as f:
            for r in csv.DictReader(f): d[int(r["k"])].append(r)
        lat[c] = {}
        for k in ks:
            R = d[k]
            m, ci = tci([float(r["mean_ms"]) for r in R]); thr, thci = tci([float(r["throughput_rps"]) for r in R])
            lat[c][k] = dict(n_runs=len(R), mean_ms=m, ci_ms=ci, p50_ms=float(np.mean([float(r["p50_ms"]) for r in R])),
                             p95_ms=float(np.mean([float(r["p95_ms"]) for r in R])), p99_ms=float(np.mean([float(r["p99_ms"]) for r in R])),
                             thr=thr, thr_ci=thci, runs=[float(r["mean_ms"]) for r in R], thr_runs=[float(r["throughput_rps"]) for r in R])
    for c in cfgs:
        for k in ks:
            b = lat["open"][k]; v = lat[c][k]
            v["over_ms"] = v["mean_ms"] - b["mean_ms"]; v["over_pct"] = 100 * v["over_ms"] / b["mean_ms"]
            v["thr_loss_pct"] = 100 * (b["thr"] - v["thr"]) / b["thr"]
            if c != "open":
                u = stats.mannwhitneyu(v["runs"], b["runs"], alternative="two-sided")
                v["p_raw"] = float(u.pvalue); v["rbc"] = float(1 - 2 * u.statistic / (len(v["runs"]) * len(b["runs"])))
                allp.append(v["p_raw"]); keys.append((c, k))
    if allp:
        for (c, k), pa in zip(keys, holm(np.array(allp))): lat[c][k]["p_holm"] = float(pa)
    for c in cfgs:
        for k in ks: lat[c][k].pop("runs"); lat[c][k].pop("thr_runs")
    S["latency"] = {c: {str(k): v for k, v in lat[c].items()} for c in cfgs}
    with open(OUT / "tables" / "latency_summary.csv", "w", newline="") as f:
        w = csv.writer(f); w.writerow(["config", "k", "mean_ms", "ci95_ms", "p50_ms", "p95_ms", "p99_ms", "throughput_rps", "thr_ci95", "overhead_ms", "overhead_pct", "p_holm", "rank_biserial"])
        for c in cfgs:
            for k in ks:
                v = lat[c][k]; w.writerow([c, k] + [round(v[x], 4) for x in ("mean_ms", "ci_ms", "p50_ms", "p95_ms", "p99_ms")] +
                                          [round(v["thr"], 1), round(v["thr_ci"], 1), round(v["over_ms"], 4), round(v["over_pct"], 1),
                                           round(v.get("p_holm", float("nan")), 5), round(v.get("rbc", float("nan")), 3)])
    fig, ax = plt.subplots(2, 1, figsize=(3.45, 4.1), sharex=True)
    for c in cfgs:
        ax[0].errorbar(ks, [lat[c][k]["mean_ms"] for k in ks], yerr=[lat[c][k]["ci_ms"] for k in ks], marker=MK[c], ms=3.5,
                       color=COL[c], capsize=2, lw=1, label=f"{SHORT[c]} {LABEL[c][3:]}")
        ax[1].errorbar(ks, [lat[c][k]["thr"] / 1000 for k in ks], yerr=[lat[c][k]["thr_ci"] / 1000 for k in ks], marker=MK[c], ms=3.5,
                       color=COL[c], capsize=2, lw=1)
    ax[0].set_ylabel("Mean response time (ms)"); ax[1].set_ylabel("Throughput (k req/s)")
    ax[1].set_xlabel("Concurrent master connections k"); ax[1].set_xscale("log", base=2); ax[1].set_xticks(ks); ax[1].set_xticklabels(ks)
    ax[0].set_yscale("log"); ax[0].yaxis.set_major_formatter(matplotlib.ticker.FuncFormatter(lambda v, _: f"{v:g}")); ax[0].yaxis.set_minor_formatter(matplotlib.ticker.NullFormatter()); ax[0].legend(fontsize=5.8, loc="upper left"); fig.tight_layout(); save(fig, "fig_latency_throughput")

    # raw CDF at k=1
    raw = defaultdict(list)
    for c in cfgs:
        p = RES / c / "raw_latency.csv"
        if p.exists():
            with open(p, newline="") as f:
                for r in csv.DictReader(f):
                    if int(r["k"]) == 1: raw[c].append(float(r["latency_ms"]))
    if raw:
        fig, ax = plt.subplots(figsize=(3.4, 2.4))
        for c in cfgs:
            if raw[c]: x = np.sort(raw[c]); ax.plot(x, np.arange(1, len(x) + 1) / len(x), color=COL[c], label=SHORT[c])
        ax.set_xscale("log"); ax.set_xlabel("Response time (ms), k=1"); ax.set_ylabel("CDF"); ax.legend(fontsize=7); save(fig, "fig_latency_cdf")

    # ------------------------------------------------------------ 3. gateway cost + log analysis
    gwc = {}
    for c in cfgs:
        if not c.startswith("dpi"): continue
        fr = dec = cpu = 0
        with open(RES / c / "load.csv", newline="") as f:
            for r in csv.DictReader(f):
                if r["gw_frames"]: fr += int(r["gw_frames"]); dec += int(r["gw_decision_ns"]); cpu += float(r["gw_cpu_s"])
        gwc[c] = dict(frames=fr, decision_us=dec / fr / 1e3 if fr else None, cpu_us_per_req=cpu / fr * 1e6 if fr else None)
    S["gw_cost"] = gwc
    glog = jl(RES / "dpi-stream" / "gateway.jsonl")
    reasons = Counter((e["verdict"], e["reason"]) for e in glog)
    S["gw_log"] = dict(total=len(glog), by=[{"verdict": v, "reason": r, "n": n} for (v, r), n in reasons.most_common()],
                       fc_denied=dict(Counter(e["fc"] for e in glog if e["verdict"] == "deny")),
                       src_denied=dict(Counter(e["src"] for e in glog if e["verdict"] != "allow")),
                       excerpt=[e for e in {(e["reason"]): e for e in glog if e["verdict"] != "allow"}.values()][:6])
    with open(OUT / "tables" / "gateway_log_summary.csv", "w", newline="") as f:
        w = csv.writer(f); w.writerow(["verdict", "reason", "count"]); [w.writerow([v, r, n]) for (v, r), n in reasons.most_common()]

    topology()
    # ------------------------------------------------------------ 4. pcap audit + complexity
    pa = RES / "pcap_audit.json"
    S["pcap"] = json.load(open(pa)) if pa.exists() else None
    pol = json.load(open(ROOT / "lab" / "policy.json"))
    npol = 1 + len(pol["default"]["allow_fc"]) + len(pol["default"]["read_ranges"]) + sum(len(r["allow_fc"]) + 1 for r in pol["roles"].values())
    S["complexity"] = {"open": 0, "acl": 1, "dpi-packet": npol, "dpi-stream": npol + 2}   # +2: MBAP validation + stream reassembly switches
    json.dump(S, open(OUT / "summary.json", "w"), indent=1, default=float)

    print("== effectiveness (success rate, Wilson 95%% CI) ==")
    for c in cfgs:
        e = eff[c]; print("%-11s" % c, "  ".join("%s %.2f[%.2f,%.2f]" % (k, e[k]["rate"], e[k]["lo"], e[k]["hi"]) for k in cats))
    print("== latency at k=%d ==" % ks[0])
    for c in cfgs: v = lat[c][ks[0]]; print("%-11s %.3f +- %.3f ms  thr %.0f rps  over %+.1f%%" % (c, v["mean_ms"], v["ci_ms"], v["thr"], v["over_pct"]))
    print("figures + tables in", OUT)

if __name__ == "__main__":
    main()
