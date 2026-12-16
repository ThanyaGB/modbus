#!/usr/bin/env python3
"""Run the complete experiment campaign and collect every artefact into ./results.

  python orchestrate.py                 # Docker mode (all four configurations, full 30 runs/point)
  python orchestrate.py --quick         # Docker mode, small campaign (smoke test, ~3 min)
  python orchestrate.py --local --quick # NO Docker: loopback dry run (3 configs) to validate the pipeline
"""
import argparse, json, os, platform, shutil, subprocess, sys, time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
RES = ROOT / "results"
ALL = ["open", "acl", "dpi-packet", "dpi-stream"]


def sh(cmd, check=True, **kw):
    r = subprocess.run(cmd, capture_output=True, text=True, **kw)
    if check and r.returncode != 0:
        sys.exit("command failed: %s\n%s\n%s" % (" ".join(map(str, cmd)), r.stdout, r.stderr))
    return r


class DockerEnv:
    name = "docker"
    plc_target = "172.20.2.10:502"
    gw_for_clients = "172.20.1.254:9100"
    configs = ALL
    SRC = {"attacker": "172.20.1.66", "scada": "172.20.1.10", "engws": "172.20.1.20"}

    def dc(self, *a, check=True): return sh(["docker", "compose", *a], check=check, cwd=ROOT)
    def up(self):
        sh(["docker", "version"]); RES.mkdir(exist_ok=True)
        self.dc("build"); self.dc("up", "-d"); time.sleep(3)
    def down(self): self.dc("down", check=False)
    def target(self, cfg): return self.plc_target                    # transparent: clients always dial the PLC
    def rpath(self, rel): return "/results/" + rel
    def hpath(self, rel): return RES / rel
    def set_mode(self, cfg):
        print(self.dc("exec", "-T", "firewall", "/fw.sh", cfg).stdout.strip())
        if cfg.startswith("dpi"): self.gw("MODE " + cfg.split("-")[1])
    def gw(self, cmd): return json.loads(self.dc("exec", "-T", "firewall", "python", "-m", "lab.gwctl", *cmd.split(" ", 1)).stdout)
    def capture(self, on, cfg):
        self.dc("exec", "-T", "firewall", "/fw.sh", "capture-start" if on else "capture-stop", cfg)
    def run(self, role, args, background=False):
        svc = role
        return self.dc("exec", "-T", svc, "python", "-m", "lab.experiments", *args)
    def src(self, role): return self.SRC[role]
    def gw_arg(self, cfg): return self.gw_for_clients if cfg.startswith("dpi") else None
    def policy_note(self): return "lab/policy.json"


class LocalEnv:
    name = "local"
    configs = ["open", "dpi-packet", "dpi-stream"]
    SRC = {"attacker": "127.0.0.66", "scada": "127.0.0.10", "engws": "127.0.0.20"}
    PLC, GWP, CTL = 1502, 15020, 19100

    def up(self):
        RES.mkdir(exist_ok=True)
        pol = json.load(open(ROOT / "lab" / "policy.json"))
        pol["roles"] = {self.SRC["engws"]: pol["roles"]["172.20.1.20"]}
        json.dump(pol, open(RES / "policy_local.json", "w"), indent=1)
        self.procs = [
            subprocess.Popen([sys.executable, "-m", "lab.plc", "--bind", "127.0.0.1", "--port", str(self.PLC),
                              "--journal", str(RES / "plc_journal.jsonl")], cwd=ROOT),
            subprocess.Popen([sys.executable, "-m", "lab.gateway", "--bind", "127.0.0.1", "--port", str(self.GWP),
                              "--ctl-bind", "127.0.0.1", "--ctl-port", str(self.CTL), "--upstream", "127.0.0.1:%d" % self.PLC,
                              "--policy", str(RES / "policy_local.json")], cwd=ROOT)]
        time.sleep(1.5)
    def down(self):
        for p in self.procs: p.terminate()
    def target(self, cfg): return "127.0.0.1:%d" % (self.PLC if cfg == "open" else self.GWP)
    def rpath(self, rel): return str(RES / rel)
    def hpath(self, rel): return RES / rel
    def set_mode(self, cfg):
        if cfg.startswith("dpi"): self.gw("MODE " + cfg.split("-")[1])
    def gw(self, cmd):
        sys.path.insert(0, str(ROOT)); from lab import gwctl
        return gwctl.send("127.0.0.1", self.CTL, cmd)
    def capture(self, on, cfg): pass
    def run(self, role, args):
        return sh([sys.executable, "-m", "lab.experiments", *args], cwd=ROOT)
    def src(self, role): return self.SRC[role]
    def gw_arg(self, cfg): return "127.0.0.1:%d" % self.CTL if cfg.startswith("dpi") else None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--local", action="store_true"); ap.add_argument("--quick", action="store_true")
    ap.add_argument("--reps", type=int); ap.add_argument("--runs", type=int); ap.add_argument("--requests", type=int)
    ap.add_argument("--ks"); ap.add_argument("--keep-up", action="store_true", help="do not stop containers at the end")
    a = ap.parse_args()
    reps = a.reps or (8 if a.quick else 30)
    runs = a.runs or (5 if a.quick else 30)
    requests = a.requests or (600 if a.quick else 2000)
    ks = a.ks or ("1,4,16" if a.quick else "1,2,4,8,16,32")
    env = LocalEnv() if a.local else DockerEnv()

    if RES.exists():
        for p in RES.iterdir():
            shutil.rmtree(p) if p.is_dir() else p.unlink()
    env.up()
    meta = dict(mode=env.name, reps=reps, runs=runs, requests=requests, ks=[int(x) for x in ks.split(",")],
                configs=env.configs, started=time.strftime("%Y-%m-%d %H:%M:%S"), python=platform.python_version(),
                platform=platform.platform(), windows={}, quick=a.quick)
    try:
        if env.name == "docker":
            meta["docker"] = sh(["docker", "--version"]).stdout.strip()
            meta["kernel"] = sh(["docker", "compose", "exec", "-T", "firewall", "uname", "-sr"], cwd=ROOT).stdout.strip()
        for ci, cfg in enumerate(env.configs):
            print("\n=== configuration: %s ===" % cfg, flush=True)
            env.hpath(cfg).mkdir(parents=True, exist_ok=True)
            env.set_mode(cfg)
            if cfg.startswith("dpi"):
                env.gw("LOG " + env.rpath(cfg + "/gateway.jsonl")); env.gw("LOGALLOWED 1"); env.gw("RESET")
            env.capture(True, cfg)
            t0 = time.time()
            for role in ("scada", "engws", "attacker"):
                env.run(role, ["effect", "--config", cfg, "--role", role, "--target", env.target(cfg),
                               "--src-ip", env.src(role), "--reps", str(reps), "--tid-offset", str(ci * 3000), "--out", env.rpath("%s/effect_%s.jsonl" % (cfg, role))])
            time.sleep(0.5)
            env.capture(False, cfg)
            t1 = time.time()
            if cfg.startswith("dpi"):
                json.dump(env.gw("STATS"), open(env.hpath(cfg + "/gw_stats_effect.json"), "w"), indent=1)
                env.gw("LOGALLOWED 0"); env.gw("LOG -")
            gw = env.gw_arg(cfg)
            args = ["load", "--config", cfg, "--target", env.target(cfg), "--src-ip", env.src("scada"), "--ks", ks,
                    "--runs", str(runs), "--requests", str(requests), "--out", env.rpath(cfg + "/load.csv")]
            if gw: args += ["--gw", gw]
            env.run("scada", args)
            meta["windows"][cfg] = [t0, t1]
        meta["finished"] = time.strftime("%Y-%m-%d %H:%M:%S")
        json.dump(meta, open(RES / "runs.json", "w"), indent=1)
        if env.name == "docker" and (RES / "pcaps").exists():
            sh([sys.executable, "-m", "lab.pcap_audit", str(RES / "pcaps")], cwd=ROOT)
    finally:
        if not a.keep_up: env.down()
    print("\nAll raw data collected in", RES, "\nNext:  python analyze.py && python build_docs.py")

if __name__ == "__main__":
    main()
