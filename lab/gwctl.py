"""Tiny client for the gateway control channel:  python -m lab.gwctl [--host H] [--port P] CMD [ARG]"""
import argparse, json, socket, sys

def send(host, port, line, timeout=5):
    with socket.create_connection((host, port), timeout=timeout) as s:
        s.sendall((line + "\n").encode())
        return json.loads(s.makefile().readline())

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--host", default="127.0.0.1"); p.add_argument("--port", type=int, default=9100)
    p.add_argument("cmd", nargs="+")
    a = p.parse_args()
    print(json.dumps(send(a.host, a.port, " ".join(a.cmd))))
