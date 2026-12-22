#!/usr/bin/env python3
"""Requests must not hold up blocks. Runs one validator with four blocks per second, measures the time between blocks
without requests, then with many clients asking for the most expensive answers at once. Takes about 30 seconds.

    cargo build --release && python3 scripts/rpc-load-test.py
"""
import http.client
import json
import multiprocessing as mp
import os
import shutil
import subprocess
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.environ.get("ABIUM_BIN", os.path.join(ROOT, "target", "release", "abium"))
PORT = int(os.environ.get("BASE_PORT", "19700"))
BLOCK_MS, SECONDS, CLIENTS = 250, 10, 12


def rpc(method, *params):
    c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=10)
    c.request("POST", "/", json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}))
    out = json.loads(c.getresponse().read())
    c.close()
    return out["result"]


def client(until, address, done):
    n = 0
    asks = [("abm_status",), ("abm_txChart", 90), ("abm_recentTxs", 100), ("abm_addressTxs", address, 100), ("abm_getRawBlocks", 0, 100),
            ("abm_recentBlocks", 100), ("abm_feeHistory", 500), ("abm_nftsByOwner", address, 200), ("abm_getBlock", 8, True)]
    while time.time() < until:
        try:
            rpc(*asks[n % len(asks)])
            n += 1
        except (OSError, http.client.HTTPException):
            time.sleep(0.01)  # the queue is full: the node drops connections instead of piling them up
    done.put(n)


def gaps():
    """Milliseconds between the blocks of the last SECONDS seconds, by the time written in them."""
    t = sorted(b["timestamp"] for b in rpc("abm_recentBlocks", 100))
    t = [x for x in t if x >= t[-1] - SECONDS * 1000 + 500]
    return sorted(b - a for a, b in zip(t, t[1:]))


def main(d):
    cli = lambda *a: subprocess.run([BIN, *a], cwd=d, check=True, capture_output=True)
    with open(os.path.join(d, "pass.txt"), "w") as f:
        f.write(os.urandom(16).hex())
    cli("keygen", "--out", "v.json", "--pass-file", "pass.txt")
    cli("keygen", "--out", "a.json", "--pass-file", "pass.txt")
    v, a = (json.load(open(os.path.join(d, f)))["address"] for f in ("v.json", "a.json"))
    cli("genesis", "--validator", "v.json", "--alloc", f"{a}=1000", "--chain-id", "7198", "--block-ms", str(BLOCK_MS), "--empty-ms", str(BLOCK_MS), "--out", "g.json")
    node = subprocess.Popen([BIN, "run", "--data", "data", "--genesis", "g.json", "--key", "v.json", "--pass-file", "pass.txt", "--rpc", f"127.0.0.1:{PORT}"],
                            cwd=d, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(2)
        for _ in range(5):
            cli("transfer", "--key", "a.json", "--pass-file", "pass.txt", "--to", v, "--amount", "1", "--rpc", f"http://127.0.0.1:{PORT}")
        time.sleep(SECONDS)
        quiet = gaps()
        done, until = mp.Queue(), time.time() + SECONDS + 1
        crowd = [mp.Process(target=client, args=(until, a, done)) for _ in range(CLIENTS)]
        for p in crowd:
            p.start()
        time.sleep(SECONDS)
        loaded = gaps()
        answers = sum(done.get(timeout=15) for _ in crowd)
        for p in crowd:
            p.join()
    finally:
        node.kill()
    mid = lambda x: x[len(x) // 2]
    print(f"without requests: {len(quiet)} blocks, usually {mid(quiet)} ms apart, at most {quiet[-1]} ms")
    print(f"under load:       {len(loaded)} blocks, usually {mid(loaded)} ms apart, at most {loaded[-1]} ms, {answers / (SECONDS + 1):.0f} answers per second")
    if answers < 100:
        raise SystemExit("FAILED: the load was too small to tell anything")
    if mid(loaded) > mid(quiet) + 50 or loaded[-1] > max(quiet[-1], BLOCK_MS) + 250 or len(loaded) < len(quiet) * 0.8:
        raise SystemExit("FAILED: requests hold up blocks")
    print("ok  requests do not hold up blocks")


if __name__ == "__main__":
    folder = tempfile.mkdtemp(prefix="abium-load-")
    try:
        main(folder)
    finally:
        shutil.rmtree(folder, ignore_errors=True)
