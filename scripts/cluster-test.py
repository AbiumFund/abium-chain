#!/usr/bin/env python3
"""Runs a real network on localhost: four validators and one full node that follows them without a key.

Checks a transfer sent through the full node, the loss of one validator, a halt without a quorum, recovery after
every validator is killed at once, and that all nodes hold identical blocks. Takes about 40 seconds.

    cargo build --release && python3 scripts/cluster-test.py

ABIUM_BIN sets the binary, KEEP=1 keeps the directory with data and logs."""
import json, os, shutil, signal, subprocess, tempfile, time, urllib.request

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
BIN = os.environ.get("ABIUM_BIN", os.path.join(REPO, "target", "release", "abium"))
BASE = int(os.environ.get("BASE_PORT", "19200"))
DIR = tempfile.mkdtemp(prefix="abium-cluster-")
VALIDATORS, FOLLOWER = [1, 2, 3, 4], 5
procs = {}


def p2p(i): return BASE + i
def rpc_port(i): return BASE + 50 + i


def cli(*args):
    r = subprocess.run([BIN, *args], cwd=DIR, capture_output=True, text=True)
    if r.returncode:
        raise SystemExit(f"abium {args[0]}: {r.stderr.strip()}")
    return r.stdout.strip()


def rpc(i, method, *params):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    with urllib.request.urlopen(urllib.request.Request(f"http://127.0.0.1:{rpc_port(i)}/", data=body), timeout=5) as r:
        v = json.load(r)
    if "error" in v:
        raise RuntimeError(f"{method}: {v['error']}")
    return v["result"]


def height(i):
    try:
        return rpc(i, "abm_status")["height"]
    except OSError:
        return -1


def wait(what, seconds, check):
    t0 = time.time()
    while not check():
        if time.time() - t0 > seconds:
            raise SystemExit(f"FAILED: {what}; heights {[height(i) for i in VALIDATORS + [FOLLOWER]]}, logs in {DIR}")
        time.sleep(0.2)
    print(f"ok  {what} ({time.time() - t0:.1f} s)", flush=True)


def start(i):
    args = [BIN, "run", "--data", f"node{i}", "--genesis", "genesis.json", "--rpc", f"127.0.0.1:{rpc_port(i)}"]
    if i == FOLLOWER:
        args += ["--follow", ",".join(f"http://127.0.0.1:{rpc_port(j)}" for j in VALIDATORS[:2])]
    else:
        args += ["--key", f"k{i}.json", "--pass-file", "pass.txt", "--listen", f"127.0.0.1:{p2p(i)}",
                 "--peers", ",".join(f"127.0.0.1:{p2p(j)}" for j in VALIDATORS if j != i)]
    with open(os.path.join(DIR, f"node{i}.log"), "a") as log:
        procs[i] = subprocess.Popen(args, cwd=DIR, stdout=log, stderr=log)


def crash(*nodes):
    for i in nodes:
        procs[i].send_signal(signal.SIGKILL)
    for i in nodes:
        procs[i].wait()


def main():
    with open(os.path.join(DIR, "pass.txt"), "w") as f:
        f.write(os.urandom(16).hex())
    for i in range(1, 6):
        cli("keygen", "--out", f"k{i}.json", "--pass-file", "pass.txt")
    address = {i: json.load(open(os.path.join(DIR, f"k{i}.json")))["address"] for i in range(1, 6)}
    cli("genesis", *[a for i in VALIDATORS for a in ("--validator", f"k{i}.json")], "--alloc", f"{address[5]}=1000000",
        "--chain-id", "7199", "--empty-ms", "2000", "--out", "genesis.json")
    for i in VALIDATORS + [FOLLOWER]:
        start(i)
    wait("four validators produce blocks and the full node follows", 20, lambda: min(map(height, VALIDATORS + [FOLLOWER])) >= 2)

    cli("transfer", "--key", "k5.json", "--pass-file", "pass.txt", "--to", address[1], "--amount", "1.5",
        "--rpc", f"http://127.0.0.1:{rpc_port(FOLLOWER)}")
    paid = lambda i: float(rpc(i, "abm_getAccount", address[1])["balanceAbm"]) >= 1.5
    wait("a transfer sent through the full node reaches every node", 15, lambda: all(map(paid, VALIDATORS + [FOLLOWER])))

    crash(3)
    h = height(1)
    wait("the network goes on without one validator", 30, lambda: height(1) >= h + 3)
    start(3)
    wait("the validator that came back catches up", 20, lambda: height(3) >= height(1) > 0)

    crash(1, 2)
    time.sleep(1)
    h = height(4)
    time.sleep(5)
    if height(4) > h:
        raise SystemExit("FAILED: two validators of four made a block final")
    print("ok  two validators of four cannot finalize anything", flush=True)
    start(1), start(2)
    wait("the network recovers", 30, lambda: min(map(height, VALIDATORS)) >= h + 2)

    crash(*VALIDATORS)
    for i in VALIDATORS:
        start(i)
    wait("the network recovers after all validators crash at once", 30, lambda: min(map(height, VALIDATORS + [FOLLOWER])) >= h + 5)

    second = subprocess.run([BIN, "run", "--data", "node1", "--genesis", "genesis.json", "--rpc", f"127.0.0.1:{rpc_port(9)}"], cwd=DIR, capture_output=True, text=True, timeout=10)
    if second.returncode == 0 or "another node" not in second.stderr:
        raise SystemExit("FAILED: two nodes opened the same data")
    top = min(map(height, VALIDATORS + [FOLLOWER]))
    chains = [[rpc(i, "abm_getBlock", x)["hash"] for x in range(top + 1)] for i in VALIDATORS + [FOLLOWER]]
    if any(c != chains[0] for c in chains):
        raise SystemExit("FAILED: nodes hold different blocks")
    print(f"ok  all five nodes hold the same {top + 1} blocks")


try:
    main()
    failed = False
except BaseException:
    failed = True
    raise
finally:
    for p in procs.values():
        p.kill()
    if not failed and not os.environ.get("KEEP"):
        shutil.rmtree(DIR, ignore_errors=True)
