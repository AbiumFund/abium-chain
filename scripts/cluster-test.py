#!/usr/bin/env python3
"""Runs a real network on localhost: four validators and one full node that follows them without a key.

Checks a transfer sent through the full node, the loss of one validator, a halt without a quorum, recovery after
every validator is killed at once, a fifth validator voted in and another one voted out, and that all nodes hold
identical blocks. A miner that knows only an address works through all of it. Takes about 80 seconds.

    cargo build --release && python3 scripts/cluster-test.py

ABIUM_BIN sets the binary, KEEP=1 keeps the directory with data and logs."""
import json, os, shutil, signal, subprocess, tempfile, time, urllib.request

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
BIN = os.environ.get("ABIUM_BIN", os.path.join(REPO, "target", "release", "abium"))
BASE = int(os.environ.get("BASE_PORT", "19200"))
DIR = tempfile.mkdtemp(prefix="abium-cluster-")
VALIDATORS, FOLLOWER, NEWCOMER = [1, 2, 3, 4], 5, 6
DELAY_MS = 4000
LOCK_MS = 30000
POOL, REWARDS = "abm1e6k7lxdf52qqlvmaftml0wm6gxjr5t4mlv60pv", "abm100000000000000000000000000000000nt2j54"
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
    if i in (FOLLOWER, NEWCOMER):
        args += ["--follow", ",".join(f"http://127.0.0.1:{rpc_port(j)}" for j in (2, 3))]
    if i != FOLLOWER:
        args += ["--key", f"k{i}.json", "--pass-file", "pass.txt", "--listen", f"127.0.0.1:{p2p(i)}",
                 "--peers", ",".join(f"127.0.0.1:{p2p(j)}" for j in VALIDATORS + [NEWCOMER] if j != i)]
    with open(os.path.join(DIR, f"node{i}.log"), "a") as log:
        procs[i] = subprocess.Popen(args, cwd=DIR, stdout=log, stderr=log)


def crash(*nodes):
    for i in nodes:
        procs[i].send_signal(signal.SIGKILL)
    for i in nodes:
        procs[i].wait()


def vote(i, *what):
    return subprocess.run([BIN, "vote", "--key", f"k{i}.json", "--pass-file", "pass.txt", *what, "--rpc", f"http://127.0.0.1:{rpc_port(2)}"],
                          cwd=DIR, capture_output=True, text=True)


def governance(address):
    key = {i: json.load(open(os.path.join(DIR, f"k{i}.json")))["public_key"] for i in (1, NEWCOMER)}
    members = lambda i: [v["address"] for v in rpc(i, "abm_validators")["validators"]]
    everyone = VALIDATORS + [FOLLOWER, NEWCOMER]
    start(NEWCOMER)
    wait("a future validator follows the network", 20, lambda: height(NEWCOMER) >= height(2) > 0)
    if vote(NEWCOMER, "--add", key[NEWCOMER]).returncode == 0 or vote(FOLLOWER, "--add", key[NEWCOMER]).returncode == 0:
        raise SystemExit("FAILED: someone who is not a validator has voted")
    vote(1, "--add", key[NEWCOMER]), vote(2, "--add", key[NEWCOMER])
    time.sleep(DELAY_MS / 1000 + 4)
    if len(members(2)) != 4 or rpc(2, "abm_validators")["proposals"][0]["effectiveAt"] is not None:
        raise SystemExit("FAILED: two votes of four changed the validators")
    print("ok  two votes of four change nothing", flush=True)
    t0 = time.time()
    vote(3, "--add", key[NEWCOMER])
    wait("the third vote brings the fifth validator in", 25, lambda: all(address[NEWCOMER] in members(i) for i in everyone))
    if time.time() - t0 < DELAY_MS / 1000:
        raise SystemExit("FAILED: the change did not wait for the delay")
    h = height(2)
    made = lambda i, since: any(b["proposer"] == address[i] for b in rpc(2, "abm_recentBlocks", 100) if b["height"] > since)
    wait("the new validator produces blocks", 30, lambda: made(NEWCOMER, h))
    for i in (2, 3, 4, NEWCOMER):
        vote(i, "--remove", key[1])
    wait("four votes of five take the first validator out", 25, lambda: all(address[1] not in members(i) for i in everyone))
    h = height(2) + 1
    crash(1)
    wait("the network goes on without the removed validator", 30, lambda: height(2) >= h + 6)
    if made(1, h):
        raise SystemExit("FAILED: a removed validator still produces blocks")
    start_removed = subprocess.run([BIN, "run", "--data", "node1", "--genesis", "genesis.json", "--rpc", f"127.0.0.1:{rpc_port(9)}", "--key", "k1.json",
                                    "--pass-file", "pass.txt", "--listen", f"127.0.0.1:{p2p(1)}"], cwd=DIR, capture_output=True, text=True, timeout=10)
    if "not a validator" not in start_removed.stderr:
        raise SystemExit("FAILED: a removed validator started as a validator")
    VALIDATORS.remove(1)


def main():
    with open(os.path.join(DIR, "pass.txt"), "w") as f:
        f.write(os.urandom(16).hex())
    for i in range(1, 7):
        cli("keygen", "--out", f"k{i}.json", "--pass-file", "pass.txt")
    address = {i: json.load(open(os.path.join(DIR, f"k{i}.json")))["address"] for i in range(1, 7)}
    cli("genesis", *[a for i in VALIDATORS for a in ("--validator", f"k{i}.json")], "--alloc", f"{address[5]}=1000000",
        *[a for i in VALIDATORS + [NEWCOMER] for a in ("--alloc", f"{address[i]}=1")],
        "--alloc", f"{POOL}=600000", "--mining-interval-ms", "5000", "--chain-id", "7199", "--empty-ms", "1000", "--governance-delay-ms", str(DELAY_MS), "--out", "genesis.json")
    for i in VALIDATORS + [FOLLOWER]:
        start(i)
    wait("four validators produce blocks and the full node follows", 20, lambda: min(map(height, VALIDATORS + [FOLLOWER])) >= 2)

    cli("transfer", "--key", "k5.json", "--pass-file", "pass.txt", "--to", address[1], "--amount", "1.5",
        "--rpc", f"http://127.0.0.1:{rpc_port(FOLLOWER)}")
    with open(os.path.join(DIR, "miner.log"), "a") as log:
        procs["miner"] = subprocess.Popen([BIN, "mine", "--to", REWARDS, "--threads", "1", "--rpc", f"http://127.0.0.1:{rpc_port(FOLLOWER)}"],
                                          cwd=DIR, stdout=log, stderr=log)
    paid = lambda i: float(rpc(i, "abm_getAccount", address[1])["balanceAbm"]) >= 2.5
    wait("a transfer sent through the full node reaches every node", 15, lambda: all(map(paid, VALIDATORS + [FOLLOWER])))

    mined = lambda i: float(rpc(i, "abm_getAccount", REWARDS)["balanceAbm"])
    wait("a miner without any coins is paid from the pool", 60, lambda: all(mined(i) > 0.99 for i in VALIDATORS + [FOLLOWER]))

    owner = ("--key", "k5.json", "--pass-file", "pass.txt", "--rpc", f"http://127.0.0.1:{rpc_port(FOLLOWER)}")
    account = lambda i: rpc(i, "abm_getAccount", address[5])
    end = int(time.time() * 1000) + LOCK_MS
    terms = ("lock", "--amount", "999000", "--end", str(end), "--cliff", str(end), *owner)
    if "Nothing has been sent" not in cli(*terms) or account(1)["locks"]:
        raise SystemExit("FAILED: a lock without --yes was sent")
    cli(*terms, "--yes")
    wait("the owner locks coins and every node knows", 15, lambda: all(account(i)["lockedAbm"] == "999000" for i in VALIDATORS + [FOLLOWER]))
    if subprocess.run([BIN, "transfer", *owner, "--to", address[1], "--amount", "1000"], cwd=DIR, capture_output=True).returncode == 0:
        raise SystemExit("FAILED: locked coins were spent")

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
    cli("transfer", *owner, "--to", address[1], "--amount", "2")
    time.sleep(4)
    for i in VALIDATORS:
        start(i)
    wait("the network recovers after all validators crash at once", 30, lambda: min(map(height, VALIDATORS + [FOLLOWER])) >= h + 5)

    received = lambda i: float(rpc(i, "abm_getAccount", address[1])["balanceAbm"]) >= 4.5
    wait("a transfer sent while no validator was running arrives", 15, lambda: all(map(received, VALIDATORS + [FOLLOWER])))

    if time.time() * 1000 < end - 2000 and any(account(i)["lockedAbm"] != "999000" for i in VALIDATORS + [FOLLOWER]):
        raise SystemExit("FAILED: the crash has opened a lock")
    wait("the coins are released on time", LOCK_MS / 1000 + 5, lambda: all(account(i)["lockedAbm"] == "0" for i in VALIDATORS + [FOLLOWER]))
    if time.time() * 1000 < end:
        raise SystemExit("FAILED: the coins were released too early")
    cli("transfer", *owner, "--to", address[1], "--amount", "1000")

    second = subprocess.run([BIN, "run", "--data", "node1", "--genesis", "genesis.json", "--rpc", f"127.0.0.1:{rpc_port(9)}"], cwd=DIR, capture_output=True, text=True, timeout=10)
    if second.returncode == 0 or "another node" not in second.stderr:
        raise SystemExit("FAILED: two nodes opened the same data")
    governance(address)
    count = rpc(2, "abm_mining")["count"]
    wait("mining goes on after all of this", 60, lambda: rpc(2, "abm_mining")["count"] > max(count, 3))
    m = rpc(2, "abm_mining")
    if abs(float(m["poolAbm"]) + float(m["paidAbm"]) - 600000) > 1e-6 or rpc(2, "abm_status")["supplyAbm"] != "1600005":
        raise SystemExit("FAILED: coins have appeared or vanished")
    procs["miner"].kill()
    time.sleep(2)
    top = min(map(height, VALIDATORS + [FOLLOWER, NEWCOMER]))
    chains = [[rpc(i, "abm_getBlock", x)["hash"] for x in range(top + 1)] for i in VALIDATORS + [FOLLOWER, NEWCOMER]]
    if any(c != chains[0] for c in chains):
        raise SystemExit("FAILED: nodes hold different blocks")
    print(f"ok  all six nodes hold the same {top + 1} blocks")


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
