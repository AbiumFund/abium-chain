#!/usr/bin/env python3
"""Проверка сети из четырёх нод на localhost: консенсус по TCP, перевод, отказ одной ноды, догонка.

Запуск из корня репозитория после `cargo build --release`:  python3 scripts/cluster-test.py
Бинарник можно указать через ABIUM_BIN, KEEP=1 оставляет каталог с данными нод."""
import json, os, shutil, subprocess, tempfile, time, urllib.request

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
BIN = os.environ.get("ABIUM_BIN", os.path.join(REPO, "target", "release", "abium"))
D = tempfile.mkdtemp(prefix="abium-cluster-")
N = 4
PASS = "pass.txt"
def p2p(i): return 7000 + i
def rpc_port(i): return 8650 + i

def run(*args):
    r = subprocess.run([BIN, *args], cwd=D, capture_output=True, text=True)
    if r.returncode != 0:
        raise SystemExit(f"abium {args[0]}: {r.stderr.strip()}")
    return r.stdout.strip()

def rpc(i, method, params=None):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or []}).encode()
    req = urllib.request.Request(f"http://127.0.0.1:{rpc_port(i)}/", data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=5) as r:
        v = json.load(r)
    if "error" in v:
        raise RuntimeError(f"{method}: {v['error']}")
    return v["result"]

def heights(nodes):
    out = {}
    for i in nodes:
        try:
            out[i] = rpc(i, "abm_status")["height"]
        except Exception:
            out[i] = None
    return out

def wait_until(pred, timeout, what):
    t0 = time.time()
    while time.time() - t0 < timeout:
        if pred():
            return
        time.sleep(0.5)
    raise SystemExit(f"не дождался: {what}")

def start(i):
    peers = ",".join(f"127.0.0.1:{p2p(j)}" for j in range(1, N + 1) if j != i)
    log = open(os.path.join(D, f"node{i}.log"), "a")
    return subprocess.Popen([BIN, "run", "--data", f"data{i}", "--genesis", "genesis.json", "--key", f"k{i}.json",
                             "--pass-file", PASS, "--listen", f"127.0.0.1:{p2p(i)}", "--peers", peers,
                             "--rpc", f"127.0.0.1:{rpc_port(i)}"], cwd=D, stdout=log, stderr=subprocess.STDOUT)

def agree(nodes):
    h = min(heights(nodes).values())
    hashes = {i: rpc(i, "abm_getBlock", [h])["hash"] for i in nodes}
    return h, len(set(hashes.values())) == 1

def main():
    shutil.rmtree(D, ignore_errors=True)
    os.makedirs(D)
    open(os.path.join(D, PASS), "w").write("test-pass-12345\n")
    for i in range(1, N + 1):
        run("keygen", "--out", f"k{i}.json", "--pass-file", PASS)
        os.makedirs(os.path.join(D, f"data{i}"))
    run("keygen", "--out", "alice.json", "--pass-file", PASS)
    run("keygen", "--out", "bob.json", "--pass-file", PASS)
    alice = run("address", "--key", "alice.json", "--pass-file", PASS)
    bob = run("address", "--key", "bob.json", "--pass-file", PASS)
    gen = ["genesis"] + sum((["--validator", f"k{i}.json"] for i in range(1, N + 1)), []) + \
        ["--alloc", f"{alice}=1000000", "--out", "genesis.json", "--block-ms", "500", "--empty-ms", "2000"]
    run(*gen)
    print("сеть:", N, "валидатора, кворум", 2 * N // 3 + 1)

    procs = {i: start(i) for i in range(1, N + 1)}
    try:
        wait_until(lambda: all(h is not None for h in heights(range(1, N + 1)).values()), 20, "RPC всех нод")
        print("1) ноды подняты, высоты:", heights(range(1, N + 1)))

        run("transfer", "--key", "alice.json", "--pass-file", PASS, "--to", bob, "--amount", "5",
            "--rpc", f"http://127.0.0.1:{rpc_port(1)}")
        want = str(5 * 10**18)
        wait_until(lambda: all(rpc(i, "abm_getAccount", [bob])["balance"] == want for i in range(1, N + 1)),
                   40, "перевод дошёл до всех нод")
        print("2) перевод 5 ABM на адрес Боба есть на всех 4 нодах")

        h, same = agree(range(1, N + 1))
        print(f"3) блок на высоте {h} одинаков у всех нод: {same}")
        assert same, "ноды разошлись"

        procs[4].terminate(); procs[4].wait()
        before = heights([1, 2, 3]); time.sleep(8); after = heights([1, 2, 3])
        print("4) нода 4 остановлена. Высоты 1-3 до:", before, "после:", after)
        assert all(after[i] > before[i] for i in [1, 2, 3]), "без одной ноды сеть встала"

        procs[4] = start(4)
        wait_until(lambda: heights([4])[4] is not None, 20, "RPC ноды 4")
        time.sleep(12)
        now = heights(range(1, N + 1))
        h, same = agree(range(1, N + 1))
        print(f"5) нода 4 перезапущена и догнала: высоты {now}, блок {h} одинаков: {same}")
        assert same and now[4] >= h, "догонка не сработала"
        print("ВСЕ ПРОВЕРКИ ПРОШЛИ")
    finally:
        for p in procs.values():
            p.terminate()
        for p in procs.values():
            p.wait()
        for i in range(1, N + 1):
            with open(os.path.join(D, f"node{i}.log")) as f:
                lines = f.read().splitlines()
            blocks = [l for l in lines if "блок #" in l]
            bad = [l for l in lines if "не подключился" in l or "паник" in l.lower() or "panic" in l.lower()]
            print(f"лог ноды {i}: блоков {len(blocks)}, ошибок {len(bad)}" + (f", первая: {bad[0]}" if bad else ""))
        if not os.environ.get("KEEP"):
            shutil.rmtree(D, ignore_errors=True)

if __name__ == "__main__":
    main()
