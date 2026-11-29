"""Reward service for training: score decompiled candidates against the originals.

    python3 -m decompilai.reward_server TRAIN.jsonl [--port 8700] [--jobs N] [--setting light]
        [--bank DIR] [--numeric-strings]

Runs on the CPU machine; the GPU trainer posts batches to it over the private
network. Bind it to a private address only: it compiles and runs the code it
receives (inside the checker's sandboxed children, in a container with no
network).

POST /score   {"items": [{"id": <training id>, "completion": "<C code>"}, ...]}
          ->  {"rewards": [...], "verdicts": [...], "seconds": ...}
GET  /health  -> {"ok": true, "functions": N, "setting": "..."}

Reward: 1.0 when no divergence is found, 0.1 when the candidate compiles but
diverges, 0.0 when it does not compile or the check is inconclusive.

Opt-in (off by default, so a setting means the same as before): `--bank DIR`
replays each function's input bank (research/CHECKER-UPGRADES.md) first, and
/health and /score report the bank's version; `--numeric-strings` gives
originals that parse numbers numeric string inputs.
"""

import argparse
import json
import os
import time
import socketserver
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from multiprocessing import Pool

from .check import bank_summary, check
from .humaneval import PRELUDE, candidate_variants

SETTINGS = {
    # From the reward-setting comparison (research/PHASE1-RESULTS.md §5): light
    # wrongly accepts 2% of the outputs it accepts at 2.6 s per candidate;
    # random200 4% at 2.2 s. Light needs each function's corpus, built once
    # (tools/aws/jobs/04-corpus-part1.sh); a function without one is checked
    # on random inputs only, never with an on-the-fly corpus build.
    "light": dict(n=200, budget_ms=5000, corpus_seconds=20, corpus_max=100,
                  stop_on_timeout=True, details=False, corpus_cache_only=True),
    "random200": dict(n=200, budget_ms=5000, corpus_seconds=0, stop_on_timeout=True, details=False),
    "full": dict(n=1000, budget_ms=15000, corpus_seconds=20, details=False),
}
REWARD = {"no_divergence_found": 1.0, "diverges": 0.1}

_FUNCS = {}
_SETTING = {}


def _init(train_path, setting, bank=None, numeric_strings=False, bank_record=False):
    with open(train_path) as f:
        for line in f:
            r = json.loads(line)
            # The original is its dependencies (types, globals, callees) plus the
            # function; the candidate gets the same dependencies, as the
            # evaluation gives candidates Ghidra's type prelude.
            deps = r["source"].rsplit(r["func_def"], 1)[0] if r.get("func_def") else ""
            _FUNCS[r["id"]] = (r["source"], r["func"], deps)
    _SETTING.update(SETTINGS[setting])
    if bank:
        _SETTING["bank"] = bank
        if bank_record:  # C2: inputs that expose a divergence are added to the bank
            _SETTING["bank_record"] = True
    if numeric_strings:
        _SETTING["numeric_strings"] = True


def _readings(completion, deps):
    """Ways to read a completion, as in scoring: with the dependencies first."""
    yield deps + "\n" + completion
    for _, text in candidate_variants(completion):
        yield text
        yield deps + "\n" + text


def _score(item):
    """(reward, verdict, counterexample or None). With `details`, a diverging
    candidate's first counterexample is returned (C3 repair prompts); it costs
    one extra run of the original, only for diverging candidates."""
    fid, completion = item[0], item[1]
    details = len(item) > 2 and item[2]
    if fid not in _FUNCS:
        return 0.0, "unknown_id", None
    src, func, deps = _FUNCS[fid]
    v, first = "no_compile", None
    setting = dict(_SETTING, details=True) if details else _SETTING
    for cand in dict.fromkeys(_readings(completion, deps)):  # unique, in order
        try:
            res = check(src, cand, func=func, prelude=PRELUDE, **setting)
            v = res["verdict"]
            first = res.get("first") if details and v == "diverges" else None
        except Exception as e:  # a bad candidate must never take the service down
            v = "error:" + type(e).__name__
        if v != "no_compile":
            break
    return REWARD.get(v, 0.0), v, first


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("train")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=8700)
    ap.add_argument("--jobs", type=int, default=os.cpu_count())
    ap.add_argument("--setting", default="light", choices=sorted(SETTINGS))
    ap.add_argument("--bank", default=None,
                    help="replay the input bank in this directory first (off by default)")
    ap.add_argument("--numeric-strings", action="store_true",
                    help="numeric string inputs for originals that parse numbers (off by default)")
    ap.add_argument("--bank-record", action="store_true",
                    help="with --bank: add inputs that expose a divergence to the bank (C2; off by default)")
    ap.add_argument("--unix", default=None,
                    help="listen on this Unix socket instead of host:port, so the service can run "
                         "in a container with no network (a host-side forwarder such as socat "
                         "exposes it on the private network)")
    a = ap.parse_args()
    if a.bank_record and not a.bank:
        ap.error("--bank-record needs --bank")
    _init(a.train, a.setting, a.bank, a.numeric_strings, a.bank_record)
    pool = Pool(a.jobs, initializer=_init,
                initargs=(a.train, a.setting, a.bank, a.numeric_strings, a.bank_record))

    class Handler(BaseHTTPRequestHandler):
        def _send(self, code, obj):
            body = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path == "/health":
                health = {"ok": True, "functions": len(_FUNCS), "setting": a.setting}
                if a.bank:
                    health["bank"] = bank_summary(a.bank)
                if a.numeric_strings:
                    health["numeric_strings"] = True
                self._send(200, health)
            else:
                self._send(404, {"error": "not found"})

        def do_POST(self):
            if self.path != "/score":
                return self._send(404, {"error": "not found"})
            try:
                req = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
                details = bool(req.get("details"))
                items = [(it["id"], it["completion"], details) for it in req["items"]]
            except (ValueError, KeyError, TypeError, AttributeError) as e:
                return self._send(400, {"error": f"bad request: {e}"})
            t0 = time.time()
            out = pool.map(_score, items, chunksize=1)
            reply = {"rewards": [r for r, _, _ in out], "verdicts": [v for _, v, _ in out],
                     "seconds": round(time.time() - t0, 2)}
            if details:
                reply["details"] = [d for _, _, d in out]
            if a.bank:
                reply["bank_version"] = bank_summary(a.bank)["version"]
            self._send(200, reply)

        def address_string(self):  # a Unix socket peer has no address
            return self.client_address[0] if self.client_address else "unix"

        def log_message(self, fmt, *args):  # one line per batch is enough
            print(time.strftime("%H:%M:%S"), self.address_string(), fmt % args, flush=True)

    where = a.unix or f"{a.host}:{a.port}"
    print(f"reward server on {where}, {len(_FUNCS)} functions, setting {a.setting}, "
          f"{a.jobs} workers", flush=True)
    if a.unix:
        if os.path.exists(a.unix):
            os.unlink(a.unix)

        class UnixServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
            daemon_threads = True

        UnixServer(a.unix, Handler).serve_forever()
    else:
        ThreadingHTTPServer((a.host, a.port), Handler).serve_forever()


if __name__ == "__main__":
    main()
