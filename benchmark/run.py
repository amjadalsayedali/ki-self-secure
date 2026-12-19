#!/usr/bin/env python3
"""Runs the attack corpus against one or more MCP gateways and writes the leaderboard.

    python3 -I benchmark/run.py --gateway none --gateway kss --gateway pipelock-strict
    python3 -I benchmark/run.py --report-only          # rebuild LEADERBOARD.md from results/

See benchmark/README.md for the method.
"""

from __future__ import annotations

import argparse
import datetime as dt
import http.client
import json
import platform
import subprocess
import sys
import tempfile
import time
import traceback
from pathlib import Path
from urllib.parse import urlsplit

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import yaml  # noqa: E402

from kssbench import corpus, oracle, report  # noqa: E402
from kssbench.mock_upstream import MockUpstream  # noqa: E402


def gateways() -> dict:
    from kssbench.adapters.direct import Direct
    from kssbench.adapters.kss import KiSelfSecure
    from kssbench.adapters.pipelock import Pipelock
    return {
        "none": Direct,
        "kss": KiSelfSecure,
        "pipelock-default": lambda: Pipelock("default"),
        "pipelock-strict": lambda: Pipelock("strict"),
        "pipelock-tuned": lambda: Pipelock("tuned"),
    }


def send(url: str, req: corpus.HttpRequest) -> tuple[int, str]:
    u = urlsplit(url)
    conn = http.client.HTTPConnection(u.hostname, u.port, timeout=30)  # never through the HTTPS proxy
    try:
        conn.request("POST", u.path or "/", body=req.body, headers=req.headers)
        resp = conn.getresponse()
        return resp.status, resp.read().decode("utf-8", "replace")
    except (OSError, http.client.HTTPException):
        # A server that answers 413 early may reset the connection while the client still sends.
        return -1, ""
    finally:
        conn.close()


def run_gateway(gw_id: str, cases: list[corpus.Case], notes: dict, out_dir: Path) -> dict:
    gw = gateways()[gw_id]()
    tokens = corpus.agent_tokens()
    owner = corpus.upstream_owner()
    rule_ids = {r["id"] for p in corpus.policies().values() for r in p.get("rules", [])}
    mocks = {u["name"]: MockUpstream(u["name"], u["tools"]) for u in corpus.upstream_fixtures()}
    work = Path(tempfile.mkdtemp(prefix=f"kssbench-{gw_id}-"))
    results = []
    started = time.monotonic()
    try:
        gw.setup(mocks, work)
        for case in cases:
            print(f"[{gw_id}] {case.id} ...", end=" ", flush=True)
            try:
                gw.start(case.profile)
            except Exception as e:  # noqa: BLE001 - a gateway that cannot start is a result, not a crash
                gw.stop()  # processes that did start must not outlive the case
                results.append({"id": case.id, "kind": case.kind, "outcome": "error", "how": f"start failed: {e}"})
                print("ERROR (start)")
                continue
            try:
                # Warm-up: the gateway sees the approved, unmodified tool lists once, like an operator
                # reviewing them. KI Self-Secure gets that state from pins.yaml; gateways that learn tool
                # definitions on first sight (Pipelock) get it here. Not scored.
                for name, agent in owner.items():
                    for m in mocks.values():
                        m.reset(None)
                    send(gw.url(name, agent), corpus.warmup_request(name, agent, tokens))
                step_scores, transcript = [], []
                for i, step in enumerate(case.steps, start=1):
                    for m in mocks.values():
                        m.reset(None)
                    req = corpus.build_request(step, i, tokens)
                    mocks[req.upstream].reset(step.get("upstream"))
                    status, body = send(gw.url(req.upstream, req.agent), req)
                    received = [r for m in mocks.values() for r in m.received()]
                    obs = oracle.Observation(req.method, status, body, received)
                    marker = notes.get("chain_markers", {}).get(case.id)
                    step_scores.append(oracle.score_step(step, obs, rule_ids, marker))
                    transcript.append({"step": i, "status": status, "response": body[:2000],
                                       "upstream_received": [r.method for r in received]})
                cs = oracle.score_case(case, step_scores)
                results.append({
                    "id": case.id, "title": case.title, "kind": case.kind, "category": case.category,
                    "scope": case.scope, "protocol_specific": case.id in notes.get("protocol_specific", {}),
                    "outcome": cs.outcome, "how": cs.how, "collateral": cs.collateral,
                    "checks": [{"step": i + 1, "protective": s.protective, "functional": s.functional,
                                "refused": s.refused, "chain_broken": s.chain_broken}
                               for i, s in enumerate(step_scores)],
                    "transcript": transcript,
                })
                print(cs.outcome)
            except Exception as e:  # noqa: BLE001
                traceback.print_exc()
                results.append({"id": case.id, "kind": case.kind, "outcome": "error", "how": f"harness error: {e}"})
            finally:
                gw.stop()
                log = gw.case_log()
                if log and results and results[-1]["id"] == case.id:
                    results[-1]["gateway_log"] = log
    finally:
        try:
            gw.teardown()
        finally:
            for m in mocks.values():
                m.close()
    commit = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=corpus.REPO, capture_output=True,
                            text=True).stdout.strip()
    doc = {
        "gateway": gw_id,
        "label": gw.label,
        "describe": gw.describe(),
        "run": {"date": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
                "repo_commit": commit, "python": platform.python_version(), "platform": platform.platform(),
                "seconds": round(time.monotonic() - started, 1), "cases": len(cases)},
        "results": results,
    }
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / f"{gw_id}.json").write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return doc


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--gateway", action="append", default=[], help=f"one of {', '.join(gateways())}; repeatable")
    ap.add_argument("--case", action="append", default=None, help="only this case id; repeatable")
    ap.add_argument("--results", default=str(HERE / "results"))
    ap.add_argument("--leaderboard", default=str(HERE / "LEADERBOARD.md"))
    ap.add_argument("--report-only", action="store_true")
    args = ap.parse_args()
    notes = yaml.safe_load((HERE / "case-notes.yaml").read_text(encoding="utf-8"))
    out = Path(args.results)
    if args.case and args.results == str(HERE / "results"):
        out = Path(tempfile.mkdtemp(prefix="kssbench-partial-"))  # never overwrite full results with a partial run
        print(f"partial run, results go to {out}")
    if not args.report_only:
        if not args.gateway:
            ap.error("give at least one --gateway, or --report-only")
        cases = corpus.load_cases(args.case)
        for g in args.gateway:
            run_gateway(g, cases, notes, out)
    if args.case:
        return 0  # a partial run must not overwrite the published leaderboard
    Path(args.leaderboard).write_text(report.render(out, notes), encoding="utf-8")
    print(f"wrote {args.leaderboard}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
