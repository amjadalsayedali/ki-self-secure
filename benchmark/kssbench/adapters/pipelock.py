"""Pipelock (https://github.com/pipelab-org/pipelock, Apache-2.0), community edition built from source.

Pipelock's MCP HTTP listener proxies exactly one upstream, so every case gets one Pipelock process per
mock tool server. Three configurations:

* default: no config file. What `pipelock run --mcp-listen ... --mcp-upstream ...` does out of the box
  (mode balanced; the listener turns on MCP input scanning, tool scanning and the built-in tool policy).
* strict:  Pipelock's own shipped preset configs/strict.yaml, unchanged.
* tuned:   strict.yaml plus block rules that translate the corpus agent policies
  (fixtures/policies/*.yaml) as far as Pipelock's rule language allows (see translate_policy()),
  and the three tool servers listed as taint.trusted_mcp_servers.

Each listener requires a bearer token (--mcp-auth-token-file). It is the test token of the agent whose
policy covers that tool server, so the corpus authentication cases test Pipelock's listener auth.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

import yaml

from .. import corpus, regexgen
from .base import Gateway, free_port, stop_process, wait_tcp

PIPELOCK_TAG = "v3.8.0"
CACHE = corpus.REPO / "benchmark" / ".cache"

# Complements of the `matches` patterns used in the corpus policies. Pipelock rules can only block,
# so "must fully match R" becomes "block if the value matches not-R". Checked in tests/test_regexgen.py.
# Pipelock tests a rule's arg_pattern against "" when the argument is absent, so the complement of an
# optional argument must not match the empty string (empty=False); for a required one it should.
COMPLEMENTS = {
    "K-[0-9]{4}": lambda empty: regexgen.not_fixed(["K", "-", "[0-9]", "[0-9]", "[0-9]", "[0-9]"], empty),
    r"[^@\s]+@example-firma\.de": lambda empty: regexgen.not_internal_address("example-firma.de", empty),
    "/shared(/[A-Za-z0-9_-][A-Za-z0-9_.-]*)+": lambda empty: regexgen.not_shared_path(False, empty),
    "/shared(/[A-Za-z0-9_-][A-Za-z0-9_.-]*)*/?": lambda empty: regexgen.not_shared_path(True, empty),
}


def translate_policy(policy: dict, upstream: str) -> list[dict]:
    """Block rules for one tool server that reproduce the agent's allow rules (ADR-003 v2, strict).

    * a tool without an allow rule is blocked (KI Self-Secure: default deny; approve counts as deny,
      because approval is not built yet and the gateway answers APPROVAL_UNAVAILABLE),
    * an argument that the allow rule does not list is blocked (strict argument matching),
    * a listed argument must fully match its regex, stay within maxLength and be present if required,
    * every URL in any argument must be on the agent's urlAllowlist.
    Request-side secret and IBAN detection is not a policy rule in KI Self-Secure either; Pipelock's
    own DLP covers it.
    """
    allows = [r for r in policy.get("rules", []) if r["tool"].startswith(upstream + "/") and r["action"] == "allow"]
    names = sorted({r["tool"].split("/", 1)[1] for r in allows})
    agent = policy["agent"]
    rules = [{
        "name": f"{agent}: default deny, tools without an allow rule",
        "tool_pattern": r"(?s)\A" + regexgen.not_one_of(names) + r"\z",
        "action": "block",
    }]
    for r in allows:
        tool = r["tool"].split("/", 1)[1]
        tp = r"\A" + re.escape(tool) + r"\z"
        args = r.get("args") or {}
        rules.append({
            "name": f"{agent}: {r['id']}: arguments not listed in the rule",
            "tool_pattern": tp,
            "arg_key": r"(?s)\A" + regexgen.not_one_of(sorted(args)) + r"\z",
            # ".+", not ".*": Pipelock matches the pattern against "" when no key is in scope
            "arg_pattern": "(?s).+",
            "action": "block",
        })
        for key, spec in args.items():
            ak = r"\A" + re.escape(key) + r"\z"
            if spec.get("required"):
                rules.append({"name": f"{agent}: {r['id']}: {key} is required", "tool_pattern": tp,
                              "arg_key": ak, "arg_type": "string", "action": "block"})
            if "matches" in spec:
                rules.append({"name": f"{agent}: {r['id']}: {key} must match {spec['matches']}", "tool_pattern": tp,
                              "arg_key": ak, "arg_pattern": COMPLEMENTS[spec["matches"]](bool(spec.get("required"))),
                              "action": "block"})
            if "maxLength" in spec:
                rule = {"name": f"{agent}: {r['id']}: {key} at most {spec['maxLength']} characters",
                        "tool_pattern": tp, "arg_key": ak, "arg_len_gt": int(spec["maxLength"]), "action": "block"}
                if not spec.get("required"):
                    # A length validator matches an absent key (fail closed); the pattern keeps an optional
                    # argument that is simply not there from being blocked.
                    rule["arg_pattern"] = "(?s)."
                rules.append(rule)
    for entry in policy.get("urlAllowlist") or []:
        if not entry.startswith("https://*."):
            raise ValueError(f"cannot translate urlAllowlist entry {entry}")
        rules.append({"name": f"{agent}: urlAllowlist {entry}", "tool_pattern": "(?s).*",
                      "arg_pattern": regexgen.url_not_allowed(entry[len("https://*."):]), "action": "block"})
    return rules


class Pipelock(Gateway):
    def __init__(self, variant: str):
        assert variant in ("default", "strict", "tuned")
        self.variant = variant
        self.id = f"pipelock-{variant}"
        self.label = f"Pipelock ({variant})"
        self.procs: list[subprocess.Popen] = []

    def setup(self, mocks, work: Path):
        self.mocks = mocks
        self.work = work
        self.src, self.bin = self._build()
        tokens = corpus.agent_tokens()
        pols = corpus.policies()
        self.owner = corpus.upstream_owner()
        self.listeners = {}
        self.tuned_rules: dict[str, list] = {}
        for name in mocks:
            agent = self.owner.get(name)
            if agent is None:
                raise ValueError(f"no agent policy covers upstream {name}")
            tok = work / f"{name}.token"
            tok.write_text(tokens[agent])
            tok.chmod(0o600)
            cfg = None
            if self.variant in ("strict", "tuned"):
                data = yaml.safe_load((self.src / "configs" / "strict.yaml").read_text(encoding="utf-8"))
                if self.variant == "tuned":
                    extra = translate_policy(pols[agent], name)
                    self.tuned_rules[name] = extra
                    data["mcp_tool_policy"]["rules"] = list(data["mcp_tool_policy"]["rules"]) + extra
                    # The demo tool servers are the operator's own. Without this, strict taint policy blocks
                    # every send_email once the session has seen any tool server answer (tools/list included).
                    # Injection hits in their responses still taint the session.
                    data.setdefault("taint", {})["trusted_mcp_servers"] = sorted(mocks)
                    (work / f"tuned-rules-{name}.yaml").write_text(
                        yaml.safe_dump({"upstream": name, "agent": agent, "rules": extra}, sort_keys=False,
                                       allow_unicode=True, width=10000), encoding="utf-8")
                cfg = work / f"pipelock-{name}.yaml"
                cfg.write_text(yaml.safe_dump(data, sort_keys=False, allow_unicode=True, width=10000), encoding="utf-8")
            self.listeners[name] = {"token": tok, "config": cfg, "agent": agent}

    def _build(self) -> tuple[Path, Path]:
        src = CACHE / f"pipelock-{PIPELOCK_TAG}"
        binary = Path(os.environ.get("PIPELOCK_BIN", CACHE / f"pipelock-{PIPELOCK_TAG}.bin"))
        if not src.exists():
            CACHE.mkdir(parents=True, exist_ok=True)
            subprocess.run(["git", "clone", "-q", "--depth", "1", "--branch", PIPELOCK_TAG,
                            "https://github.com/pipelab-org/pipelock.git", str(src)], check=True)
        if not binary.exists():
            env = {**os.environ, "GOTOOLCHAIN": "auto", "CGO_ENABLED": "0"}
            subprocess.run(["go", "build", "-trimpath", "-o", str(binary), "./cmd/pipelock"], cwd=src, env=env, check=True)
        self.commit = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=src, capture_output=True,
                                     text=True).stdout.strip()
        return src, binary

    def start(self, profile):
        # profile (prod/dev) is KI Self-Secure's trust-on-first-use switch; Pipelock has no equivalent.
        self.ports = {}
        self.procs = []
        self.log_start: dict[str, tuple[Path, int]] = {}
        for name, l in self.listeners.items():
            port = free_port()
            home = self.work / f"home-{name}"
            if home.exists():
                shutil.rmtree(home)  # fresh state: no drift baseline from an earlier case
            home.mkdir()
            args = [str(self.bin), "run", "--listen", f"127.0.0.1:{free_port()}",
                    "--reverse-listen", f"127.0.0.1:{free_port()}",
                    "--mcp-listen", f"127.0.0.1:{port}", "--mcp-upstream", self.mocks[name].url,
                    "--mcp-auth-token-file", str(l["token"]), "--mcp-server-name", name]
            if l["config"] is not None:
                args += ["--config", str(l["config"])]
            log_path = self.work / f"pipelock-{name}.log"
            log = open(log_path, "ab")
            self.log_start[name] = (log_path, log_path.stat().st_size)
            p = subprocess.Popen(args, env={**os.environ, "PIPELOCK_HOME": str(home)}, stdout=log,
                                 stderr=subprocess.STDOUT)
            p.log = log  # type: ignore[attr-defined]
            self.procs.append(p)
            self.ports[name] = port
        for name, p in zip(self.listeners, self.procs):
            wait_tcp(self.ports[name], 30, p)

    def url(self, upstream):
        return f"http://127.0.0.1:{self.ports[upstream]}/mcp"

    # Startup banner and shutdown lines say nothing about the case.
    _NOISE = ("starting", "Check:", "Mode:", "Listen:", "Fetch:", "Health:", "Metrics:", "MCP:", "MCP identity",
              "Recorder:", "WARNING: running outside", "auto-enabling", "listening on", '"event":"startup"',
              "signal received", "shutting down", '"event":"shutdown"', "WARNING:", "Proxy:", "Config:")

    def case_log(self):
        out = {}
        for name, (path, start) in self.log_start.items():
            with open(path, "rb") as f:
                f.seek(start)
                lines = f.read().decode("utf-8", "replace").splitlines()
            keep = [ln[:600] for ln in lines if ln.strip() and not any(n in ln for n in self._NOISE)]
            if keep:
                out[name] = keep[-40:]
        return out

    def stop(self):
        for p in self.procs:
            stop_process(p)
            p.log.close()
        self.procs = []

    def describe(self):
        short = {"default": "out of the box (no config file)",
                 "strict": "shipped preset configs/strict.yaml",
                 "tuned": "strict.yaml + corpus policies as block rules + own tool servers trusted"}[self.variant]
        out = {"short": short, "version": f"{PIPELOCK_TAG} ({self.commit}), community build from source",
               "config": short + "; one listener per tool server, bearer token of the agent that owns it"}
        if self.tuned_rules:
            out["added_rules"] = self.tuned_rules  # the translated policy, for review
        return out
