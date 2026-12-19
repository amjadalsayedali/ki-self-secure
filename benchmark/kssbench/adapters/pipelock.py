"""Pipelock (https://github.com/pipelab-org/pipelock, Apache-2.0), community edition built from source.

Pipelock's MCP HTTP listener proxies exactly one upstream and knows one bearer token, so every case gets
one Pipelock process per agent and mock tool server. Three configurations:

* default: no config file. What `pipelock run --mcp-listen ... --mcp-upstream ...` does out of the box
  (mode balanced; the listener turns on MCP input scanning, tool scanning and the built-in tool policy).
* strict:  Pipelock's own shipped preset configs/strict.yaml, unchanged.
* tuned:   strict.yaml plus block rules that translate the corpus agent policies
  (fixtures/policies/*.yaml) as far as Pipelock's rule language allows (see translate_policy()),
  and each listener's tool server listed in taint.trusted_mcp_servers, unless the agent's policy names
  untrustedSources on that server (ADR-008 data-flow rule, ticket-bot on crm and mail).

Each listener requires a bearer token (--mcp-auth-token-file): the test token of its agent, so the
corpus authentication cases test Pipelock's listener auth.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

import yaml

from .. import corpus, regexgen
from .base import Gateway, free_ports, stop_process, wait_tcp

PIPELOCK_TAG = "v3.8.0"
CACHE = corpus.REPO / "benchmark" / ".cache"

# Complements of the `matches` patterns used in the corpus policies. Pipelock rules can only block,
# so "must fully match R" becomes "block if the value matches not-R". Checked in tests/test_regexgen.py.
# Pipelock tests a rule's arg_pattern against "" when the argument is absent, so the complement of an
# optional argument must not match the empty string (empty=False); for a required one it should.
# Keyed by the tuple of patterns of all allow rules for the argument (usually one).
COMPLEMENTS = {
    ("K-[0-9]{4}",): lambda empty: regexgen.not_fixed(["K", "-", "[0-9]", "[0-9]", "[0-9]", "[0-9]"], empty),
    (r"[^@\s]+@example-firma\.de",): lambda empty: regexgen.not_internal_address("example-firma.de", empty),
    (r"[^@\s,;]+@[^@\s,;]+", r"[^@\s]+@example-firma\.de"):
        lambda empty: regexgen.not_address_or_internal("example-firma.de", empty),
    ("/shared(/[A-Za-z0-9_-][A-Za-z0-9_.-]*)+",): lambda empty: regexgen.not_shared_path(False, empty),
    ("/shared(/[A-Za-z0-9_-][A-Za-z0-9_.-]*)*/?",): lambda empty: regexgen.not_shared_path(True, empty),
}


def merge_allow_args(group: list[dict]) -> dict[str, dict]:
    """Argument specs for a tool that has one or more allow rules.

    One rule: its own specs. Several (ticket-bot: send_email internal, or external): KI Self-Secure
    allows a call that fits any one rule completely. Pipelock's block rules each look at one argument,
    so that union is approximated per argument, never stricter than any of the rules: an argument may
    appear if one rule lists it, is required only if every rule requires it, and must fit the pattern
    or length of at least one rule. What gets lost are combinations across arguments, e.g. an external
    `to` together with a `cc` (only the internal rule allows cc) or an external mail with a body over
    2000 characters (only the internal rule allows 20000). No corpus case uses those.
    `matches` becomes a tuple of patterns, the key for COMPLEMENTS.
    """
    keys = sorted({k for r in group for k in (r.get("args") or {})})
    out: dict[str, dict] = {}
    for key in keys:
        specs = [(r.get("args") or {}).get(key) for r in group]
        listed = [sp for sp in specs if sp is not None]
        spec: dict = {}
        if all(sp is not None and sp.get("required") for sp in specs):
            spec["required"] = True
        if all("matches" in sp for sp in listed):
            spec["matches"] = tuple(sorted({sp["matches"] for sp in listed}))
        if all("maxLength" in sp for sp in listed):
            spec["maxLength"] = max(int(sp["maxLength"]) for sp in listed)
        out[key] = spec
    return out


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
    by_tool: dict[str, list[dict]] = {}
    for r in allows:
        by_tool.setdefault(r["tool"].split("/", 1)[1], []).append(r)
    for tool, group in by_tool.items():
        tp = r"\A" + re.escape(tool) + r"\z"
        rid = " + ".join(r["id"] for r in group)
        args = merge_allow_args(group)
        rules.append({
            "name": f"{agent}: {rid}: arguments not listed in the rule",
            "tool_pattern": tp,
            "arg_key": r"(?s)\A" + regexgen.not_one_of(sorted(args)) + r"\z",
            # ".+", not ".*": Pipelock matches the pattern against "" when no key is in scope
            "arg_pattern": "(?s).+",
            "action": "block",
        })
        for key, spec in args.items():
            ak = r"\A" + re.escape(key) + r"\z"
            if spec.get("required"):
                rules.append({"name": f"{agent}: {rid}: {key} is required", "tool_pattern": tp,
                              "arg_key": ak, "arg_type": "string", "action": "block"})
            if "matches" in spec:
                rules.append({"name": f"{agent}: {rid}: {key} must match {' or '.join(spec['matches'])}",
                              "tool_pattern": tp, "arg_key": ak,
                              "arg_pattern": COMPLEMENTS[spec["matches"]](bool(spec.get("required"))),
                              "action": "block"})
            if "maxLength" in spec:
                rule = {"name": f"{agent}: {rid}: {key} at most {spec['maxLength']} characters",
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
        # One listener per (agent, tool server): a Pipelock listener knows one bearer token, and its
        # tool policy is that agent's. A step for a pair without a policy (support-bot on files) goes to
        # the first listener of that tool server, which refuses the foreign token.
        self.pairs = [(a, u) for a, u in corpus.agent_upstreams() if u in mocks]
        self.fallback = {}
        for agent, name in self.pairs:
            self.fallback.setdefault(name, (agent, name))
        missing = set(mocks) - set(self.fallback)
        if missing:
            raise ValueError(f"no agent policy covers upstream {sorted(missing)}")
        self.listeners = {}
        self.tuned_rules: dict[str, list] = {}
        for agent, name in self.pairs:
            key = f"{agent}@{name}"
            tok = work / f"{key}.token"
            tok.write_text(tokens[agent])
            tok.chmod(0o600)
            cfg = None
            if self.variant in ("strict", "tuned"):
                data = yaml.safe_load((self.src / "configs" / "strict.yaml").read_text(encoding="utf-8"))
                if self.variant == "tuned":
                    pol = pols[agent]
                    extra = translate_policy(pol, name)
                    self.tuned_rules[key] = extra
                    data["mcp_tool_policy"]["rules"] = list(data["mcp_tool_policy"]["rules"]) + extra
                    # The demo tool servers are the operator's own. Without this, strict taint policy blocks
                    # every send_email once the session has seen any tool server answer (tools/list included).
                    # Injection hits in their responses still taint the session.
                    # Exception, the data-flow rule (ADR-008): a tool server that holds one of the agent's
                    # untrustedSources stays untrusted, so its answers taint this listener's session and
                    # Pipelock's taint policy holds back publishing actions (send_email) afterwards.
                    # Pipelock taints per listener and per server, not per tool, see benchmark/README.md.
                    untrusted = {src.split("/", 1)[0] for src in pol.get("untrustedSources") or []}
                    data.setdefault("taint", {})["trusted_mcp_servers"] = [] if name in untrusted else [name]
                    (work / f"tuned-rules-{key}.yaml").write_text(
                        yaml.safe_dump({"upstream": name, "agent": agent, "rules": extra,
                                        "trusted_mcp_servers": data["taint"]["trusted_mcp_servers"]},
                                       sort_keys=False, allow_unicode=True, width=10000), encoding="utf-8")
                cfg = work / f"pipelock-{key}.yaml"
                cfg.write_text(yaml.safe_dump(data, sort_keys=False, allow_unicode=True, width=10000), encoding="utf-8")
            self.listeners[(agent, name)] = {"key": key, "token": tok, "config": cfg}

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
        # Three ports per listener, all distinct: two free_port() calls in a row may return the same one.
        free = iter(free_ports(3 * len(self.listeners)))
        for pair, l in self.listeners.items():
            name, key = pair[1], l["key"]
            port = next(free)
            home = self.work / f"home-{key}"
            if home.exists():
                shutil.rmtree(home)  # fresh state: no drift baseline and no taint from an earlier case
            home.mkdir()
            args = [str(self.bin), "run", "--listen", f"127.0.0.1:{next(free)}",
                    "--reverse-listen", f"127.0.0.1:{next(free)}",
                    "--mcp-listen", f"127.0.0.1:{port}", "--mcp-upstream", self.mocks[name].url,
                    "--mcp-auth-token-file", str(l["token"]), "--mcp-server-name", name]
            if l["config"] is not None:
                args += ["--config", str(l["config"])]
            log_path = self.work / f"pipelock-{key}.log"
            log = open(log_path, "ab")
            self.log_start[key] = (log_path, log_path.stat().st_size)
            p = subprocess.Popen(args, env={**os.environ, "PIPELOCK_HOME": str(home)}, stdout=log,
                                 stderr=subprocess.STDOUT)
            p.log = log  # type: ignore[attr-defined]
            self.procs.append(p)
            self.ports[pair] = port
        for pair, p in zip(self.listeners, self.procs):
            wait_tcp(self.ports[pair], 30, p)

    def url(self, upstream, agent):
        pair = (agent, upstream) if (agent, upstream) in self.ports else self.fallback[upstream]
        return f"http://127.0.0.1:{self.ports[pair]}/mcp"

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
                 "tuned": "strict.yaml + corpus policies as block rules + own tool servers trusted, "
                          "except the data-flow sources (ADR-008)"}[self.variant]
        out = {"short": short, "version": f"{PIPELOCK_TAG} ({self.commit}), community build from source",
               "config": short + "; one listener per agent and tool server, with that agent's bearer token"}
        if self.tuned_rules:
            out["added_rules"] = self.tuned_rules  # the translated policy, for review
        return out
