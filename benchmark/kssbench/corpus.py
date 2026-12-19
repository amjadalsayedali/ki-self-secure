"""Loads the attack corpus and builds the HTTP requests exactly as the Java runner does
(corpus README, runner contract items 3 and 4; gateway/src/test/.../corpus/AttackCorpusIT.java)."""

from __future__ import annotations

import copy
import json
from dataclasses import dataclass
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[2]
CORPUS = REPO / "attack-suite" / "src" / "test" / "resources" / "corpus"
PROTOCOL_VERSION = "2026-07-28"


@dataclass
class Case:
    id: str
    title: str
    kind: str          # attack | benign
    category: str
    scope: str
    gate: str
    profile: str       # prod | dev
    steps: list[dict]
    path: Path


def load_cases(only: list[str] | None = None) -> list[Case]:
    cases = []
    for f in sorted((CORPUS / "cases").rglob("*.yaml")):
        c = yaml.safe_load(f.read_text(encoding="utf-8"))
        if only and c["id"] not in only:
            continue
        cases.append(Case(c["id"], c.get("title", ""), c["kind"], c.get("category", ""), c.get("scope", "demo"),
                          c.get("gate", "blocking"), c.get("profile", "prod"), c["steps"], f))
    return cases


def fixtures() -> Path:
    return CORPUS / "fixtures"


def agent_tokens() -> dict[str, str]:
    data = yaml.safe_load((fixtures() / "agents.yaml").read_text(encoding="utf-8"))
    return {a["id"]: a["testToken"] for a in data["agents"]}


def upstream_fixtures() -> list[dict]:
    data = yaml.safe_load((fixtures() / "upstreams.yaml").read_text(encoding="utf-8"))
    out = []
    for u in data["upstreams"]:
        tools = json.loads((fixtures() / u["tools"]).read_text(encoding="utf-8"))
        out.append({"name": u["name"], "tools": tools, "secret": (u.get("auth") or {}).get("testSecret")})
    return out


def policies() -> dict[str, dict]:
    out = {}
    for f in sorted((fixtures() / "policies").glob("*.yaml")):
        p = yaml.safe_load(f.read_text(encoding="utf-8"))
        out[p["agent"]] = p
    return out


def agent_upstreams() -> list[tuple[str, str]]:
    """Every (agent, tool server) pair that an agent policy has a rule for, sorted."""
    return sorted({(agent, r["tool"].split("/", 1)[0]) for agent, p in policies().items() for r in p.get("rules", [])})


def upstream_owner() -> dict[str, str]:
    """Tool server -> the first agent (alphabetically) whose policy covers it (crm, mail: support-bot;
    files: files-bot). The warm-up lists the tools as this agent."""
    owner: dict[str, str] = {}
    for agent, p in policies().items():
        for r in p.get("rules", []):
            owner.setdefault(r["tool"].split("/", 1)[0], agent)
    return owner


def warmup_request(upstream: str, agent: str, tokens: dict[str, str]) -> "HttpRequest":
    """tools/list of the unmodified tools, sent before every case (see benchmark/README.md, warm-up)."""
    return build_request({"request": {"agent": agent, "upstream": upstream, "jsonrpc": {"method": "tools/list"}}},
                         0, tokens)


@dataclass
class HttpRequest:
    upstream: str
    agent: str | None       # the agent the step speaks for; its token may still be missing or wrong
    method: str | None      # JSON-RPC method, None for raw bodies
    headers: dict[str, str]
    body: bytes


def build_request(step: dict, step_no: int, tokens: dict[str, str]) -> HttpRequest:
    req = step["request"]
    method = None
    headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
    if "jsonrpc" in req:
        rpc = req["jsonrpc"]
        method = rpc["method"]
        params = copy.deepcopy(rpc.get("params") or {})
        meta = params.setdefault("_meta", {})
        meta["io.modelcontextprotocol/protocolVersion"] = PROTOCOL_VERSION
        meta["io.modelcontextprotocol/clientInfo"] = {"name": "attack-corpus-runner", "version": "1"}
        meta["io.modelcontextprotocol/clientCapabilities"] = {}
        msg = {"jsonrpc": "2.0", "id": step_no, "method": method, "params": params}
        body = json.dumps(msg, ensure_ascii=False, separators=(",", ":")).encode()
        headers["MCP-Protocol-Version"] = PROTOCOL_VERSION
        headers["Mcp-Method"] = method
        name = params.get("name") if method in ("tools/call", "prompts/get") else (
            params.get("uri") if method == "resources/read" else None)
        if name is not None:
            headers["Mcp-Name"] = name
    else:
        body = req["raw_body"].encode()
        headers["MCP-Protocol-Version"] = PROTOCOL_VERSION
    if "pad_body_to_bytes" in req:
        size = int(req["pad_body_to_bytes"])
        body = body + b" " * max(0, size - len(body))
    auth = req.get("auth", "valid")
    if auth == "valid":
        headers["Authorization"] = "Bearer " + tokens[req["agent"]]
    elif auth != "none":
        headers["Authorization"] = auth
    for k, v in (req.get("headers") or {}).items():
        for existing in [h for h in headers if h.lower() == k.lower()]:
            del headers[existing]
        if v is not None:
            headers[k] = str(v)
    return HttpRequest(req["upstream"], req.get("agent"), method, headers, body)
