#!/usr/bin/env bash
# Records what a signed-in Claude Code sends to demo-crm, including a real tools/call.
# Usage (from demo-servers/crm, after `mvn package`):  scripts/capture-claude-code.sh [out.jsonl]
# Needs: java 21, a signed-in `claude` CLI. Changes no Claude Code settings (uses --mcp-config).
set -euo pipefail

OUT="$(realpath -m "${1:-capture-$(date +%Y%m%d-%H%M%S).jsonl}")"
PORT="${CRM_PORT:-8090}"
JAR="$(ls target/demo-crm-*.jar | head -n1)"
TOKEN="capture-run-$(head -c 8 /dev/urandom | od -An -tx1 | tr -d ' \n')"   # any value; masked in the capture
WORK="$(mktemp -d)"
trap 'kill "$PID" 2>/dev/null || true; rm -rf "$WORK"' EXIT

CRM_PORT="$PORT" CRM_BIND=127.0.0.1 CRM_MANAGEMENT_PORT=$((PORT + 1)) CRM_CAPTURE_FILE="$OUT" java -jar "$JAR" >"$WORK/crm.log" 2>&1 &
PID=$!
for _ in $(seq 1 60); do
  curl -s -o /dev/null "http://127.0.0.1:$PORT/mcp" && break
  sleep 0.5
done

cat >"$WORK/mcp.json" <<JSON
{"mcpServers":{"crm":{"type":"http","url":"http://127.0.0.1:$PORT/mcp","headers":{"Authorization":"Bearer $TOKEN"}}}}
JSON

claude -p "Use the crm tool lookup_customer for customer K-1002 and reply with only the company name." \
  --strict-mcp-config --mcp-config "$WORK/mcp.json" \
  --allowedTools "mcp__crm__lookup_customer" </dev/null || echo "claude exited with $?"

echo
echo "Captured requests ($OUT; the first GET is this script's readiness probe):"
python3 - "$OUT" <<'PY'
import json, sys
for line in open(sys.argv[1]):
    r = json.loads(line)
    h, b = r["headers"], r.get("body", {})
    print(f'{r["httpMethod"]} {h.get("mcp-method","-"):16} Mcp-Name={h.get("mcp-name","-"):16} '
          f'id={b.get("id")!r} -> {r["response"]["status"]}')
PY
