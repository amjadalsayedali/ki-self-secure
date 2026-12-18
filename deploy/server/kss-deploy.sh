#!/usr/bin/env bash
# Deploys one commit of main on the demo server. Installed root-owned as /usr/local/bin/kss-deploy
# and used as the forced command of the deploy user's SSH key, so the CI key can do nothing else.
#   kss-deploy <40-character commit SHA>    (via SSH: ssh deploy@host <sha>)
# Only commits reachable from origin/main are accepted, which also allows rollbacks to older ones.
set -euo pipefail
umask 077

KSS_HOME=${KSS_HOME:-/srv/kss}
REPO_DIR="$KSS_HOME/app"
ENV_FILE="$KSS_HOME/.env"

sha=${SSH_ORIGINAL_COMMAND:-${1:-}}
if [[ ! $sha =~ ^[0-9a-f]{40}$ ]]; then
  echo "usage: kss-deploy <40-character commit sha>" >&2
  exit 2
fi

exec 9>"$KSS_HOME/deploy.lock"
flock -n 9 || { echo "another deploy is running" >&2; exit 75; }

cd "$REPO_DIR"
git fetch --quiet origin main
if ! git merge-base --is-ancestor "$sha" origin/main; then
  echo "refusing: $sha is not on origin/main" >&2
  exit 3
fi
git -c advice.detachedHead=false checkout --quiet --force --detach "$sha"

cd deploy/compose
export KSS_VERSION="${sha:0:12}"
compose=(docker compose -p kss -f docker-compose.yml -f docker-compose.prod.yml --env-file "$ENV_FILE")

echo "deploying $KSS_VERSION"
"${compose[@]}" build --pull
"${compose[@]}" up -d --wait --wait-timeout 300 --remove-orphans
"${compose[@]}" ps --format 'table {{.Service}}\t{{.Status}}'
docker image prune -f >/dev/null
echo "$(date -Is) $sha" >>"$KSS_HOME/deploy.log"
echo "deployed $KSS_VERSION"
