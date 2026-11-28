#!/usr/bin/env bash
set -Eeuo pipefail
[[ "$EUID" -eq 0 ]] || { echo "Run as root"; exit 1; }
APP_DIR="$(cd -- "$(dirname -- "$0")/.." && pwd)"
cd "$APP_DIR"
[[ -f .env && -f data/secrets/token ]] || { echo "Existing installation not found"; exit 1; }
[[ -z "$(git status --porcelain --untracked-files=no)" ]] || { echo "Local tracked edits; update refused"; exit 1; }
git pull --ff-only
if docker compose ps --format json 2>/dev/null | grep -q '"Service":"https"'; then
  docker compose --profile https up -d --build
else
  docker compose up -d --build
fi
bash scripts/smoke-test.sh
echo "Update complete. Review git log -1 and docker compose ps."
