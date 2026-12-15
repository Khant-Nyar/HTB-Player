#!/bin/sh
# Start OpenCode with the workspace-root .env exported.
# Use this instead of calling `opencode` directly so {env:...} config
# references (like OMLX_API_KEY) resolve from the single source of truth.
set -eu

ROOT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ENV_FILE="$ROOT_DIR/.env"

if [ -f "$ENV_FILE" ]; then
    set -a
    . "$ENV_FILE"
    set +a
fi

cd "$ROOT_DIR"
exec opencode "$@"
