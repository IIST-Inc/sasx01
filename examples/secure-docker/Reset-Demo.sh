#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
[[ -x .venv-linux/bin/python ]] || { echo 'Run bash Setup-Environment.sh first.' >&2; exit 1; }
exec .venv-linux/bin/python -m ankhor_secure.reset_demo --directory "$PWD" "$@"
