#!/usr/bin/env bash
set -euo pipefail
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
cd -- "$root"
umask 077
[[ $(uname -s) == Linux ]] || { echo 'Use the PowerShell scripts on Windows.' >&2; exit 1; }
[[ -x .venv-linux/bin/python ]] || { echo 'Run bash Setup-Environment.sh first.' >&2; exit 1; }
exec .venv-linux/bin/python -m ankhor_secure.linux_launcher --directory "$root" "$@"
