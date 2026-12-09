#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
umask 077
if [[ $(uname -s) != Linux || $(uname -m) != x86_64 ]]; then
    echo 'This bundle supports Linux x86_64.' >&2; exit 1
fi
python=${PYTHON:-python3}
if ! "$python" -c 'import sys; assert sys.version_info[:2] == (3,12)' 2>/dev/null; then
    echo 'Python 3.12 is required. Use PYTHON=python3.12 bash Setup-Environment.sh if needed.' >&2; exit 1
fi
if [[ ! -x .venv-linux/bin/python ]]; then
    "$python" -m venv .venv-linux || { echo 'Could not create .venv-linux. Check folder write access and the Python 3.12 venv package for your distribution.' >&2; exit 1; }
fi
python=.venv-linux/bin/python
if [[ -d tools/wheels-linux ]]; then
    "$python" -m pip install --no-index --find-links tools/wheels-linux -r requirements.lock
    shopt -s nullglob
    wheels=(tools/wheels-linux/ankhor_secure_docker-*.whl)
    [[ ${#wheels[@]} == 1 ]] || { echo 'The customer folder must contain exactly one bridge wheel.' >&2; exit 1; }
    "$python" -m pip install --no-index --no-deps --force-reinstall "${wheels[0]}"
elif [[ -f pyproject.toml ]]; then
    "$python" -m pip install -r requirements.lock
    "$python" -m pip install --no-deps -e .
else
    echo 'The customer bundle is incomplete. Request tools/wheels-linux from the manufacturer.' >&2; exit 1
fi
echo 'Environment ready in .venv-linux. No USB key operation was performed.'
