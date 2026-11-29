#!/usr/bin/env bash
# Local CI, level "linux": root-only workflow steps and VM integration. Root, marked test VM only.
set -euo pipefail
exec "${TBX_CI_PYTHON:-python3}" "$(dirname "$0")/run.py" linux "$@"
