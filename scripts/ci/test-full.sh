#!/usr/bin/env bash
# Local CI, level "full". See docs/local-ci.md. Options are passed to run.py.
set -euo pipefail
exec "${TBX_CI_PYTHON:-python3}" "$(dirname "$0")/run.py" full "$@"
