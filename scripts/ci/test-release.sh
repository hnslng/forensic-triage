#!/usr/bin/env bash
# Release acceptance (Mac -> DEV VM): suites, fresh install, online/offline update. See docs/local-ci.md.
set -euo pipefail
exec python3 "$(dirname "$0")/release.py" "$@"
