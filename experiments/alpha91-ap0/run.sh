#!/usr/bin/env bash
# Mac: run a probe of this directory as root in the DEV VM. Usage: ./run.sh s1|s2|...
# Needs the Alpha 90 candidate uploaded first: triagebox-testenv/host/upload.sh afd9e82
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; ENVDIR="$HERE/../../../triagebox-testenv"; NAME="${1:?probe}"
JOB="$ENVDIR/host/.ap0.tmp"
{ echo 'set -e; rm -rf /var/tmp/ap0/in; install -d -m 0755 /var/tmp/ap0 /var/tmp/ap0/in'
  for f in "$HERE/$NAME"_* $([ "$NAME" = s3b ] && echo "$HERE/s3_gadget.py") $([ "$NAME" = s5 ] && echo "$HERE"/s[124]_*); do echo "base64 -d > /var/tmp/ap0/in/$(basename "$f") <<'B'"; base64 < "$f"; echo B; done
  cat <<'P'
rm -rf /var/tmp/ap0/code /var/tmp/ap0/src /var/lib/triagebox-work/ap0-*; install -d -m 0755 /var/tmp/ap0/code /var/lib/triagebox-work
tar -xf /home/tbxdev/inbox/candidate.tar -C /var/tmp/ap0 src/forensic_triage
cp -r /var/tmp/ap0/src/forensic_triage /home/tbxdev/venvs/triage/lib/python3.13/site-packages/{pycdlib,yaml} /var/tmp/ap0/code/
cp /var/tmp/ap0/in/* /var/tmp/ap0/code/; chmod -R a+rX /var/tmp/ap0/code
cd /var/tmp/ap0/code
P
  echo "if [ -f ${NAME}_main.py ]; then python3 ${NAME}_main.py; else bash ${NAME}_main.sh; fi"
} > "$JOB"
"$ENVDIR/host/vmjob.sh" "$JOB" "$NAME$$" "${2:-900}"; rm -f "$JOB"
