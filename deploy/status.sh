#!/bin/sh
# jobber's `status` job: the server's units, and each siem-* data stream's
# backing indices (one a day) and document count.
set -eu
export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
BASE=${SIEM_HOME:-$HOME/siem}
for u in siem-kafka siem-elasticsearch siem-kibana siem-indexer siem-rollover.timer; do
  printf '%-22s %s\n' "$u" "$(systemctl --user is-active "$u" || true)"
done
echo
python3 "$BASE/current/siem/bootstrap.py" --secrets "$BASE/secrets" status
