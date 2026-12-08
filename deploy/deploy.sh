#!/bin/sh
# Deploy the SIEM: jobber's `deploy` job, a host run on the SIEM server.
#
#   sh deploy/deploy.sh [CONFIG_REF]
#
# CONFIG_REF (default main) is a branch or commit of the private config repo
# (SIEM_CONFIG_REPO, default dakotacolorado/siem-config), whose siem.toml
# names the server, the fleet's hosts, their apps and the SIEM's users.
#
# On the server, as its user: installs this commit under ~/siem/releases,
# keeps generated secrets in ~/siem/secrets, runs Kafka, Elasticsearch,
# Kibana and the indexer as systemd user units (podman), sets up ILM,
# templates, roles, users and data views, serves Kibana and Kafka on the
# tailnet; then installs the agents on every host (this one with sudo, others
# over SSH) and waits for their events. Ends `deployed: siem <commit> ...`.
set -eu

REPO=$(cd "$(dirname "$0")/.." && pwd)
CONFIG_REF=${1:-main}
CONFIG_REPO=${SIEM_CONFIG_REPO:-dakotacolorado/siem-config}
BASE=${SIEM_HOME:-$HOME/siem}
UNITS=$HOME/.config/systemd/user
export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
export DBUS_SESSION_BUS_ADDRESS="${DBUS_SESSION_BUS_ADDRESS:-unix:path=$XDG_RUNTIME_DIR/bus}"
COMMIT=$(git -C "$REPO" rev-parse HEAD)
SHORT=$(printf %.7s "$COMMIT")

step() { echo; echo "== $*"; }
die() { echo "deploy: $*" >&2; exit 1; }

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

step "config: $CONFIG_REPO@$CONFIG_REF"
git init -q "$WORK/config"
git -C "$WORK/config" -c credential.helper= -c 'credential.helper=!gh auth git-credential' \
  fetch -q --depth 1 "https://github.com/$CONFIG_REPO" "$CONFIG_REF" || die "cannot fetch $CONFIG_REPO $CONFIG_REF"
git -C "$WORK/config" checkout -q FETCH_HEAD
CONFIG_COMMIT=$(git -C "$WORK/config" rev-parse HEAD)
echo "config at $CONFIG_COMMIT"

step "release $SHORT"
mkdir -p "$BASE/releases" "$BASE/state" "$BASE/data/kafka" "$BASE/data/elasticsearch" \
  "$BASE/data/kibana" "$BASE/data/vector" "$UNITS"
install -d -m 700 "$BASE/config" "$BASE/secrets" "$BASE/secrets/users"
rm -rf "$BASE/releases/$COMMIT.new"
mkdir "$BASE/releases/$COMMIT.new"
git -C "$REPO" archive "$COMMIT" | tar -x -C "$BASE/releases/$COMMIT.new"
rm -rf "$BASE/releases/$COMMIT"
mv "$BASE/releases/$COMMIT.new" "$BASE/releases/$COMMIT"
ln -sfn "releases/$COMMIT" "$BASE/current.new"
mv -T "$BASE/current.new" "$BASE/current"
# Keep the last five releases.
ls -1t "$BASE/releases" | tail -n +6 | while read -r old; do rm -rf "${BASE:?}/releases/$old"; done
CUR=$BASE/current
. "$CUR/versions.env"

step "secrets (generated once, kept in $BASE/secrets)"
gen() { # NAME PYTHON-EXPR
  f="$BASE/secrets/$1"
  if [ ! -s "$f" ]; then
    (umask 077; python3 -c "import secrets,uuid,base64; print($2)" >"$f")
    echo "generated $1"
  fi
}
gen elastic 'secrets.token_urlsafe(24)'
gen kibana_system 'secrets.token_urlsafe(24)'
gen siem_ingest 'secrets.token_urlsafe(24)'
gen kibana_key_security 'secrets.token_hex(32)'
gen kibana_key_objects 'secrets.token_hex(32)'
gen kibana_key_reporting 'secrets.token_hex(32)'
gen kafka_cluster_id 'base64.urlsafe_b64encode(uuid.uuid4().bytes).decode().rstrip("=")'

step "render"
python3 "$CUR/siem/render.py" --config "$WORK/config/siem.toml" --versions "$CUR/versions.env" \
  --secrets "$BASE/secrets" --out "$WORK/rendered"
R=$WORK/rendered
for f in server.env kafka.env elasticsearch.env kibana.env vector.env; do
  install -m 600 "$R/server/$f" "$BASE/config/$f"
done
SERVER_JSON=$R/server.json
jget() { python3 -c "import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])" "$SERVER_JSON" "$1"; }
FQDN=$(jget tailnet_fqdn)
KIBANA_PORT=$(jget kibana_port)
KAFKA_PORT=$(jget kafka_port)

step "images"
for img in "$KAFKA_IMAGE" "docker.elastic.co/elasticsearch/elasticsearch:$ELASTIC_VERSION" \
           "docker.elastic.co/kibana/kibana:$ELASTIC_VERSION" "$VECTOR_IMAGE"; do
  podman image exists "$img" || { echo "pulling $img"; podman pull -q "$img" >/dev/null; }
done

step "indexer config: vector test"
mkdir "$WORK/test-secrets" && echo test >"$WORK/test-secrets/siem_ingest"
podman run --rm -v "$CUR/server/vector:/etc/vector:ro" -v "$WORK/test-secrets:/run/secrets:ro" \
  "$VECTOR_IMAGE" test /etc/vector/vector.yaml /etc/vector/tests.yaml

step "units"
for u in "$CUR"/server/units/*; do install -m 644 "$u" "$UNITS/"; done
systemctl --user daemon-reload

# Starts SVC, or restarts it when what it runs (its unit, env and the files
# named) changed since it was last started, or it is not running.
up() { # SVC FILE...
  svc=$1; shift
  h=$(cat "$UNITS/$svc.service" "$BASE/config/server.env" "$@" | sha256sum | cut -c1-16)
  old=$(cat "$BASE/state/$svc.hash" 2>/dev/null || true)
  systemctl --user enable --quiet "$svc"
  if [ "$h" != "$old" ] || ! systemctl --user is-active --quiet "$svc"; then
    systemctl --user restart "$svc"
    echo "$svc (re)started"
  else
    echo "$svc unchanged"
  fi
  echo "$h" >"$BASE/state/$svc.hash"
}

step "kafka and elasticsearch"
up siem-kafka "$BASE/config/kafka.env"
up siem-elasticsearch "$BASE/config/elasticsearch.env"
BOOT="python3 $CUR/siem/bootstrap.py --secrets $BASE/secrets"
$BOOT wait-es --timeout 300
$BOOT es-setup --rendered "$R"

step "topics"
i=0
until podman exec siem-kafka /opt/kafka/bin/kafka-topics.sh --bootstrap-server 127.0.0.1:9092 --list >/dev/null 2>&1; do
  i=$((i + 1)); [ $i -lt 60 ] || die "kafka did not answer in 180s"; sleep 3
done
while read -r t; do
  podman exec siem-kafka /opt/kafka/bin/kafka-topics.sh --bootstrap-server 127.0.0.1:9092 \
    --create --if-not-exists --topic "$t" --partitions 1 --replication-factor 1 >/dev/null
  echo "topic $t"
done <"$R/topics.txt"

step "kibana and indexer"
up siem-kibana "$BASE/config/kibana.env"
up siem-indexer "$BASE/config/vector.env" "$BASE/secrets/siem_ingest" "$CUR/server/vector/vector.yaml" "$CUR/server/vector/classify.vrl"
systemctl --user enable --now --quiet siem-rollover.timer

step "tailnet: Kibana https://$FQDN:$KIBANA_PORT, Kafka $FQDN:$KAFKA_PORT"
ts() { tailscale "$@" 2>/dev/null || sudo -n tailscale "$@"; }
ts serve --bg --https="$KIBANA_PORT" http://127.0.0.1:5601 >/dev/null
ts serve --bg --tcp="$KAFKA_PORT" tcp://127.0.0.1:19094 >/dev/null
$BOOT wait-kibana --timeout 600
$BOOT kibana-setup

step "agents"
while IFS="$(printf '\t')" read -r host how user addr; do
  b=$WORK/agent-$host
  mkdir -p "$b/bundle"
  cp "$CUR"/agent/* "$b/"
  cp "$R/agents/$host"/* "$b/bundle/"
  if [ "$how" = local ]; then
    sudo -n sh "$b/install.sh" "$b/bundle" </dev/null
  else
    target=${user:+$user@}$addr
    tar -C "$b" -czf - . | ssh -o BatchMode=yes -o ConnectTimeout=15 -o StrictHostKeyChecking=accept-new "$target" \
      'd=$(mktemp -d) && tar -xzf - -C "$d" && sudo -n sh "$d/install.sh" "$d/bundle"; rc=$?; rm -rf "$d"; exit $rc'
  fi
done <"$R/agents.tsv"

step "smoke: every remote host reaches Kibana over the tailnet"
while IFS="$(printf '\t')" read -r host how user addr; do
  [ "$how" = local ] && continue
  ssh -n -o BatchMode=yes -o ConnectTimeout=15 "${user:+$user@}$addr" \
    "curl -s -o /dev/null -w '$host -> kibana: HTTP %{http_code}\n' https://$FQDN:$KIBANA_PORT/api/status" || true
done <"$R/agents.tsv"

step "events (waiting up to 3 minutes for the fleet's streams)"
want="siem-fleet.flow siem-fleet.dns siem-fleet.process siem-fleet.access"
i=0
while :; do
  out=$($BOOT status 2>/dev/null || true)
  missing=
  for ds in $want; do echo "$out" | grep -q "^$ds " || missing="$missing $ds"; done
  if [ -z "$missing" ] || [ $i -ge 36 ]; then break; fi
  i=$((i + 1)); sleep 5
done
$BOOT status || true
[ -z "$missing" ] || echo "warning: no events yet in:$missing"

echo
echo "Kibana: https://$FQDN:$KIBANA_PORT (users' passwords: $BASE/secrets/users/<username>)"
echo "deployed: siem $COMMIT config $CONFIG_COMMIT"
