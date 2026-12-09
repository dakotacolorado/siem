"""Render a deployment from the private config (siem.toml).

Writes, under OUT:
  server/*.env           environment files for the server's containers
  agents/<host>/         each fleet host's agent bundle: the three Beats'
                         configs (YAML, written as JSON, which YAML reads)
                         and host.env
  agents.tsv             one line per host: name, local|ssh, ssh user, address

stdlib only: it runs on the server with the system python3.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tomllib
from pathlib import Path

# Roles a person can be given: server/elasticsearch/roles.json, less the indexer's.
ROLES = set(json.loads((Path(__file__).resolve().parent.parent / "server/elasticsearch/roles.json").read_text())) - {"siem_ingest"}
NAME = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,62}$")
MATCH = re.compile(r"^[A-Z_][A-Z0-9_]*=.+$")

# Kafka topics the agents publish to. The indexer reads all of them and
# decides each event's data stream (server/vector/vector.yaml).
TOPICS = ["fleet.network", "fleet.audit", "fleet.system", "app.logs"]

# Ports of no interest to the flow/DNS sensor: the SIEM's own traffic.
SIEM_PORTS = [9092, 9093, 9094, 19094, 9200, 9300, 5601]


class ConfigError(Exception):
    pass


def load_env(path: Path) -> dict[str, str]:
    env = {}
    for line in path.read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            k, _, v = line.partition("=")
            env[k.strip()] = v.strip()
    return env


def load_config(path: Path) -> dict:
    cfg = tomllib.loads(path.read_text())
    server = cfg.get("server") or {}
    for key in ("host", "tailnet_fqdn"):
        if not server.get(key):
            raise ConfigError(f"[server].{key} is required")
    server.setdefault("kibana_port", 8460)
    server.setdefault("kafka_port", 9094)
    server.setdefault("retention_days", 30)
    server.setdefault("kafka_retention_hours", 72)
    # "basic" (free), or "trial": 30 days of every feature, which roles with
    # document- or field-level security need.
    server.setdefault("license", "basic")
    if server["license"] not in ("basic", "trial"):
        raise ConfigError('[server].license must be "basic" or "trial"')

    apps = cfg.get("apps") or {}
    for name, app in apps.items():
        if not NAME.match(name):
            raise ConfigError(f"app name {name!r} must match {NAME.pattern}")
        if not MATCH.match(app.get("match", "")):
            raise ConfigError(f"apps.{name}.match must be a journald FIELD=value")

    hosts = cfg.get("hosts") or []
    if not hosts:
        raise ConfigError("at least one [[hosts]] is required")
    seen = set()
    for h in hosts:
        n = h.get("name", "")
        if not NAME.match(n):
            raise ConfigError(f"host name {n!r} must match {NAME.pattern}")
        if n in seen:
            raise ConfigError(f"host {n} is listed twice")
        seen.add(n)
        h.setdefault("env", "prod")
        h.setdefault("local", False)
        h.setdefault("apps", [])
        for a in h["apps"]:
            if a not in apps:
                raise ConfigError(f"host {n} names app {a!r}, which has no [apps.{a}]")
    if sum(1 for h in hosts if h["local"]) > 1:
        raise ConfigError("only one host can be local = true")

    users = cfg.get("users") or []
    unames = set()
    for u in users:
        un = u.get("username", "")
        if not NAME.match(un) or un in {"elastic", "kibana_system", "siem_ingest"}:
            raise ConfigError(f"username {un!r} is not allowed")
        if un in unames:
            raise ConfigError(f"user {un} is listed twice")
        unames.add(un)
        bad = set(u.get("roles", [])) - ROLES
        if bad or not u.get("roles"):
            raise ConfigError(f"user {un}: roles must be some of {sorted(ROLES)}")
    cfg["server"], cfg["apps"], cfg["hosts"], cfg["users"] = server, apps, hosts, users
    return cfg


# --- agents -----------------------------------------------------------------

def _kafka_output(bootstrap: str, topic: str) -> dict:
    return {
        "hosts": [bootstrap],
        "topic": topic,
        "version": "2.6.0",
        "compression": "gzip",
        "required_acks": 1,
        "max_message_bytes": 1000000,
    }


def _common(host: dict) -> list:
    # Every event says which fleet host and environment it came from, whatever
    # the machine's own hostname is.
    return [{"add_fields": {"target": "siem", "fields": {"host": host["name"], "env": host["env"]}}}]


def _journald(id_: str, matches: list[str], topic: str, app: str | None = None,
              processors: list | None = None) -> dict:
    fields = {"siem_topic": topic}
    if app:
        fields["app"] = app
    extra = {"processors": processors} if processors else {}
    return {**extra,
        "type": "journald",
        "id": id_,
        "include_matches": {"match": matches},
        # First start: the last day; after that, from the cursor in its registry.
        "seek": "since",
        "since": "-24h",
        "fields": fields,
    }


def filebeat(host: dict, apps: dict, bootstrap: str) -> dict:
    inputs = [
        # Host access: Tailscale SSH (tailscaled), sudo, su, logind sessions.
        _journald("fleet-access", [
            "SYSLOG_IDENTIFIER=tailscaled",
            "SYSLOG_IDENTIFIER=sudo",
            "SYSLOG_IDENTIFIER=su",
            "SYSLOG_IDENTIFIER=systemd-logind",
            "SYSLOG_IDENTIFIER=sshd",
            "SYSLOG_IDENTIFIER=gdm-password]",  # sic: gdm's identifier
        ], "fleet.system"),
        # Firewall: netfilter log lines from agent/siem-fw.nft.
        # Other kernel lines are not shipped.
        _journald("fleet-firewall", ["_TRANSPORT=kernel"], "fleet.system", processors=[
            {"drop_event": {"when": {"not": {"contains": {"message": "SIEM-FW"}}}}},
        ]),
    ]
    for a in host["apps"]:
        inputs.append(_journald(f"app-{a}", [apps[a]["match"]], "app.logs", app=a))
    return {
        "name": host["name"],
        "filebeat.inputs": inputs,
        "processors": _common(host),
        "output.kafka": _kafka_output(bootstrap, "%{[fields.siem_topic]}"),
        "logging.level": "info",
        "logging.to_files": True,
        "logging.files": {"path": "/var/log/filebeat", "name": "filebeat", "keepfiles": 3},
        "http.enabled": False,
    }


def packetbeat(host: dict, bootstrap: str) -> dict:
    ports = " or ".join(f"port {p}" for p in SIEM_PORTS)
    return {
        "name": host["name"],
        "packetbeat.interfaces.device": "any",
        "packetbeat.interfaces.snaplen": 1514,
        # Loopback chatter and the SIEM's own transport are left out.
        "packetbeat.interfaces.bpf_filter": f"not (net 127.0.0.0/8 or host ::1) and not ({ports})",
        "packetbeat.flows": {"timeout": "30s", "period": "10s"},
        "packetbeat.protocols": [
            {"type": "dns", "ports": [53], "include_authorities": True, "include_additionals": True},
        ],
        "processors": _common(host),
        "output.kafka": _kafka_output(bootstrap, "fleet.network"),
        "logging.level": "info",
        "logging.to_files": True,
        "logging.files": {"path": "/var/log/packetbeat", "name": "packetbeat", "keepfiles": 3},
        "http.enabled": False,
    }


AUDIT_RULES = """\
## Commands run by a logged-in user (auid set), whoever they are now (euid).
-a always,exit -F arch=b64 -S execve,execveat -F auid>=1000 -F auid!=4294967295 -k exec
-a always,exit -F arch=b32 -S execve,execveat -F auid>=1000 -F auid!=4294967295 -k exec
## Commands of direct root logins (sudo keeps the user's own auid, above).
-a always,exit -F arch=b64 -S execve,execveat -F auid=0 -k exec
## Commands of a user whose session sets no login uid: Tailscale SSH sessions
## and user services. (Their sudo commands are in fleet.access, from sudo.)
-a always,exit -F arch=b64 -S execve,execveat -F auid=4294967295 -F uid>=1000 -F uid!=65534 -k exec
-a always,exit -F arch=b32 -S execve,execveat -F auid=4294967295 -F uid>=1000 -F uid!=65534 -k exec
## Changes to who can log in or escalate.
-w /etc/passwd -p wa -k identity
-w /etc/group -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/sudoers -p wa -k identity
-w /etc/sudoers.d -p wa -k identity
"""


def auditbeat(host: dict, bootstrap: str) -> dict:
    return {
        "name": host["name"],
        "auditbeat.modules": [
            {
                "module": "auditd",
                "resolve_ids": True,
                "failure_mode": "silent",
                "backlog_limit": 8192,
                "rate_limit": 0,
                "include_raw_message": False,
                "include_warnings": False,
                "backpressure_strategy": "auto",
                "audit_rules": AUDIT_RULES,
            },
            {"module": "system", "datasets": ["login"], "period": "10s",
             "login.wtmp_file_pattern": "/var/log/wtmp*",
             "login.btmp_file_pattern": "/var/log/btmp*"},
        ],
        "processors": _common(host),
        "output.kafka": _kafka_output(bootstrap, "fleet.audit"),
        "logging.level": "info",
        "logging.to_files": True,
        "logging.files": {"path": "/var/log/auditbeat", "name": "auditbeat", "keepfiles": 3},
        "http.enabled": False,
    }


def write_yaml(path: Path, doc: dict, mode: int = 0o600) -> None:
    header = "# Rendered by dakotacolorado/siem siem/render.py; YAML reads this JSON.\n"
    path.write_text(header + json.dumps(doc, indent=2) + "\n")
    path.chmod(mode)


# --- server -----------------------------------------------------------------

def write_env(path: Path, env: dict[str, str]) -> None:
    for k, v in env.items():
        if "\n" in str(v):
            raise ConfigError(f"{k} has a newline")
    path.write_text("".join(f"{k}={v}\n" for k, v in env.items()))
    path.chmod(0o600)


def server_envs(cfg: dict, versions: dict, secrets: dict) -> dict[str, dict[str, str]]:
    s = cfg["server"]
    fqdn = s["tailnet_fqdn"]
    return {
        "server.env": {
            "ELASTIC_VERSION": versions["ELASTIC_VERSION"],
            "KAFKA_IMAGE": versions["KAFKA_IMAGE"],
            "VECTOR_IMAGE": versions["VECTOR_IMAGE"],
        },
        "kafka.env": {
            "CLUSTER_ID": secrets["kafka_cluster_id"],
            "KAFKA_NODE_ID": "1",
            "KAFKA_PROCESS_ROLES": "broker,controller",
            "KAFKA_CONTROLLER_QUORUM_VOTERS": "1@127.0.0.1:9093",
            "KAFKA_CONTROLLER_LISTENER_NAMES": "CONTROLLER",
            # LOCAL: the server's own agents and the indexer. TAILNET: other
            # hosts, through `tailscale serve --tcp <kafka_port>` to 19094.
            "KAFKA_LISTENERS": "LOCAL://127.0.0.1:9092,CONTROLLER://127.0.0.1:9093,TAILNET://127.0.0.1:19094",
            "KAFKA_ADVERTISED_LISTENERS": f"LOCAL://127.0.0.1:9092,TAILNET://{fqdn}:{s['kafka_port']}",
            "KAFKA_LISTENER_SECURITY_PROTOCOL_MAP": "LOCAL:PLAINTEXT,CONTROLLER:PLAINTEXT,TAILNET:PLAINTEXT",
            "KAFKA_INTER_BROKER_LISTENER_NAME": "LOCAL",
            "KAFKA_OFFSETS_TOPIC_REPLICATION_FACTOR": "1",
            "KAFKA_TRANSACTION_STATE_LOG_REPLICATION_FACTOR": "1",
            "KAFKA_TRANSACTION_STATE_LOG_MIN_ISR": "1",
            "KAFKA_GROUP_INITIAL_REBALANCE_DELAY_MS": "0",
            "KAFKA_AUTO_CREATE_TOPICS_ENABLE": "false",
            "KAFKA_LOG_DIRS": "/var/lib/kafka/data",
            "KAFKA_LOG_RETENTION_HOURS": str(s["kafka_retention_hours"]),
            "KAFKA_HEAP_OPTS": "-Xms512m -Xmx512m",
        },
        "elasticsearch.env": {
            "discovery.type": "single-node",
            "cluster.name": "siem",
            "node.name": "siem-1",
            "network.host": "127.0.0.1",
            "xpack.security.enabled": "true",
            "xpack.security.http.ssl.enabled": "false",
            "xpack.security.transport.ssl.enabled": "false",
            "xpack.ml.enabled": "false",
            "ingest.geoip.downloader.enabled": "false",
            "ES_JAVA_OPTS": "-Xms1g -Xmx1g",
            "ELASTIC_PASSWORD": secrets["elastic"],
        },
        "kibana.env": {
            "SERVER_HOST": "127.0.0.1",
            "SERVER_PORT": "5601",
            "SERVER_NAME": "siem",
            "SERVER_PUBLICBASEURL": f"https://{fqdn}:{s['kibana_port']}",
            "ELASTICSEARCH_HOSTS": '["http://127.0.0.1:9200"]',
            "ELASTICSEARCH_USERNAME": "kibana_system",
            "ELASTICSEARCH_PASSWORD": secrets["kibana_system"],
            "XPACK_SECURITY_ENCRYPTIONKEY": secrets["kibana_key_security"],
            "XPACK_ENCRYPTEDSAVEDOBJECTS_ENCRYPTIONKEY": secrets["kibana_key_objects"],
            "XPACK_REPORTING_ENCRYPTIONKEY": secrets["kibana_key_reporting"],
            "XPACK_SECURITY_SECURECOOKIES": "true",
            "TELEMETRY_OPTIN": "false",
            "NODE_OPTIONS": "--max-old-space-size=1024",
        },
        "vector.env": {
            "VECTOR_LOG": "info",
        },
    }


def render(cfg: dict, versions: dict, secrets: dict, out: Path) -> None:
    s = cfg["server"]
    (out / "server").mkdir(parents=True, exist_ok=True)
    for name, env in server_envs(cfg, versions, secrets).items():
        write_env(out / "server" / name, env)

    tailnet = s["tailnet_fqdn"].split(".", 1)[1]
    lines = []
    for h in cfg["hosts"]:
        d = out / "agents" / h["name"]
        d.mkdir(parents=True, exist_ok=True)
        bootstrap = "127.0.0.1:9092" if h["local"] else f"{s['tailnet_fqdn']}:{s['kafka_port']}"
        write_yaml(d / "filebeat.yml", filebeat(h, cfg["apps"], bootstrap))
        write_yaml(d / "packetbeat.yml", packetbeat(h, bootstrap))
        write_yaml(d / "auditbeat.yml", auditbeat(h, bootstrap))
        write_env(d / "host.env", {"ELASTIC_VERSION": versions["ELASTIC_VERSION"], "SIEM_HOST": h["name"]})
        # SSH by the host's full tailnet name: a short name can resolve
        # through the LAN's DNS instead, where Tailscale SSH is not listening.
        address = h.get("address") or f"{h['name']}.{tailnet}"
        lines.append(f"{h['name']}\t{'local' if h['local'] else 'ssh'}\t{h.get('ssh_user', '')}\t{address}\n")
    (out / "agents.tsv").write_text("".join(lines))
    (out / "topics.txt").write_text("".join(f"{t}\n" for t in TOPICS))
    (out / "users.json").write_text(json.dumps(cfg["users"], indent=2) + "\n")
    (out / "server.json").write_text(json.dumps(s, indent=2) + "\n")


def load_secrets(d: Path) -> dict[str, str]:
    return {p.name: p.read_text().strip() for p in d.iterdir() if p.is_file()}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--config", required=True, type=Path)
    ap.add_argument("--versions", required=True, type=Path)
    ap.add_argument("--secrets", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    a = ap.parse_args(argv)
    try:
        cfg = load_config(a.config)
    except (ConfigError, tomllib.TOMLDecodeError) as e:
        print(f"render: {a.config}: {e}", file=sys.stderr)
        return 2
    os.umask(0o077)
    render(cfg, load_env(a.versions), load_secrets(a.secrets), a.out)
    print(f"render: {len(cfg['hosts'])} hosts, {len(cfg['apps'])} apps, {len(cfg['users'])} users -> {a.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
