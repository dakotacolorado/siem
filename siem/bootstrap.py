"""Set up and look after the SIEM's Elasticsearch and Kibana, over their APIs.

  wait-es / wait-kibana   wait until it answers
  es-setup                ILM, templates, roles, built-in and managed users
  kibana-setup            data views
  rollover                roll every siem-* data stream to a new backing index
                          (the timer calls it at 00:00 UTC: one index a day)
  status                  each data stream's backing indices and doc count

Authenticates as `elastic`, whose password is SECRETS/elastic. stdlib only.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import secrets as pysecrets
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
ES_DIR = REPO / "server" / "elasticsearch"
KIBANA_DIR = REPO / "server" / "kibana"
MANAGED = "dakotacolorado/siem"


class Api:
    def __init__(self, base: str, user: str, password: str, kibana: bool = False):
        self.base = base.rstrip("/")
        self.auth = "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()
        self.kibana = kibana

    def call(self, method: str, path: str, body=None, ok=(200, 201)):
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(self.base + path, data=data, method=method)
        req.add_header("Authorization", self.auth)
        req.add_header("Content-Type", "application/json")
        if self.kibana:
            req.add_header("kbn-xsrf", "siem")
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                status, raw = r.status, r.read()
        except urllib.error.HTTPError as e:
            status, raw = e.code, e.read()
        try:
            out = json.loads(raw) if raw else {}
        except ValueError:
            out = {"raw": raw.decode(errors="replace")}
        if status not in ok:
            raise RuntimeError(f"{method} {path}: HTTP {status}: {json.dumps(out)[:600]}")
        return status, out


def wait(api: Api, path: str, what: str, timeout: int, check=lambda s, b: True) -> None:
    deadline = time.time() + timeout
    last = ""
    while time.time() < deadline:
        try:
            s, b = api.call("GET", path)
            if check(s, b):
                print(f"{what}: up")
                return
            last = json.dumps(b)[:200]
        except (OSError, RuntimeError) as e:
            last = str(e)[:200]
        time.sleep(3)
    raise SystemExit(f"{what}: not up after {timeout}s: {last}")


def load(name: str, subst: dict[str, str] | None = None):
    text = (ES_DIR / name).read_text()
    for k, v in (subst or {}).items():
        text = text.replace("${" + k + "}", v)
    return json.loads(text)


def password(secrets_dir: Path, rel: str) -> str:
    """The password kept at SECRETS/rel, generated the first time."""
    p = secrets_dir / rel
    if not p.exists():
        p.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        p.write_text(pysecrets.token_urlsafe(24) + "\n")
        p.chmod(0o600)
    return p.read_text().strip()


COMPONENTS = ("siem@settings", "siem@common", "siem-fleet@mappings", "siem-app@mappings")
# Each index template, by the data streams it makes.
TEMPLATES = {"siem-fleet": "siem-fleet.*", "siem-app": "siem-app.*"}


def templates(es: Api) -> None:
    """Install the component and index templates. A mapping applies to a data
    stream's next backing index, so a stream whose template changed is rolled
    over at once: its schema changes now, not at midnight. A template carries
    the hash of what it is made of in _meta.hash."""
    comps = {c: load(f"component-{c}.json") for c in COMPONENTS}
    for c, body in comps.items():
        es.call("PUT", f"/_component_template/{c}", body)
    for t, pattern in TEMPLATES.items():
        body = load(f"index-template-{t}.json")
        parts = [body] + [comps[c] for c in body["composed_of"] if c in comps]
        digest = hashlib.sha256(json.dumps(parts, sort_keys=True).encode()).hexdigest()[:16]
        body["_meta"]["hash"] = digest
        s, cur = es.call("GET", f"/_index_template/{t}", ok=(200, 404))
        old = (cur.get("index_templates") or [{}])[0].get("index_template", {}).get("_meta", {}).get("hash") if s == 200 else None
        es.call("PUT", f"/_index_template/{t}", body)
        if old != digest:
            _, b = es.call("GET", f"/_data_stream/{pattern}", ok=(200, 404))
            for ds in b.get("data_streams", []):
                _, r = es.call("POST", f"/{ds['name']}/_rollover")
                print(f"es-setup: template {t} changed: {ds['name']} -> {r.get('new_index')}")
    # The single mappings component before fleet and app had their own.
    es.call("DELETE", "/_component_template/siem@mappings", ok=(200, 404))


def es_setup(es: Api, secrets_dir: Path, users: list[dict], server: dict) -> None:
    license_setup(es, server.get("license", "basic"))
    es.call("PUT", "/_ilm/policy/siem-daily",
            load("ilm-siem-daily.json", {"RETENTION_DAYS": str(server.get("retention_days", 30))}))
    templates(es)
    print("es-setup: ILM policy siem-daily, component and index templates")

    for name, role in load("roles.json").items():
        es.call("PUT", f"/_security/role/{name}", role)
    print("es-setup: roles " + ", ".join(load("roles.json")))

    es.call("POST", "/_security/user/kibana_system/_password",
            {"password": password(secrets_dir, "kibana_system")})
    put_user(es, "siem_ingest", password(secrets_dir, "siem_ingest"), ["siem_ingest"],
             "SIEM indexer (Vector)", always_password=True)

    want = {u["username"] for u in users}
    for u in users:
        created = put_user(es, u["username"], None, u["roles"], u.get("full_name", ""),
                           secrets_dir=secrets_dir)
        print(f"es-setup: user {u['username']} {u['roles']}" + (" (created)" if created else ""))
    _, existing = es.call("GET", "/_security/user")
    for name, u in existing.items():
        if u.get("metadata", {}).get("managed_by") == MANAGED and u.get("metadata", {}).get("kind") == "person" \
                and name not in want:
            es.call("DELETE", f"/_security/user/{name}")
            (secrets_dir / "users" / name).unlink(missing_ok=True)
            print(f"es-setup: user {name} deleted (no longer in config)")


def license_setup(es: Api, want: str) -> None:
    """Document- and field-level security need more than the basic license:
    with `license = "trial"` it starts Elastic's 30-day trial, once."""
    _, b = es.call("GET", "/_license")
    have = b["license"]["type"]
    if want == "trial" and have == "basic":
        _, t = es.call("GET", "/_license/trial_status")
        if t.get("eligible_to_start_trial"):
            es.call("POST", "/_license/start_trial?acknowledge=true")
            print("es-setup: license basic -> trial (30 days)")
            return
        print("es-setup: warning: trial already used; roles with document/field security are inert on basic")
        return
    _, b = es.call("GET", "/_license")
    lic = b["license"]
    print(f"es-setup: license {lic['type']} ({lic['status']}" + (f", expires {lic['expiry_date']}" if lic.get("expiry_date") else "") + ")")
    if lic["type"] == "basic" and any("query" in i or "field_security" in i
                                     for r in load("roles.json").values() for i in r.get("indices", [])):
        print("es-setup: warning: roles with document/field security need a trial or platinum license")


def put_user(es: Api, name: str, pw: str | None, roles: list[str], full_name: str,
             always_password: bool = False, secrets_dir: Path | None = None) -> bool:
    """Create or update a user; a person's password is set only when created."""
    s, _ = es.call("GET", f"/_security/user/{name}", ok=(200, 404))
    exists = s == 200
    body = {"roles": roles, "full_name": full_name,
            "metadata": {"managed_by": MANAGED, "kind": "service" if always_password else "person"}}
    if always_password:
        body["password"] = pw
    elif not exists:
        body["password"] = password(secrets_dir, f"users/{name}")
    es.call("PUT", f"/_security/user/{name}", body)
    return not exists


def kibana_setup(kb: Api) -> None:
    for dv in json.loads((KIBANA_DIR / "data-views.json").read_text()):
        kb.call("POST", "/api/data_views/data_view", {
            "override": True,
            "data_view": {"id": dv["id"], "name": dv["name"], "title": dv["title"],
                          "timeFieldName": "@timestamp", "allowNoIndex": True},
        })
    print("kibana-setup: data views " + ", ".join(d["title"] for d in json.loads((KIBANA_DIR / "data-views.json").read_text())))


def rollover(es: Api) -> None:
    _, b = es.call("GET", "/_data_stream/siem-*", ok=(200, 404))
    for ds in b.get("data_streams", []):
        _, r = es.call("POST", f"/{ds['name']}/_rollover")
        print(f"rollover: {ds['name']} -> {r.get('new_index')}")


def status(es: Api) -> int:
    _, b = es.call("GET", "/_data_stream/siem-*", ok=(200, 404))
    streams = b.get("data_streams", [])
    if not streams:
        print("status: no siem-* data streams yet")
        return 1
    for ds in sorted(streams, key=lambda d: d["name"]):
        _, c = es.call("GET", f"/{ds['name']}/_count")
        idx = [i["index_name"] for i in ds["indices"]]
        print(f"{ds['name']:32} {c['count']:>9} docs  {ds['status']:6}  {', '.join(idx)}")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("command", choices=["wait-es", "wait-kibana", "es-setup", "kibana-setup", "rollover", "status"])
    ap.add_argument("--secrets", type=Path, default=Path.home() / "siem" / "secrets")
    ap.add_argument("--rendered", type=Path, help="render.py's OUT (users.json, server.json)")
    ap.add_argument("--es", default="http://127.0.0.1:9200")
    ap.add_argument("--kibana", default="http://127.0.0.1:5601")
    ap.add_argument("--timeout", type=int, default=300)
    a = ap.parse_args(argv)
    elastic = (a.secrets / "elastic").read_text().strip()
    es = Api(a.es, "elastic", elastic)
    kb = Api(a.kibana, "elastic", elastic, kibana=True)
    if a.command == "wait-es":
        wait(es, "/_cluster/health", "elasticsearch", a.timeout,
             lambda s, b: b.get("status") in ("green", "yellow"))
    elif a.command == "wait-kibana":
        wait(kb, "/api/status", "kibana", a.timeout,
             lambda s, b: b.get("status", {}).get("overall", {}).get("level") == "available")
    elif a.command == "es-setup":
        users = json.loads((a.rendered / "users.json").read_text())
        server = json.loads((a.rendered / "server.json").read_text())
        es_setup(es, a.secrets, users, server)
    elif a.command == "kibana-setup":
        kibana_setup(kb)
    elif a.command == "rollover":
        rollover(es)
    elif a.command == "status":
        return status(es)
    return 0


if __name__ == "__main__":
    sys.exit(main())
