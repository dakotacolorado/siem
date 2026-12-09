import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "siem"))
import render  # noqa: E402

SECRETS = {k: "s3cret" for k in ("elastic", "kibana_system", "siem_ingest", "kibana_key_security",
                                  "kibana_key_objects", "kibana_key_reporting", "kafka_cluster_id")}


def body(path: Path) -> dict:
    return json.loads(path.read_text().split("\n", 1)[1])


class RenderTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.cfg = render.load_config(ROOT / "config.example" / "siem.toml")
        self.versions = render.load_env(ROOT / "versions.env")
        render.render(self.cfg, self.versions, SECRETS, self.tmp)

    def test_agents_tsv(self):
        rows = [l.split("\t") for l in (self.tmp / "agents.tsv").read_text().splitlines()]
        self.assertEqual([r[:2] for r in rows], [["siem-server", "local"], ["edge-1", "ssh"]])
        self.assertEqual(rows[1][3], "edge-1.example.ts.net")

    def test_local_agent_uses_loopback_remote_uses_tailnet(self):
        local = body(self.tmp / "agents/siem-server/packetbeat.yml")
        remote = body(self.tmp / "agents/edge-1/packetbeat.yml")
        self.assertEqual(local["output.kafka"]["hosts"], ["127.0.0.1:9092"])
        self.assertEqual(remote["output.kafka"]["hosts"], ["siem-server.example.ts.net:9094"])

    def test_filebeat_app_inputs(self):
        fb = body(self.tmp / "agents/siem-server/filebeat.yml")
        apps = {i["id"]: i for i in fb["filebeat.inputs"] if i["id"].startswith("app-")}
        self.assertEqual(set(apps), {"app-web", "app-worker"})
        self.assertEqual(apps["app-web"]["include_matches"]["match"], ["CONTAINER_NAME=web"])
        self.assertEqual(apps["app-web"]["fields"], {"siem_topic": "app.logs", "app": "web"})
        edge = body(self.tmp / "agents/edge-1/filebeat.yml")
        self.assertEqual([i["id"] for i in edge["filebeat.inputs"] if i["id"].startswith("app-")], ["app-web"])

    def test_every_event_is_labelled_with_fleet_host(self):
        for beat in ("filebeat", "packetbeat", "auditbeat"):
            d = body(self.tmp / f"agents/edge-1/{beat}.yml")
            self.assertEqual(d["processors"][0]["add_fields"]["fields"], {"host": "edge-1", "env": "beta"})

    def test_audit_rules_key_exec(self):
        ab = body(self.tmp / "agents/edge-1/auditbeat.yml")
        rules = ab["auditbeat.modules"][0]["audit_rules"]
        self.assertIn("-S execve,execveat", rules)
        self.assertIn("-k exec", rules)
        # Tailscale SSH sessions have no login uid: their commands are kept by uid.
        self.assertIn("-F auid=4294967295 -F uid>=1000", rules)

    def test_kafka_advertises_tailnet_name(self):
        env = (self.tmp / "server/kafka.env").read_text()
        self.assertIn("TAILNET://siem-server.example.ts.net:9094", env)

    def test_secret_files_are_private(self):
        self.assertEqual((self.tmp / "server/kibana.env").stat().st_mode & 0o777, 0o600)


class ConfigErrors(unittest.TestCase):
    def check(self, text, needle):
        p = Path(tempfile.mkdtemp()) / "siem.toml"
        p.write_text(text)
        with self.assertRaises(render.ConfigError) as e:
            render.load_config(p)
        self.assertIn(needle, str(e.exception))

    BASE = '[server]\nhost="s"\ntailnet_fqdn="s.ts.net"\n'

    def test_unknown_app(self):
        self.check(self.BASE + '[[hosts]]\nname="h"\napps=["nope"]\n', "nope")

    def test_bad_role(self):
        self.check(self.BASE + '[[hosts]]\nname="h"\n[[users]]\nusername="u"\nroles=["root"]\n', "roles")

    def test_roles_come_from_roles_json(self):
        self.assertEqual(render.ROLES, {"siem_admin", "siem_analyst", "jobber_product", "jobber_ssh_support"})

    def test_bad_license(self):
        self.check('[server]\nhost="s"\ntailnet_fqdn="s.ts.net"\nlicense="gold"\n[[hosts]]\nname="h"\n', "license")

    def test_reserved_user(self):
        self.check(self.BASE + '[[hosts]]\nname="h"\n[[users]]\nusername="elastic"\nroles=["siem_admin"]\n', "elastic")

    def test_bad_match(self):
        self.check(self.BASE + '[apps.a]\nmatch="nope"\n[[hosts]]\nname="h"\n', "journald")


if __name__ == "__main__":
    unittest.main()
