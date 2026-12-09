# siem

A small SIEM for a fleet of Linux hosts on a tailnet. It collects network data
(flows, DNS and firewall logs), host access, who ran which commands, and the
logs of the applications each host runs. Events are streamed through Kafka
into Elasticsearch data streams, one backing index per day. Kibana is the UI,
reachable only on the tailnet, and each person signs in with their own account.

```
 every fleet host                                SIEM server
 ┌───────────────────────────┐                  ┌─────────────────────────────────────────────┐
 │ packetbeat  flows, DNS    │──fleet.network──▶│ Kafka (KRaft) ──▶ indexer (Vector) ──▶ ES    │
 │ auditbeat   execve, login │──fleet.audit────▶│   topics          classify.vrl:       data   │
 │ filebeat    journald:     │──fleet.system───▶│                   topic → stream      streams│
 │   sudo, logind, ts SSH,   │                  │                                        │     │
 │   SIEM-FW kernel lines    │                  │                      Kibana ◀──────────┘     │
 │   app units/containers    │──app.logs───────▶│                        │                     │
 │ siem-fw.nft (log only)    │                  └────────────────────────┼─────────────────────┘
 └───────────────────────────┘                     tailscale serve https://<server>:8460
        remote hosts reach Kafka at <server>:9094 (tailscale serve --tcp)
```

## Data streams

| Data stream | What | From |
|---|---|---|
| `siem-fleet.flow` | network flows (5-tuple, bytes, packets) | Packetbeat flows |
| `siem-fleet.dns` | DNS queries and answers | Packetbeat DNS |
| `siem-fleet.firewall` | new inbound/forwarded connections, invalid packets | netfilter `log` rules in `agent/siem-fw.nft`, parsed from kernel lines |
| `siem-fleet.access` | Tailscale SSH logins (with the tailnet identity), sudo, logind sessions, logins (wtmp), changes to passwd/group/shadow/sudoers | Filebeat journald, Auditbeat |
| `siem-fleet.process` | every `execve` by a person: by login uid (`user.audit`, kept through `sudo`) for logged-in sessions, and by uid ≥ 1000 for sessions that set none (Tailscale SSH, user services); `user.name`, `process.args`, cwd, parent | Auditbeat auditd, rule key `exec` |
| `siem-app.<app>` | each application's log lines, JSON lines lifted into `app.json` (flattened) | Filebeat journald, matched per app |

Each stream is an Elasticsearch data stream. Fleet streams and app streams
have separate schemas, and both build on the same base components:

| Component template | Used by | What it defines |
|---|---|---|
| `siem@settings` | both | 1 shard, no replicas, ILM `siem-daily`, `ignore_malformed` |
| `siem@common` | both | `@timestamp`, `message`, `siem.*` (fleet host, env, app, stream, event id), `kafka.*` |
| `siem-fleet@mappings` (+ `ecs@mappings`) | `siem-fleet.*` | **fleet schema**, ECS and dynamic. It explicitly types the fields we query: `event.*`, `source`/`destination` IP/port/bytes, `network.*`, `dns.question.*`, `user.*` (incl. `user.audit`), `process.*`, `tailscale.user`; `journald` and `auditd.data` are flattened |
| `siem-app@mappings` | `siem-app.*` | **application log schema**, `dynamic: false`: `log.level`, `log.syslog.priority`, `service.name`/`environment`, `host.name`, `container.name`/`id`, `process.pid`, `event.dataset`, `app.json` (flattened). The indexer rebuilds every app event to exactly these fields. `log.level` comes from the app's own JSON `level` if it has one, else from journald's priority |

Index templates `siem-fleet` and `siem-app` combine these components and record
a hash of them. When a deploy changes that hash, it rolls over the streams
that use the template, so the new schema applies from the next document. ILM
policy `siem-daily` handles the indices:

- **One index per day.** `siem-rollover.timer` rolls every `siem-*` stream at
  00:00 UTC, so each backing index (`.ds-siem-fleet.dns-2026.12.08-000002`)
  holds one day. ILM's `max_age: 1d` rollover is the backstop.
- **Retention.** ILM deletes an index `retention_days` after it rolls over.

Every event carries `siem.host` and `siem.env` (the host's fleet name and
environment), `siem.stream`, `siem.ingested_at`, and `kafka.{topic,partition,offset}`.
Its `_id` is `topic-partition-offset`, so replaying from Kafka does not index
an event twice into the same backing index.

The schema is a v0: ECS from the Beats plus what `server/vector/classify.vrl`
parses. Refining a stream means changing `classify.vrl` and its tests, and
`siem@mappings`. No host has to change.

## Users and roles

People sign in to Kibana with Elasticsearch native-realm users. The private
config lists them, and each deploy reconciles them:

| Role | Can |
|---|---|
| `siem_admin` | everything on `siem-*`, its ILM and templates; all of Kibana |
| `siem_analyst` | read every `siem-*` stream; Kibana read-only |
| `jobber_product` | **index-level:** only `siem-app.jobber` and `siem-app.jobber-host`, every document and field; Kibana read-only |
| `jobber_ssh_support` | **document- and field-level:** jobber's streams, only the runner's lines (`siem.app: jobber-host`) and only `@timestamp`, `message`, `service.name`, `siem.*`; `siem-fleet.access`, only SSH events (`event.action: ssh*`) and only `@timestamp`, `event.*` (action, outcome, category, kind), `user.name`, `source.domain`, `siem.*`. No source IPs, tailnet emails or raw messages |

Elasticsearch applies all of this itself, so Kibana, the API and every
query see the same limits. A stream the role can't read looks empty, or
returns 403 when it's named directly. A document outside the role's query
is not returned, and it isn't counted in aggregations either. A field
outside the role's grant is missing from `_source`, can't be searched, and
doesn't show up in Discover's field list. Document- and field-level
security need more than the basic license. Setting `license = "trial"` in
the config starts Elastic's 30-day trial. Once that runs out, those roles
stop granting their indices, and the other roles keep working.

A new user's password is generated once and kept on the server at
`~/siem/secrets/users/<username>`, mode 600. A deploy never logs it. A
managed user who is removed from the config is deleted. The built-in
`elastic` superuser's password is at `~/siem/secrets/elastic`. The indexer
writes as `siem_ingest`, a user that can only append to `siem-*`.

## Config (private)

Host names, tailnet names, the apps each host runs, and users are kept in a
private repo (`SIEM_CONFIG_REPO`, default `dakotacolorado/siem-config`), in
`siem.toml`. [config.example/siem.toml](config.example/siem.toml) documents
the format.

## Deploy

It deploys through [jobber](https://github.com/dakotacolorado/jobber) as a host run on the
server. That server's jobber-host must list `dakotacolorado/siem` in `host_runs`.

```json
{"repo": "dakotacolorado/siem", "commit": "<sha on main>", "job": "deploy",
 "args": ["main"], "onHost": true, "requirements": {"host": "<server's jobber host>"}}
```

`deploy` runs [deploy/deploy.sh](deploy/deploy.sh). Its one argument is the
config repo's ref. It runs as the server's user and needs passwordless `sudo`
on every host, plus SSH from the server to the other hosts. It:

1. fetches the config at the ref, installs this commit at
   `~/siem/releases/<sha>` and points `~/siem/current` at it;
2. generates any missing secrets in `~/siem/secrets`;
3. renders the server's env files and each host's agent bundle
   (`siem/render.py`);
4. runs the indexer's unit tests (`vector test`) and stops if they fail;
5. starts or restarts the systemd user units whose inputs changed:
   `siem-kafka`, `siem-elasticsearch`, `siem-kibana`, `siem-indexer`. Each is
   a podman container on loopback;
6. sets up ILM, templates, roles and users, creates the Kafka topics, and adds
   the Kibana data views;
7. serves Kibana (`https`) and Kafka (`tcp`) on the tailnet with `tailscale serve`;
8. installs the agents on every host (this one through sudo, the others over
   SSH): Beats debs at `ELASTIC_VERSION` (checksummed), their configs, and the
   `siem-fw` nftables log table;
9. waits for events and prints every stream's counts.

`status` prints the units' state and each stream's backing indices and counts.

Versions are pinned in [versions.env](versions.env).

## Develop

```sh
python3 -m unittest discover -s tests -v        # render + config validation
mkdir -p /tmp/s && echo x >/tmp/s/siem_ingest   # indexer routing and parsing
podman run --rm -v "$PWD/server/vector:/etc/vector:ro" -v /tmp/s:/run/secrets:ro \
  docker.io/timberio/vector:0.63.0-debian test /etc/vector/vector.yaml /etc/vector/tests.yaml
```

## Layout

```
deploy/            deploy.sh, status.sh (jobber's jobs, jobs.toml)
siem/render.py     private config -> server env files and per-host agent bundles
siem/bootstrap.py  ES/Kibana setup, users, daily rollover, status
server/units/      systemd user units (podman) and the rollover timer
server/vector/     the indexer: vector.yaml, classify.vrl, tests.yaml
server/elasticsearch/  ILM policy, component/index templates, roles
server/kibana/     data views
agent/             install.sh (run as root on each host), siem-fw.nft
config.example/    the private config's format
```
