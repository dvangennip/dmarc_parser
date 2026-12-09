# dmarc-parser

A small containerised service that reads DMARC aggregate reports from IMAP
mailboxes, stores them in SQLite, and emails:

- a **daily digest**, only when something needs attention (a sender of yours
  failing DMARC, a new unknown source, a fail-rate spike, a policy change, a
  reporter gone silent, rejected or forged reports, mail-server errors);
- a **weekly summary**, always (pass rates and trend per domain, top sources,
  unknown senders to identify, a policy-readiness verdict, an action list).

Design and validation criteria: [docs/plan.md](docs/plan.md).

## Deploy

1. Create a persistent folder on the host and make it writable by uid 10001:

   ```bash
   mkdir -p /srv/dmarc-parser && chown -R 10001:10001 /srv/dmarc-parser
   ```

2. Copy `config.example.toml` to `/srv/dmarc-parser/config.toml` and edit it.
   Secrets do not go in this file; each `*_env` key names an environment
   variable. (Alternatively put the whole TOML text in `DMARC_CONFIG_TOML`.)

3. Set the environment (Coolify UI, or `.env` from `.env.example`):

   | Variable | Purpose |
   |---|---|
   | `DMARC_DATA_PATH` | Host folder mounted at `/data` (database and `config.toml`) |
   | `DMARC_IMAP_PASSWORD_…` | One per mailbox; names must match `password_env` in the config **and** be listed under `environment:` in `docker-compose.yaml` |
   | `DMARC_SMTP_PASSWORD` | SMTP password for sending digests |
   | `DMARC_API_TOKEN` | Bearer token for `GET /status` (`openssl rand -hex 32`) |

4. Deploy `docker-compose.yaml` (Coolify: "Docker Compose" build pack), or run
   `docker compose up -d --build`.

5. Check the setup from inside the container:

   ```bash
   docker compose exec dmarc-parser python -m dmarc_parser check-config --connect --send-test
   ```

Then point the `rua=` tag of each domain's DMARC record at the mailbox, e.g.
`v=DMARC1; p=none; rua=mailto:dmarc@example.com`.

### Mailbox modes

- `dedicated`: ingested reports are moved to the `Processed` folder. Anything
  else (non-DMARC mail, rejected attachments) stays in the inbox for a human
  to look at; it is not fetched twice.
- `readonly`: for shared mailboxes. The mailbox is opened read-only and no
  flag, folder or message is ever changed.

## Monitoring

- `GET /healthz` — 200 while the service loop is alive (used by the container
  healthcheck). Mail-server outages do not make it unhealthy.
- `GET /status` with `Authorization: Bearer $DMARC_API_TOKEN` — last poll per
  mailbox with any error, digest schedule and failures, database totals.

The weekly email doubles as a heartbeat: if it stops arriving, look here.

## Commands

```
python -m dmarc_parser run                      # the service (container default)
python -m dmarc_parser check-config [--connect [--send-test]]
python -m dmarc_parser poll-once
python -m dmarc_parser digest daily|weekly [--send]   # prints unless --send
python -m dmarc_parser ingest-file FILE.eml…    # backfill from saved messages
```

## Development

```bash
uv sync
uv run pytest            # unit, cross-domain and service-level tests
uv run ruff check . && uv run mypy
```

Local end-to-end stack with a throwaway mail server (users `dmarc`, `info`,
`owner`, password `devpass`; status token `dev-token`):

```bash
docker compose -f docker-compose.dev.yaml up --build
uv run python tools/mockgen generate --out /tmp/corpus --reports 50 --noise 50 --hostile
DEVPW=devpass uv run python tools/mockgen deliver /tmp/corpus \
  --imap-host 127.0.0.1 --imap-port 3143 --user dmarc --password-env DEVPW --security none
```

### Layout

```
src/dmarc_parser/
  models.py, config.py   shared types and configuration (no sibling imports)
  mail/                  IMAP fetch, MIME extraction, SMTP send
  parsing/               safe decompression, XML parsing, validation
  storage/               SQLite, migrations, all SQL
  analysis/              sender classification, anomaly rules, weekly stats, rDNS
  reporting/             plain-text digests
  api/                   status endpoints
  scheduler.py, app.py   scheduling and the composition root
tools/mockgen/           report, noise and hostile-input generator
```
