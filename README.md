# dmarc-parser

A small containerised service that reads DMARC aggregate reports from IMAP
mailboxes, stores them in SQLite, and emails:

- a **daily digest**, only when something needs attention (a sender of yours
  failing DMARC, a new unknown source, a fail-rate spike, a policy change, a
  reporter gone silent, rejected or forged reports, mail-server errors);
- a **weekly summary**, always (pass rates and trend per domain, top sources,
  unknown senders to identify, a policy-readiness verdict, an action list).

Design and validation criteria: [docs/plan.md](docs/plan.md).

**Status:** new. It is deployed on Coolify, where IMAP login and sending work
over verified TLS with a real mail provider. Processing of reports has so far
been tested with generated ones only. Mail servers differ, so run the setup
check in step 5 below before relying on it.

**Requirements:** Docker with Compose, an IMAP mailbox and an SMTP account that
accept a user name and password (no OAuth). Development needs
[uv](https://docs.astral.sh/uv/) and Python 3.14.

### Example daily digest

```
Subject: [DMARC] 1 issue needs attention: example.com

DMARC daily check - Mon 5 Jan 2026 07:00 (Australia/Sydney)

In short: 1 thing needs your attention.

What to do
----------
  1. Fix DKIM signing for Mailchimp on example.com

example.com
-----------
[WARNING] Mailchimp is failing DMARC for example.com
  26 of 26 messages failed. What to do: turn on DKIM signing in Mailchimp.
```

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
   | `DMARC_DATA_PATH` | Host folder mounted at `/data` (database and `config.toml`); default `/var/www/dmarc-parser` |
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

A message that cannot be downloaded or processed is tried again on later polls,
and the messages behind it in that mailbox wait. After five attempts it is
skipped and reported in the daily digest.

## Usage

The app has no interface: once deployed it polls the mailboxes (every 15 minutes
by default) and writes to the `recipients` in the `[digest]` section.

### What to expect

Mail providers usually send one report per domain per day, covering the day
before. After you publish the `rua=` address, allow a day or two for the first
ones. Domains that send little mail get few reports.

| Email | When (defaults) | Contents |
|---|---|---|
| Daily digest | 07:00, only if something needs attention | What is wrong and what to do about it |
| Weekly summary | Monday 07:30, always | Pass rates against the week before, top sources, unknown senders, policy readiness, action list |

Change the times with `daily_time`, `weekly_day` and `weekly_time`; they use the
`timezone` in `[general]`. An ongoing issue is repeated at most once a week,
unless it gets worse. No daily digest is good news; no weekly summary means
something is broken.

The first weeks are the noisiest, because every failing source is new to the
app. Expect to spend a little time telling it which services are yours.

### What the daily digest reports

| Item | What to do |
|---|---|
| One of your senders is failing DMARC | Follow the fix in the digest, usually turning on DKIM at that service. `[URGENT]` means mail is being quarantined or rejected |
| Unknown source sending as your domain | See the next section |
| More mail than usual is failing | Check the sources it lists |
| DMARC policy changed | Nothing if you did it. If not, check your DNS and its login |
| No reports for a domain | Check the DMARC record and the mailbox |
| Rejected attachments, reports about other domains, mail-server errors | Follow the advice in the digest |

### When a sender is not recognised

First decide whether the source is yours. Compare the server name and address in
the digest with the services that send mail for you: newsletters, shop, invoicing,
helpdesk, website forms.

**It is yours.** Two things to do:

1. Add it to `config.toml` and restart the container. One matching line is enough:

   ```toml
   [[senders]]
   name = "Newsletter service"
   rdns_suffixes = ["newsletter.example"]        # server names ending in this
   # dkim_domains = ["newsletter.example"]       # domain in its DKIM signature
   # envelope_domains = ["bounce.newsletter.example"]  # its return-path domain
   # ip_ranges = ["198.51.100.0/24"]             # its published addresses
   ```

   Server names marked "unverified" (or `?` in the weekly summary) can be faked and
   are never matched, so use one of the other lines for those. DKIM and return-path
   domains count only when that check passed.

2. Turn on DKIM signing with your own domain in that service's settings. Listing a
   sender only tells the app who it is; it does not make its mail pass DMARC.

**It is not yours.** It is probably someone forging your address. Do not add it.
There is nothing to fix on your side; a stricter DMARC policy is what stops it.

**You are not sure.** Leave it unlisted and see whether it returns in the weekly
summary, which lists unknown sources that fail DMARC.

To see the effect of a configuration change without waiting, print a digest:

```bash
docker compose exec dmarc-parser python -m dmarc_parser digest weekly
```

### Tightening the policy

`p=none` only monitors. The weekly summary says per domain whether it is ready for
the next step (`none`, then `quarantine`, then `reject`). That takes at least 14
days of reports, your services listed under `[[senders]]`, and 98% of their mail
passing. Until your senders are listed the verdict stays "not ready", because the
app cannot tell your mail from forged mail. You change the DNS record yourself.

## Monitoring

- `GET /healthz` — 200 while the service loop is alive (used by the container
  healthcheck). Mail-server outages do not make it unhealthy. With
  `api.enabled = false` nothing serves this, so the container healthcheck always
  passes and only shows that the container is running.
- `GET /status` with `Authorization: Bearer $DMARC_API_TOKEN` — last poll per
  mailbox with any error, digest schedule and failures, database totals.

The weekly email doubles as a heartbeat: if it stops arriving, look here.

## Backup and upgrade

Everything worth keeping is in the persistent folder: `config.toml` and
`dmarc.sqlite`. While the service runs, do not just copy the database file,
because recent writes may still be in its `-wal` file. Make a consistent copy
instead (the target file must not exist yet):

```bash
docker compose exec dmarc-parser python -m sqlite3 /data/dmarc.sqlite "VACUUM INTO '/data/backup.sqlite'"
```

To restore, stop the service, delete `dmarc.sqlite-wal` and `dmarc.sqlite-shm`
if present, and put the copy back as `dmarc.sqlite`, owned by uid 10001.

To upgrade, back up and redeploy. Database migrations run at startup. An older
version refuses to open a database that a newer one has migrated, so going back
means restoring the backup.

## Security

Mail and attachments are treated as hostile input:

- Size, compression-ratio, depth and element limits apply while data is being
  read, so archive and XML bombs are cut off early. Nothing is extracted to disk.
- Zip files must hold exactly one file; nested, encrypted and zip64 archives are
  refused. XML with a DTD, entities or external references is refused.
- Every field is validated. Reports about domains you did not configure are not
  stored.
- Digests are plain text, with control characters removed and links from reports
  made unclickable.
- The container runs as a non-root user with a read-only root filesystem, no
  capabilities, and memory, CPU and process limits.
- Mail connections use verified TLS unless `general.allow_insecure_mail` is set.
  Secrets are read from environment variables only.

DMARC reports are not authenticated, so someone who knows the mailbox address
can send a forged report about your own domain. Treat a surprising finding as a
prompt to check, not as proof.

## Commands

```
python -m dmarc_parser run                      # the service (container default)
python -m dmarc_parser check-config [--connect [--send-test]]
python -m dmarc_parser poll-once
python -m dmarc_parser digest daily|weekly [--send]   # prints unless --send
python -m dmarc_parser ingest-file FILE.eml…    # backfill from saved messages
python -m dmarc_parser healthcheck              # exit 0 if the service is healthy
```

## Development

```bash
uv sync
uv run pytest            # unit, cross-domain and service-level tests
uv run ruff format --check . && uv run ruff check . && uv run mypy
uv run pip-audit         # known vulnerabilities in dependencies
```

GitHub Actions ([ci.yml](.github/workflows/ci.yml)) runs these checks, requires
90% test coverage and builds the Docker image, on pushes to `main`, on pull
requests and weekly.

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

## Licence

[MIT](LICENSE)
