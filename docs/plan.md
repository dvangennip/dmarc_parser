# DMARC report ingester — plan

A small containerised service (Python 3.14) that reads DMARC aggregate reports
from IMAP mailboxes, stores them in SQLite, and emails a daily anomaly digest
and a weekly summary.

## Decisions

| Topic | Decision |
|---|---|
| Ingestion protocol | IMAP over verified TLS, basic auth (password from env var). SMTP is used only to send digests. |
| Mailboxes | Dedicated `dmarc@` mailboxes (`mode = "dedicated"`: processed mail is moved to a folder). A `readonly` mode exists for shared mailboxes and never changes flags or moves mail. |
| Report types | DMARC aggregate (RUA) XML, as `.xml`, `.xml.gz` or `.zip`. Forensic (RUF) and TLS-RPT are counted and skipped. |
| Storage | SQLite (WAL) at `<data_dir>/dmarc.sqlite`, with numbered SQL migrations. |
| Raw originals | The decompressed XML of each accepted report is kept gzip-compressed for 90 days. Rejected attachments are never kept; only their SHA-256 and reason. |
| IP enrichment | Reverse DNS for source IPs, cached in the database, with a timeout. |
| Config | `config.toml` for structure; secrets only through env vars named in the config. The whole TOML may also be supplied in `DMARC_CONFIG_TOML` (handy on Coolify). |
| Status | `GET /healthz` (no auth) and `GET /status` (bearer token), stdlib HTTP server. |
| Dependencies | Runtime: `defusedxml`, `tzdata`. Everything else is stdlib. |

## What is extracted

| Level | Fields |
|---|---|
| Report | reporter org and email, report ID, date range, reporter-declared errors |
| Published policy | domain, `p`, `sp`, `pct`, `adkim`, `aspf` |
| Record (per source IP) | source IP, message count, disposition, aligned DKIM and SPF results, override reasons |
| Identifiers | header-from, envelope-from, envelope-to |
| Auth results | DKIM domain, selector, result; SPF domain, scope, result |

## Architecture

One process. Each domain lives in its own subpackage and depends only on
`models` and `config`, never on a sibling domain. `app.py` is the only place
that wires domains together.

```
src/dmarc_parser/
  models.py       shared dataclasses and enums; no I/O
  config.py       TOML + env loading and validation
  mail/           IMAP fetching, MIME attachment extraction, SMTP sending
  parsing/        safe decompression, safe XML parsing, field validation
  storage/        SQLite connection, migrations, repository
  analysis/       sender classification, anomaly rules, statistics, rDNS
  reporting/      daily and weekly digest composition (plain text)
  api/            status HTTP server
  scheduler.py    due-time calculation for polls and digests
  app.py          composition root: ingest pipeline and service loop
  __main__.py     CLI
tools/mockgen/    synthetic report and hostile-corpus generator
tests/            unit tests per domain, plus end-to-end tests
```

Pipeline: fetch (mail) → extract attachments (mail) → parse and validate
(parsing) → store (storage) → analyse (analysis) → notify (reporting + mail).

### Domain contracts

- **mail**
  - `ImapFetcher(account, limits, password)` is a context manager.
    `fetch_new(cursor) -> Iterator[FetchedMessage]` yields messages with UID
    above the cursor; messages larger than `max_message_bytes` are yielded
    with `oversized=True` and no attachments. `mark_processed(msg)` moves the
    message in dedicated mode and does nothing in readonly mode.
  - `extract_message(raw, limits) -> ExtractedMessage` returns sanitised
    headers and only report-shaped attachments. Bodies are never decoded or
    rendered. It never raises.
  - `Mailer(smtp_config, password).send(subject, body, recipients)`.
- **parsing**
  - `parse_attachment(data, filename=, content_type=, limits=) -> ParsedAttachment`
    (`report`, `xml`). Raises `ReportRejected(code, message)` for anything
    unsafe or invalid, and never anything else. Works purely in memory.
- **storage**
  - `Database(path)` opens, migrates, and hands out per-thread connections.
  - `Repository(db)` owns all SQL: mailbox cursors, message log, reports and
    records, findings, job state, rDNS cache, retention pruning.
- **analysis**
  - `Analyzer(config, store).run_rules(now) -> list[Finding]` and
    `.weekly_stats(start, end) -> WeeklyStats`. Reads through a `ReportStore`
    protocol, so it does not import storage.
- **reporting**
  - `build_daily(findings, events, ...) -> Digest | None` and
    `build_weekly(stats, ...) -> Digest`. Plain text only.

## Anomaly rules

Daily digest, sent only when something triggers:

- Known sender failing DMARC (broken alignment).
- New unknown source above a volume threshold.
- Fail-rate spike against a rolling baseline.
- Published policy changed.
- Regular reporter silent for N days.
- Rejected attachments, parse failures, IMAP or SMTP errors.
- Reports for domains that are not configured (possible forged reports).

Weekly digest, always sent (doubles as heartbeat): per-domain volume and pass
rate with trend, top sources by sender, unknown senders to classify, policy
readiness verdict (`none` → `quarantine` → `reject`), action list.

## Security measures

- Caps on message size, attachment size, decompressed size and compression
  ratio, enforced while streaming.
- Zip: never extracted to disk, member names ignored, exactly one member
  allowed, nested and encrypted archives rejected.
- XML: `defusedxml`, DTDs/entities/external references forbidden, depth and
  element-count limits.
- Every field validated: IPs through `ipaddress`, domains by strict pattern,
  counts and enums bounded, free-text stripped of control characters and
  truncated.
- Parameterised SQL only. Digests are plain text; all report-derived strings
  are sanitised so header and content injection is impossible.
- Only configured domains are accepted; unknown reporters are flagged.
- Container: non-root, read-only root filesystem, all capabilities dropped,
  `no-new-privileges`, memory and CPU limits, only `/data` writable.
- Dependencies pinned with hashes; logs never contain secrets or payloads.

## Testing

- `tools/mockgen`: realistic reports in several reporter styles and scenarios,
  wrapped as `.eml` in all three encodings.
- Hostile corpus: zip bomb, gzip bomb, billion-laughs, XXE, traversal
  filenames, nested zip, multi-member zip, truncated XML, oversized mail,
  wrong MIME types, injection strings.
- `docker-compose.dev.yaml`: local IMAP/SMTP test server for the full loop.

## Validation criteria

1. **Ingestion**: 50 generated reports mixed with 50 non-DMARC mails → exactly
   50 stored, field-level equal to generator ground truth.
2. **Idempotency**: re-run, restart or re-delivery creates no duplicate rows.
3. **Readonly safety**: in readonly mode mailbox flags and contents are
   unchanged.
4. **Hostile input**: every corpus item rejected with a logged reason, memory
   stays under the container limit, nothing written outside the data
   directory, later valid mail still processed.
5. **Persistence**: after `docker compose down && up` with a rebuilt image,
   data and cursors are intact and migrations apply cleanly.
6. **Daily digest**: none on a clean day; each anomaly scenario yields exactly
   one digest naming the right domain and source.
7. **Weekly digest**: stats match direct SQL on the fixture set; action items
   appear for seeded scenarios.
8. **Status API**: `/healthz` 200 when healthy, non-200 when the poll loop
   stalls; `/status` 401 without token and reflects an induced IMAP failure.
9. **Resilience**: IMAP or SMTP outage → backoff and retry, no crash; an
   unsent digest is retried.
10. **Container hardening**: non-root, read-only root filesystem, no secrets
    in image, repo or logs.
11. **Quality gates**: tests, type-check, lint and dependency audit pass;
    parsing coverage at least 90%.

## Build order

1. Shared contracts: `models.py`, `config.py`, project scaffold.
2. In parallel: parsing, mail, storage, mockgen and hostile corpus.
3. Analysis and reporting (need storage).
4. App wiring, scheduler, status API, CLI.
5. Dockerfile, compose files, example config, README.
6. End-to-end validation against the criteria above.
