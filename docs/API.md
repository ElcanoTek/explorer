# Explorer API and MCP server

Explorer exposes the email archive to programs: an MCP server at `POST /mcp`
for Fleet's agents (or any MCP host), and the same operations as REST routes
under `/api/v1/`. Both are thin adapters over one set of Go functions
(`internal/api`), so they cannot drift apart.

This replaces the Python email MCP server the agent bundles used to run
(`mcp/ses_s3_email.py`). Explorer now searches the archive, reads a message
by `s3_key`, and hands out its files: attachments, and the link payloads the
production-support link archiver caches in S3 (see [Link cache](#link-cache)).
Search keeps the old tools' contract (argument names, result fields, warning
codes, `s3_key`). Outbound mail stays with each bundle's SES `ses_outbound`
server.

The web UI is unaffected: its own Search, Fuzzy and View modes keep their
behaviour, and none of the settings below apply to them.

## Tokens

Programs authenticate with a scoped bearer token, never with a browser
session. Mint one on the Explorer host:

```sh
explorer token create --label fleet-prod     # shown once; only its SHA-256 is stored
explorer token list                          # never shows secrets
explorer token revoke ID
```

Tokens start with `explorer_` and carry one or both scopes (both by default;
`--scope` narrows it):

- `email:search` — the three searches and the metadata they return. Message content stays behind `email:read`: a search-only token gets link counts but not the links, and `include_body_preview` needs `email:read`.
- `email:read` — read one message by `s3_key` and mint short-lived download
  links for its attachments and cached link payloads.

No token can change the archive or manage tokens or users. Tokens live in
`EXPLORER_API_TOKEN_DB` (default `/var/lib/explorer/api_tokens.db`, mode 0600,
owned by the service user; the CLI re-runs itself as that user). Explorer never
creates the database because of an unauthenticated request.

Send it as `Authorization: Bearer explorer_…`. A missing, unknown or revoked
token is a 401 with `WWW-Authenticate: Bearer realm="explorer"`. The browser's
sign-in cookie is not accepted here, and these routes never set one.

For Fleet, put the URL and token in its `.env`:

```sh
EXPLORER_MCP_URL=https://<this host>/mcp
EXPLORER_API_TOKEN=explorer_…
```

## MCP

`POST /mcp`: Streamable HTTP, stateless, plain `application/json` responses
(the same transport as Lens). One JSON-RPC message per POST; batches are
refused. Methods: `initialize`, `ping`, `tools/list`, `tools/call`.
Notifications get `202`. `GET`/`DELETE` are `405`: there is no SSE stream or
session. A browser `Origin` header must be `EXPLORER_PUBLIC_URL`'s host
(with `EXPLORER_DEV_MODE=1`, a loopback host also passes); the request's own
`Host` is not trusted for this, because DNS rebinding lets a hostile page
send its own name as both. With no public URL set, browser origins are
refused. Server-to-server callers send none.

Tools (all `readOnlyHint: true`; names, schemas and descriptions are in
`internal/mcp/tools.json`):

| Tool | Scope | Required | What it does |
|---|---|---|---|
| `search_emails` | search | `date_from`, `date_to` | Targeted search: `subject_contains`, `subject_keywords` (any), `sender_contains`, `recipient_contains`, `has_payload`, `max_results` (default 25, max 500), `include_body_preview`. Newest first. |
| `search_emails_fuzzy` | search | `keywords` or `query`, `date_from` | Keyword search over `search_fields` (`subject`, `sender`, `body`; default subject and sender), `match_all`, `max_results` (default 50; `limit` is accepted as another name). `query` is free text whose words (split on spaces and commas) become the keywords. Ranked by `match_score`, then newest. `date_to` defaults to now. A window over the limit is refused with the `date_from` that fits. |
| `find_latest_report` | search | — | Walks back day by day from `on_or_before` (default today, UTC) for `lookback_days` (default 14, max 60) until `max_candidates` (default 1, max 25) matches. `require_payload` defaults to true. |
| `search_outbox` | search | `date_from`, `date_to` | The client Outbox (below): `recipient_contains` (to, cc or bcc), `subject_contains`, `sent_by`, `max_results` (default 50, max 500). Newest first, each with the `.eml` `s3_key` for `get_email`, `sent_at`, `to`, `cc`, `bcc`, `sent_by`, `task_id` and `attachments`. `code: outbox_off` when the Outbox is turned off. |
| `get_email` | read | `s3_key` | Headers, `sender_authenticated`, attachments (`filename`, `content_type`, `size_bytes`), `body_text` (first 6,000 characters), `download_links` with each link's `cache` state, and `link_cache` (the email's manifest summary). |
| `extract_download_links` | read | `s3_key` | Just the `download_links` and `link_cache`. |
| `list_archived_attachments` | read | `s3_key` | The link archiver's manifest for the email, as written (`status: not_found` when there is none). |
| `get_download_link` | read | `s3_key` + `filename` or `url` | A URL to fetch with Fleet's `download_url`: a signed Explorer link for an attachment or a cached link payload, else the live link (see below). An uncached link whose signature has already expired is refused with `link_expired_not_archived`; an unknown `filename` is a `not_found` that lists the email's names in `available_filenames`. `output_dir` is accepted and ignored (it belongs to the download_url tool). |

A tool result's text is the whole JSON body. Success bodies carry
`"ok": true, "status": "success"`; failures are `isError: true` results with
`"ok": false, "status": "error", "error", "code"` (and `"retryable": true`
where a retry may succeed).

Search operations share Explorer's concurrency limit with the web UI
(`EXPLORER_MAX_CONCURRENT_SEARCHES`, and `EXPLORER_MAX_API_SEARCHES_PER_TOKEN`
for one token). A search over the limit is refused at once with HTTP `429`,
`Retry-After: 5`, `"code": "busy"` and `"retryable": true`: it did not run, so
it says nothing about whether matching mail exists. A message or attachment
over Explorer's size limits is `413` with `"code": "too_large"`.

### Results

Each email in `emails` has `s3_key`, `subject`, `from`, `to`, `date`,
`received_at` (S3 LastModified, ISO 8601; for mail copied into the bucket
later this is the copy time, so use `date` for when it was sent), `size_bytes`,
`sender_authenticated`, `payload_checked`,
`has_attachments`, `attachment_count` and `attachment_names`. Exact searches
add `has_download_links`, `download_link_count`, `download_links` (when
present: `url`, `filename`, `link_text`, `is_click_tracker`) and, when asked,
`body_preview`. Fuzzy searches add `match_score` and `matched_keywords`.

`payload_checked` is true when the whole message was read (`has_payload`, a
body preview, or a body search). Otherwise only the headers were read and the
attachment and link counts are 0 because they are unknown, not because the
message has none.

Every search also returns `matches_found`, `emails_scanned`, `search_stats`,
`search_criteria` (with the `effective_date_from`/`effective_date_to` used) and
`search_warnings`. `find_latest_report` returns `days_searched`,
`anchor_date`, `first_match_date`, `match_count`, `emails` and the days'
`search_warnings` merged per code with the `days` they came from.

### Sender authentication

A `From` header is text anyone can write. With `EMAIL_SENDER_AUTH=required`
(the default) the searches return only mail whose From domain the receiving
server authenticated. Explorer reads the topmost `Authentication-Results`
header carrying `EMAIL_AUTHSERV_ID` (default `amazonses.com`) and accepts:

- `dmarc=pass` naming the From domain; or
- only when DMARC is absent or `dmarc=none`, `spf=pass` / `dkim=pass` for
  exactly that domain.

Any other DMARC result is final. Each method result in the header (`arc`,
`bimi`, `compauth`, `iprev`, `x-...` included) keeps its own properties, so a
domain another method names never counts as one SPF or DKIM passed for. The
message must have exactly one `From` header naming exactly one mailbox;
anything else (two `From` headers, a list of addresses, two `<...>` parts) is
never authenticated.

`sender_contains` items are a domain (`vendor.example`, which also matches its
subdomains) or a full mailbox (`reports@vendor.example`). They are matched
against the parsed From mailbox, never the display name. A bare word
(`exchange`) or a TLD matches nothing and draws `sender_filter_entries_ignored`.
In fuzzy searches that include `sender`, a domain- or address-shaped keyword
matches the sender only, and a plain word never matches a sender.

Unauthenticated mail is never opened. When it would have matched, it is
counted in a warning instead of being returned:

- `unauthenticated_sender_skipped` when the header filters alone decided the
  match;
- `unauthenticated_sender_unchecked` under `has_payload`, where whether it
  would match is unknown.

An agent must read those warnings before concluding that a vendor's report is
missing. `EMAIL_SENDER_AUTH=off` restores the forgeable header-text match for
an inbox whose receiver adds no `Authentication-Results`. Every search then
carries `unauthenticated_sender_match`.


### Payloads

`has_payload: true` asks for a MIME attachment or an in-body download link.
`false` asks for neither. Links come from plain-text URLs, HTML anchors and
URLs written as text in HTML (OpenX puts its report link there); a URL found
only as HTML text counts only when it names a file (a download extension, not
a page or an image) or is presigned, since such text is often a "paste this
link" fallback for a sign-in button.
Known wrappers (Proofpoint, Amazon Ads `CL0`, `awstrack`) are unwrapped first,
then a link is classified:

- **Download-likely:** a file extension, a download keyword or parameter, a
  presigned S3/GCS/Azure URL, or a click tracker.
- **Never a payload:** images, social and sign-in hosts, and unsubscribe
  links.

The classifier is a port of the bundles' `classify_url`; change both together.

### Date windows

Dates are ISO dates (`2026-06-01`) or datetimes; a datetime without an offset
is UTC. A date-only `date_to` runs to the end of that day. Searches read one S3
prefix per day of `EMAIL_S3_DATE_PREFIX_FORMAT`, newest day first. An object
listed under a day partition belongs to that day, whatever its LastModified.

A day the window covers in full is taken from its partition whatever an
object's LastModified (a copy written just after midnight belongs to its
partition's day); on a day the window cuts short, LastModified decides. Each
day partition is scanned in full, then older days are skipped once
`max_results` is reached. Without date partitions
(`EMAIL_S3_DATE_PREFIX_FORMAT` empty) every page of the prefix is scanned,
since listing order is not result order.

| Window | Behaviour |
|---|---|
| Wider than 3 days | Served, with a `date_window_auto_chunked` warning. |
| Wider than `EMAIL_S3_MAX_DATE_PREFIX_DAYS` (default 62) | Refused with `date_window_too_wide`. |
| Body search wider than `EMAIL_S3_MAX_BODY_SEARCH_DAYS` (default 14) | Refused with `date_window_too_wide`. |

A `date_window_too_wide` refusal lists the searches that cover the same
calendar days, newest first: `sub_ranges` (`date_from`/`date_to` pairs, at
most 12), `sub_range_count` (all of them), `max_days` and `requested_days`.
Explorer does not run them itself: the day caps are what bound one call's S3
listing, header reads and whole-message downloads, and one call holds one
concurrency slot under one `EXPLORER_API_MAX_SECONDS` deadline, so splitting
inside a call would spend several calls' budget as one. A report over a long
range is better pulled from the vendor's reporting API than from email.

## Link cache

Report links are presigned or one-shot and die about 48 hours after the mail
arrives. The production-support link archiver (inside the
`ses-email-date-partitioner` Lambda; `ElcanoTek/production-support`
`ses-s3/lambdas/ses_email_link_archiver.py`) downloads every download-likely
link minutes after delivery and keeps it under `EMAIL_S3_ARCHIVE_PREFIX`
(default `emails/attachments/`):

```
emails/attachments/by-url/<sha256(url)>/<filename>      cached payloads, kept forever
emails/attachments/manifests/YYYY/MM/DD/<id>.json       per-email outcomes
```

`url` is the link exactly as extracted from the body: the outer wrapper URL,
cleaned, with `&amp;` left escaped. Explorer extracts links the same way
(every `text/plain` part's URLs, then every `text/html` part's anchors, then
URLs written as text in the HTML a reader sees: outside tags, comments and
hidden content (`<head>`, `<style>`, `<script>`, `<template>`, SVG, MathML), not
seen before as written or entity-decoded), so
the `url` `get_email` reports hashes to the cached copy. `get_download_link`
resolves a `url` in this order:

1. the email's manifest entry with `status` `archived` or
   `already_archived` and its `archive_key`;
2. otherwise `by-url/<sha256(url)>/` directly (the hash contract);
3. otherwise the live link, entity-decoded (`source: live`), with
   `link_expires_at` when its signature names an expiry. A live link whose
   signature has already expired is not returned: the call fails with HTTP
   `410` and `code: link_expired_not_archived` (with `expired_at`), saying
   the file cannot be downloaded from the email and to get the data from the
   vendor's reporting API, a UI export or a history file in the workspace,
   not to retry. The expiry is read from the link itself: S3 SigV4
   (`X-Amz-Date` + `X-Amz-Expires`), GCS V4 (`X-Goog-Date` +
   `X-Goog-Expires`), GCS V2 / S3 SigV2 / CloudFront (`Expires` with `Signature` and
   `GoogleAccessId`, `AWSAccessKeyId` or `Key-Pair-Id`), Azure SAS (`se` with `sig` and
   `sv`), also inside a known redirect wrapper. A link without a readable
   expiry is returned as before and may still have expired.

A `url` that is not one of the email's links is a `not_found`. So is a
`filename` that is neither an attachment nor a download link's name; its
message and `available_filenames` list the names the email does have. These objects
sit inside the read-only runtime user's `emails/*` scope, so Explorer needs no
extra AWS permission to read them.

### Download links

`get_download_link` returns `download_url` =
`<EXPLORER_PUBLIC_URL>/api/v1/download?ticket=…`, valid for 15 minutes. Fetch
it with Fleet's `download_url` tool; it needs no bearer token (the ticket is
the credential), so the file never passes through the model. A ticket names
one file, is HMAC-signed with a per-host key kept in the token database, and
stops working when it expires or the token that minted it is revoked or
loses `email:read`. Files are always served as `application/octet-stream`,
`Content-Disposition: attachment`, with a sandbox CSP. Cached payloads (up to
450 MB) are streamed from S3, never buffered.

## REST

`POST /api/v1/<tool>` with a JSON object of the tool's arguments, for example:

```sh
curl -sS https://explorer.example/api/v1/find_latest_report \
  -H "Authorization: Bearer $EXPLORER_API_TOKEN" \
  -d '{"sender_contains": "vendor.example", "lookback_days": 7}'
```

The response is the tool's body with `"ok": true`, or the error body with its
HTTP status. `GET /api/v1/` lists the operations the token may call.

## Failure behaviour

A search either completes or fails; it never reports an empty success for an
archive it could not read.

| Code | HTTP | Meaning |
|---|---|---|
| `invalid_argument`, `bounded_date_window_required`, `filter_not_meaningful`, `date_window_too_wide` | 400 | Fix the arguments; `search_warnings` explains (`date_window_too_wide` lists the `sub_ranges` to run). |
| `link_expired_not_archived` | 410 | `get_download_link`: the link expired (`expired_at`) and the archive has no copy. Not retryable; get the data from the vendor another way. |
| `unauthorized` / `forbidden` | 401 / 403 | Token missing, revoked or lacking the scope. |
| `archive_unavailable` | 502 | An S3 call failed (the S3 error code is named, e.g. `AccessDenied`). Retryable. Not "no email". |
| `timeout` | 504 | The call ran past `EXPLORER_API_MAX_SECONDS` (default 240) and was stopped. Narrow the query and retry. |
| `not_configured` | 503 | `EMAIL_S3_BUCKET` is unset. |
| `internal_error` | 500 | Logged on the host; no detail is returned. |

A day that fails during `find_latest_report` fails the whole call, with
`failed_day`, `days_searched` and the emails collected from the newer days
before it, so an older report never passes for the latest.

Only a message that cannot be read as mail is skipped and counted in
`search_stats.parse_errors`: an empty object (S3 `InvalidRange`, such as SES's
setup notification) or one over Explorer's download cap. Objects under
`EMAIL_S3_ARCHIVE_PREFIX` (the link-archive lambda's payloads and manifests)
are never returned as mail.

## Outbox

Fleet's outbound sender (example-config `mcp/outbox.py`) copies every email it
sends to `EMAIL_S3_OUTBOX_PREFIX` (default `outbox/`) as
`<prefix>YYYY/MM/DD/<ses-message-id>.eml` plus a `.json` record beside it
(recipients including Bcc, subject, attachments, `sent_by`, `task_id`).
`search_outbox` and the web UI's Outbox page read the records. The web UI
gives the Outbox the inbox's three modes behind an Inbox | Outbox switch:
View (one day), Search (recipient, subject, sent by) and Fuzzy Search
(keywords over subject, recipients and, when Body is checked, the message
text; a message is read only when its record alone cannot decide the match).
A sent message opens with `get_email` (or `/email`) by its `.eml` key, and a
`.json` key is never served as mail. A record is used only when its `eml_key` is the
`.eml` beside it.

The prefix sits beside the inbox prefix, never under it, so inbox search never
lists sent mail; Explorer refuses to start when the two overlap. There is no
sender-authentication check on the Outbox: only the sender's IAM user can
write there, so the prefix is the proof of origin. Explorer's IAM user needs
`s3:ListBucket` on `outbox/` and `s3:GetObject` on `outbox/*`
(production-support's explorer policy template grants both). Set
`EMAIL_S3_OUTBOX_PREFIX=""` to turn the Outbox off.

## What this does not do

- No live link fetching: Explorer never requests a URL from an email. An
  uncached link is handed back for Fleet's `download_url` to fetch.
- No sending. Outbound mail stays with the bundles' `ses_sender`, so Explorer's
  AWS credentials stay read-only on the archive prefix.
- No token administration over the network: tokens are minted and revoked
  only on the host.
