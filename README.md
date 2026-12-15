# Explorer

Explorer is a self-hosted web UI for searching an email archive stored in
Amazon S3 — the raw MIME objects that Amazon SES writes when you point a
receipt rule at an S3 bucket. If you archive mail to S3 and have no good way
to look through it, Explorer gives you date-scoped search, message rendering,
and attachment download over the archive you already own.

![Explorer's targeted search view: a single date range, sender/recipient/subject filters, and a result list of eight messages showing sender, subject and received time.](docs/images/explorer-search-results.png)

> **This tool reads a private email archive.** Anything Explorer can reach, a
> visitor who reaches Explorer can read. Run it behind authentication (it
> refuses every request until sign-in is configured), keep it off the public
> internet unless it is TLS-terminated and gated, and give it AWS credentials
> scoped to **read-only on one bucket prefix** — never a general-purpose key.
> See [Security posture](#security-posture).

## Features

- **Three search modes.** *View* browses a single day with cursor
  pagination; *Search* filters on sender, recipient and subject; *Fuzzy*
  scores loose keyword matches across subject, sender and — optionally —
  message bodies, with match-any or match-all semantics.
- **Multiple date windows per query.** Add several `from`/`to` ranges in one
  search instead of running the same query three times.
- **Date-partitioned S3 scanning.** Searches read only the day prefixes they
  need. See [How it works](#how-it-works).
- **Cheap header reads.** Result rows come from a ranged `GET` over the first
  64 KB of each object, so listing a day never downloads whole messages.
- **Safe HTML rendering.** Message bodies are sanitized against an explicit
  allow-list and linkified by Explorer's own `internal/htmlsafe`;
  `<script>`/`<style>` blocks and event handlers are stripped, `data:` links
  are dropped while inline `data:` images survive, and `cid:` references are
  rewritten to Explorer's own attachment endpoint.
- **No remote images.** An image in a message that points at another server
  (a tracking pixel, a hosted logo) is not loaded: opening an archived
  message never tells its sender that it was read. The image's alt text is
  shown in its place; images attached to the message itself still render.
- **Attachment download**, including inline images referenced by
  `Content-ID` or `Content-Location`.
- **Cancellable background searches.** Long scans run in the background with
  a live elapsed counter, a Cancel button, and a server-side timeout; header
  reads within a scan run concurrently, and Cancel stops in-flight S3 calls.
- **Prefix confinement.** Every S3 key Explorer touches must sit under the
  configured prefix; anything else is a 404 regardless of what the URL asks
  for.
- **An MCP server and REST API for agents.** `POST /mcp` (and `/api/v1/`)
  gives Fleet's agents the archive with scoped bearer tokens
  (`explorer token create`): search (`search_emails`, `search_emails_fuzzy`,
  `find_latest_report`, authenticated senders only), read (`get_email`) and
  download (`get_download_link`: attachments, and the link payloads the
  link archiver caches in S3 before the original links expire). See
  [docs/API.md](docs/API.md).
- **Deployment-selected authentication.** Keep Elcano's existing
  Ed25519-signed magic-link cookie, or use the new central auth service with a
  per-Explorer email access list and app-scoped revocable sessions.

## How it works

SES's S3 action writes one object per message. Explorer assumes those objects
are laid out by date, which is what makes search over a large archive
affordable:

```
s3://my-email-archive/emails/2026/08/27/<message-id>
                      └───────┘ └──────┘
                       prefix    day partition
```

A naive implementation would `ListObjectsV2` the whole `emails/` prefix and
filter client-side. On an archive with hundreds of thousands of messages
that is thousands of LIST pages, on every single search, to answer a question
about one week.

Instead, Explorer expands the requested date ranges into **one prefix per
day** using `EMAIL_S3_DATE_PREFIX_FORMAT` and lists only those
(`internal/archive`, `BuildSearchPrefixes`). A seven-day search issues seven
narrow LISTs whose combined result set is already close to the answer. Cost
and latency then scale with the *window you asked for*, not with the size of
the archive — which is the difference between a search that returns in a
second and one that grinds for minutes and bills you for it.

Two guardrails come with that design:

- Spans wider than `EMAIL_S3_MAX_DATE_PREFIX_DAYS` (default 62) fall back to
  listing the root prefix, because at some width many narrow LISTs stop
  beating one broad one.
- A day partition is authoritative: a message filed under
  `emails/2024/03/10/` is found by a search for 2024-03-10 whatever its S3
  `LastModified` says, so mail that was migrated, restored or copied into the
  bucket later is found under the day it is filed. `LastModified` decides
  only where the key cannot: with no date format, on the root-prefix
  fallback above, and for a format that does not name one calendar day:
  a coarser one (`%Y/%m/`) or one that repeats (`%j/`, `%m/%d/`). A
  format names a day when it has `%Y` and either `%j` or a month and a day.
- The time on a result row is the mail's, not the copy's. Under a day
  partition a row shows and sorts by the message's `Date` header when it
  parses and falls within one day of the partition day; otherwise it shows
  the partition day alone, with no time. `LastModified` is shown only where
  it also decides membership (the cases above), since nothing else dates the
  object there. Details are in
  [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md#search-returns-zero-results-but-the-archive-is-not-empty).

Headers for each candidate are then read with a ranged `GET` of
`EMAIL_HEADER_FETCH_BYTES` bytes (default 64 KB) — enough for the header
block, far less than a full message with attachments. Only opening a message,
or a fuzzy search that includes bodies, downloads whole objects; body search
is therefore capped separately by `EMAIL_S3_MAX_BODY_SEARCH_DAYS`.

If your archive is *not* date-partitioned, set
`EMAIL_S3_DATE_PREFIX_FORMAT=""` and Explorer will list the whole prefix
each time. It works; it is just slower and costs more.

## Quick start

Requires Go (any release new enough to download the toolchain `go.mod`
names: Go 1.21+ with `GOTOOLCHAIN=auto`) and read access to an S3 bucket
holding SES-delivered messages.

```bash
git clone https://github.com/ElcanoTek/explorer.git
cd explorer
make build            # ./explorer

cp .env.example .env
$EDITOR .env          # bucket, prefix, AWS credentials, authentication mode

./explorer serve --check-config   # says what is missing, without starting
./explorer serve                  # listens on 127.0.0.1:8080
```

Then open <http://127.0.0.1:8080>. `explorer serve` **refuses to start** on
an incomplete or unsafe configuration (no bucket, a placeholder session
secret, no signing key, non-`Secure` cookies; see
[Startup validation](docs/DEPLOYMENT.md#startup-validation)). For local
development only, set `EXPLORER_DEV_MODE=1` to relax those checks, and
`EXPLORER_UI_COOKIE_SECURE=0` for plain HTTP. Elcano mode redirects to its existing
magic-link service. Central mode requires its configured public HTTPS origin
because its app-scoped cookie is always `Secure`. See
[Authentication](#authentication).

Run the tests with `go test -race ./...` and the linter with
`golangci-lint run`. Neither needs AWS: the S3 layer is tested against an
in-memory fake.

## Configuration

Configuration is environment variables, read at import time by
`internal/config`, which loads two optional dotenv files from the
application directory (`EXPLORER_APP_DIR`, default the working directory;
`/opt/explorer` on an installed box). Precedence, highest first:

1. `.env` — per-host values; overrides everything.
2. Whatever is already in the process environment (e.g. a systemd
   `Environment=` line, or an exported shell variable).
3. `.env.shared` — fleet-wide values; fills in only what is still unset.

Neither dotenv file is committed. `.env.example` is the annotated template:
`cp .env.example .env` and edit.

| Variable | Required | Default | Purpose |
|---|---|---|---|
| `EMAIL_S3_BUCKET` | **yes** | *(empty)* | Bucket holding the SES-written MIME objects. Startup refuses an empty or example value. |
| `EMAIL_S3_PREFIX` | no | `emails/` | Key prefix for the archive. Doubles as a hard boundary: keys outside it are refused. A missing trailing `/` is added (`clientA` means `clientA/`, never `clientA_other/`). Startup refuses an empty one unless `EMAIL_S3_ALLOW_WHOLE_BUCKET=1`. |
| `EMAIL_S3_ALLOW_WHOLE_BUCKET` | no | `0` | Says the archive really is the whole bucket, so an empty prefix is intended. |
| `EXPLORER_DEV_MODE` | no | `0` | **Development only.** Relaxes the startup checks a deployment must pass. Never set on a host that serves real mail; `explorer doctor` fails while it is on. |
| `EMAIL_S3_DATE_PREFIX_FORMAT` | no | `emails/%Y/%m/%d/` | `strftime` pattern for one day's partition. Empty string disables per-day scanning. |
| `EMAIL_S3_MAX_DATE_PREFIX_DAYS` | no | `62` | Widest span that still gets per-day prefixes; wider spans list the root prefix. |
| `EMAIL_S3_MAX_BODY_SEARCH_DAYS` | no | `14` | Cap on a body-inclusive fuzzy search, which downloads whole objects. |
| `EMAIL_HEADER_FETCH_BYTES` | no | `65536` | Bytes fetched per object by the ranged header `GET`. |
| `EMAIL_S3_FORCE_PATH_STYLE` | no | `0` | Path-style bucket addressing, for S3-compatible stores (MinIO, LocalStack) reached through `AWS_ENDPOINT_URL_S3`. |
| `EMAIL_SEARCH_JOB_MAX_SECONDS` | no | `120` | Server-side cancellation for a runaway search job. |
| `EXPLORER_MAX_CONCURRENT_SEARCHES` | no | `8` | Searches running at once, UI and API together; the next one gets `429`. See [Resource limits](docs/DEPLOYMENT.md#resource-limits). |
| `EXPLORER_MAX_SEARCHES_PER_USER` | no | `2` | Background searches one signed-in person may have running. |
| `EXPLORER_MAX_API_SEARCHES_PER_TOKEN` | no | `4` | Searches one API token may have running. |
| `EMAIL_MAX_MESSAGE_BYTES` | no | `134217728` | Largest stored message Explorer downloads whole; larger ones get `413`. |
| `EMAIL_MAX_ATTACHMENT_BYTES` | no | `104857600` | Largest attachment Explorer serves; larger ones get `413`. |
| `EMAIL_SENDER_AUTH` | no | `required` | API/MCP searches only: return only mail whose sender the receiver authenticated (`off`: forgeable header match). See [docs/API.md](docs/API.md). |
| `EMAIL_AUTHSERV_ID` | no | `amazonses.com` | The receiver's authserv-id in `Authentication-Results`. |
| `EMAIL_S3_ARCHIVE_PREFIX` | no | `emails/attachments/` | The link-archive lambda's prefix; never listed or opened as mail, by the web UI or the API. A missing trailing `/` is added. |
| `EXPLORER_API_TOKEN_DB` | no | `/var/lib/explorer/api_tokens.db` | API token database (`explorer token`). |
| `EXPLORER_API_MAX_SECONDS` | no | `240` | Bound on one API/MCP call. |
| `AWS_REGION` | no | `us-east-2` | Region of the archive bucket. |
| `AWS_ACCESS_KEY_ID` | no | *(empty)* | Read-only key. Leave blank to use the ambient AWS credential chain (instance role, `~/.aws`, `AWS_PROFILE`). |
| `AWS_SECRET_ACCESS_KEY` | no | *(empty)* | Secret for the above. |
| `EXPLORER_AUTH_MODE` | no | `elcano` | Authentication provider: `elcano` or `central`. The default preserves existing deployments. |
| `AUTH_SIGNING_PUBKEY` | yes | *(empty)* | Base64 Ed25519 **public** key of the auth service. Elcano mode: unset ⇒ every request redirects to sign-in. Central mode: verifies back-channel logout tokens; startup refuses without it. |
| `AUTH_LOGIN_URL` | no | `https://auth.elcanotek.com` | Where unauthenticated browsers are sent. Set this. |
| `AUTH_COOKIE_NAME` | no | `elcano_auth` | Name of the session cookie to verify. |
| `AUTH_ISSUER_URL` | central mode | *(empty)* | HTTPS origin of the client's central auth service. |
| `EXPLORER_PUBLIC_URL` | central mode | *(empty)* | Explorer's HTTPS origin; its registered callback is `<origin>/auth/callback`. |
| `AUTH_CLIENT_ID` | central mode | `explorer` | Client ID registered at the auth service. |
| `AUTH_CLIENT_SECRET` | central mode | *(empty)* | Per-deployment client secret, at least 32 bytes. |
| `EXPLORER_ACCESS_DB` | central mode | `/var/lib/explorer/access.db` | Deployment-local email access list and app sessions; contains no passwords. |
| `EXPLORER_AUTH_COOKIE_SECURE` | central mode | `1` | Requires the app-scoped cookie to travel over HTTPS. Keep enabled in production. |
| `EXPLORER_UI_COOKIE_SECURE` | no | `1` | Requires the search/CSRF cookie to travel over HTTPS. Keep enabled in production. |
| `EXPLORER_SESSION_IDLE_SECONDS` | no | `43200` | Central-mode Explorer session idle lifetime (12 hours). |
| `EXPLORER_SESSION_ABSOLUTE_SECONDS` | no | `86400` | Central-mode Explorer session absolute lifetime (24 hours). |
| `EXPLORER_LISTEN_ADDR` | no | `127.0.0.1:8080` | Address `explorer serve` listens on. Keep it on loopback behind the proxy. |
| `EXPLORER_SESSION_SECRET` | **yes** | a dev placeholder, refused at startup | Signs central login state and the cookie scoping search jobs to one browser. Generate with `openssl rand -hex 32`. |

### Authentication

Set `EXPLORER_AUTH_MODE` to exactly one provider per deployment.

#### External magic-link mode

`EXPLORER_AUTH_MODE=elcano` preserves the existing behavior. Explorer verifies
a cookie minted by a separate magic-link auth service using that service's
Ed25519 **public** key:

```
base64url(payload_json) + "." + base64url(ed25519_signature)
payload = {"email": "...", "tenant": "...", "iat": ..., "exp": ...}
```

The signature covers the base64url body *string*. Any failure — no key
configured, malformed token, bad signature, expired, missing email — is
treated identically as "logged out", and the browser is redirected to
`AUTH_LOGIN_URL/?return_to=<this url>`. Because Explorer only ever holds the
public half, a compromise of an Explorer host cannot mint sessions.

Explorer ships pointed at ElcanoTek's auth service, but the format is
deliberately small: anything that mints a cookie of that shape works. If you
would rather front Explorer with your own SSO, terminate it at your reverse
proxy and keep Explorer on loopback. The verifier lives in `internal/auth`
with its tests beside it.

#### Central auth mode

`EXPLORER_AUTH_MODE=central` removes passwords from Explorer. An anonymous
browser starts an authorization-code flow at `AUTH_ISSUER_URL`; the request is
bound with state, nonce, and PKCE. Explorer exchanges the short-lived,
single-use code over a TLS backchannel authenticated with its client secret,
and takes the account ID and email only from the EdDSA-signed `id_token` in
the response, verified with Auth's signing keys (exact issuer and audience,
live expiry, matching nonce). The auth service never sends its password or
central session cookie.

Explorer then applies a deployment-local, default-deny email access list. An
operator controls it without creating another credential:

```bash
sudo explorer access grant user@example.com
sudo explorer access list
sudo explorer access revoke user@example.com
```

Allowed users receive a random 256-bit, app-only session. Only its SHA-256
hash is stored in `/var/lib/explorer/access.db`; the host-only
`__Host-explorer_session` cookie is `Secure`, `HttpOnly`, `SameSite=Lax`, and
scoped to `/`. Sessions expire after 12 hours idle or 24 hours total; the
idle clock is refreshed at most once a minute (the Elcano convention for
service sessions), so a session can end up to a minute early but never late.
Expiry costs the user only a redirect: while their central Auth session (30
days) is live, the handoff signs them back in without a prompt. The short
app limit bounds a stolen cookie and re-checks the account with Auth daily.
Revoking an email immediately invalidates all of that email's Explorer
sessions. Logout is CSRF-protected and revokes only the current Explorer
session. In central mode, Auth application grants and revokes automatically
maintain the same local allow-list through signed, versioned desired-state
events. The signed back-channel endpoint also revokes every local session for
the affected central subject after account disablement, password replacement,
or explicit sign-out-everywhere. Events have durable retry and replay/version
protection, so temporary Explorer outages do not lose access changes or
revocations.

The auth service must register the exact client ID, secret, callback URL, and
`https://<explorer-host>/auth/backchannel-logout` endpoint.
The expected `/authorize` and `/token` contract is documented in
[docs/DEPLOYMENT.md](docs/DEPLOYMENT.md#central-auth-service-contract).

### AWS IAM permissions

Explorer only ever lists and reads. The minimum policy, derived from the two
API calls in `internal/archive` (`ListObjectsV2` and `GetObject`), scoped to a
single prefix:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ListArchivePrefix",
      "Effect": "Allow",
      "Action": "s3:ListBucket",
      "Resource": "arn:aws:s3:::my-email-archive",
      "Condition": {
        "StringLike": { "s3:prefix": ["emails/*"] }
      }
    },
    {
      "Sid": "ReadArchiveObjects",
      "Effect": "Allow",
      "Action": "s3:GetObject",
      "Resource": "arn:aws:s3:::my-email-archive/emails/*"
    }
  ]
}
```

Substitute your bucket and prefix. Grant nothing else: no `PutObject`, no
`DeleteObject`, no bucket-wide `s3:*`. If the archive bucket is encrypted
with a customer-managed KMS key, add `kms:Decrypt` on that key.

## Deployment

[**docs/DEPLOYMENT.md**](docs/DEPLOYMENT.md) is the authoritative guide:
provisioning on Fedora/RHEL, the `explorer` service user and directory
layout, systemd units, the operator CLI, TLS via Caddy, the
attachment-cleanup timer, updates and rollback, health checks, and
troubleshooting.

The short version — one line on a Fedora/RHEL 9+ host with `sudo`:

```bash
curl -fsSL https://raw.githubusercontent.com/ElcanoTek/explorer/main/install.sh | sudo bash
```

The installer clones this repository into `/opt/explorer-src` and runs
`scripts/bootstrap.sh`, which downloads and verifies the latest keyless
Sigstore-signed `explorer` release binary (or compiles from source when
`--from-source` / `EXPLORER_FROM_SOURCE=1` is passed) and hands over to
`explorer bootstrap`: it installs the dependencies, writes
`/opt/explorer/.env`, installs the binary, the systemd unit and the `explorer`
operator CLI, and optionally sets up Caddy with automatic TLS. It asks for the
authentication mode, the auth service's public key, and an optional S3 bucket;
have those ready.

Equivalent manual steps, if you'd rather clone yourself:

```bash
sudo git clone https://github.com/ElcanoTek/explorer.git /opt/explorer-src
sudo bash /opt/explorer-src/scripts/bootstrap.sh
```

Then manage the install with:

```bash
explorer doctor    # read-only diagnostics: config, service, readiness, TLS, disk
explorer update    # verify + install the latest signed release + restart (rolled back on failure)
```

## Security posture

- **Explorer is a window into private correspondence.** Treat its URL as
  sensitive as the mailbox itself.
- **Deny-by-default route gate.** Only health/static content and the central
  login/callback/signed-out routes are public. Every data route passes through
  the global authentication middleware, except `/mcp` and `/api/v1/`, which
  accept only scoped bearer tokens (never the browser cookie) and check one
  on every request.
- **Least-privilege AWS credentials.** Use the read-only policy above, on one
  prefix. An instance role beats a long-lived key.
- **Prefix confinement.** `isAllowedS3Key` (`internal/web`) rejects keys
  outside `EMAIL_S3_PREFIX`, keys under `EMAIL_S3_ARCHIVE_PREFIX`, keys with
  control characters, and absurdly long keys — so the `s3_key` query parameter cannot be walked around the bucket.
- **Sanitized bodies.** HTML mail is cleaned before rendering, and Explorer
  sets `X-Content-Type-Options`, `X-Frame-Options: DENY` and a
  `strict-origin-when-cross-origin` referrer policy.
- **Nothing is cached, and errors stay generic.** Every response except a
  static file is sent `Cache-Control: no-store`, so pages, redirects and
  downloads (and the search terms and S3 keys in their URLs) are not kept by
  a browser or proxy. When S3 fails, the page says the archive could not be
  read; the SDK's detail (bucket, key, request id) goes to the service log.
- **Attachments never touch disk.** A download is extracted from the message
  in memory and streamed to the browser, served sandboxed with active content
  types downgraded to `application/octet-stream`.
- **Loopback plus a proxy.** Bind `127.0.0.1` and terminate TLS in front. In
  Elcano mode, use a hostname within the external cookie's configured domain.
  Central mode uses a host-only app cookie and does not share it with other apps.
- **Never commit a dotenv file.** All `.env*` variants except `.env.example`
  are gitignored. Report vulnerabilities per [SECURITY.md](SECURITY.md).

## Contributing

Bug reports and patches are welcome — see
[CONTRIBUTING.md](CONTRIBUTING.md) for setup, tests, lint and the PR
convention, and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). Contributions are
accepted under the same BSL 1.1 terms as the project.

## License

Explorer is **source-available**, not open source, under the
[Business Source License 1.1](LICENSE).

- **Non-production use only.** The Additional Use Grant is **None**: you may
  read, modify, build on and redistribute Explorer, and run it for
  development, testing and evaluation — but not in production.
- **Each version becomes MIT two years after it is published.** The clock is
  per version, so the copy in your hands converts two years after the author
  date of the commit that produced it. Every new commit starts a fresh clock
  for the version it produces; a copy already published keeps the Change Date
  it was published with. To see the effective date for your checkout:

  ```bash
  ./scripts/bsl-change-date.sh
  ```

- **Plain-English explanation:** [docs/LICENSING.md](docs/LICENSING.md).
- **Production or commercial use:** email
  [licensing@elcanotek.com](mailto:licensing@elcanotek.com).

Copyright (c) 2026 ElcanoTek, Inc. Third-party components bundled in this
repository are listed in [NOTICE](NOTICE).
