# Deploying Explorer

The authoritative deployment guide. Every path and command below is taken
from the code and unit files in this repository (`install.sh`,
`internal/ops`, `deploy/`) —
if you change those, change this document too.

Explorer is one Go binary, `/opt/explorer/bin/explorer`, run as a single
process. The email archive remains in S3. Elcano deployments keep only
in-memory caches (attachments are streamed from memory and never written to
disk); central-auth deployments additionally keep a small SQLite
access/session database under `/var/lib/explorer`. There is no queue or cache
server.

**A box is binary-only.** It holds the signed release binary, its
configuration and state, and the systemd and Caddy files that binary carries
inside it. There is no source checkout, and no Git, Go or Node is needed:
releases are built and signed by CI (`.github/workflows/release.yml`), and
nothing is ever built on the box.

- [Prerequisites](#prerequisites)
- [Install](#install)
- [Service user and directory layout](#service-user-and-directory-layout)
- [Environment variables](#environment-variables)
- [Explorer access database and backups](#explorer-access-database-and-backups)
- [AWS IAM policy](#aws-iam-policy)
- [Attachments](#attachments)
- [TLS and the reverse proxy](#tls-and-the-reverse-proxy)
- [Managing the service](#managing-the-service)
- [Updating and rolling back](#updating-and-rolling-back)
- [Health checks](#health-checks)
- [Troubleshooting](#troubleshooting)
- [Upgrading from the Python release](#upgrading-from-the-python-release)
- [Manual install](#manual-install-without-installsh)

## Prerequisites

**Supported OS.** The installer installs packages with `dnf` and is
written for **Fedora 39+, RHEL 9+, AlmaLinux/Rocky 9+**. It also assumes
`systemd`, and handles SELinux (it stages releases next to `/opt/explorer`
rather than in `/tmp`, and runs `restorecon` after swapping files in). It
will not run on Debian/Ubuntu without translating the package step; see
[Manual install](#manual-install-without-installsh).

**Packages** (installed for you): `ca-certificates`, and `curl` when it is
missing. Signatures are checked with the `cosign` build whose digest is pinned
in `cosign.lock`; it is downloaded to `/var/cache/explorer-build/cosign`.

**Outbound HTTPS** to `api.github.com`, `github.com` and its download hosts,
and Sigstore's trust root (`tuf-repo-cdn.sigstore.dev`). The repository is
public, so no GitHub token or SSH key is needed. If the box shares an address
that uses up GitHub's anonymous API limit, set `GITHUB_TOKEN` (or `GH_TOKEN`)
in a root shell; it is sent only to `api.github.com`.

**You also need:**

- Root (the installer creates a system user and writes to `/etc/systemd/system`).
- An S3 bucket holding SES-delivered MIME objects, and read-only credentials
  for it — see [AWS IAM policy](#aws-iam-policy).
- An authentication choice: Elcano's base64 Ed25519 magic-link public key, or
  a registered client ID/secret from the new central auth service.
- For automatic TLS: a public DNS `A` record pointing at the box, and
  inbound 80/443.

## Install

```bash
curl -fsSL https://raw.githubusercontent.com/ElcanoTek/explorer/main/install.sh | sudo bash
```

Add `-s -- --tag vYYYY.MM.DD.N` after `bash` to install a specific release
(one published since boxes became binary-only; an older binary expects a
checkout). The script verifies the release and runs its `explorer bootstrap`;
once installed, `sudo explorer bootstrap` does the same.

Bootstrap is interactive and **safe to re-run** — it re-reads the
existing `/opt/explorer/.env` and only prompts for values that are still
missing. On a re-run it updates only the settings it manages, in place
(`internal/dotenv`, the same parser the service uses), and keeps every
other line exactly as it was: AWS keys added with `explorer env edit`, tuning
knobs, custom keys and the `explorer provision` block. In order it:

1. Installs the dnf packages above. Then, when `cockpit-ws` is installed, it
   removes Cockpit with `dnf -y remove 'cockpit*'`: the Vultr Fedora image
   ships Cockpit's root-capable web login on :9090, and Explorer hosts are
   administered over ssh only. `EXPLORER_KEEP_COCKPIT=1` keeps it; a failed
   removal only warns.
   It also makes SSH key-only: Vultr's cloud-init writes
   `/etc/ssh/sshd_config.d/50-cloud-init.conf` with `PasswordAuthentication
   yes`, so bootstrap installs `/etc/ssh/sshd_config.d/01-no-password-login.conf`
   (`PasswordAuthentication no`, `KbdInteractiveAuthentication no`,
   `PermitRootLogin prohibit-password`; it sorts first and sshd keeps the first
   value it reads), checks it with `sshd -t` and reloads sshd. It skips with a
   warning when no authorized key is installed for root or a `/home` user (so
   nobody is locked out), removes the file again if `sshd -t` rejects it, and
   warns when an earlier directive in `sshd_config` still allows passwords.
   `EXPLORER_KEEP_SSH_PASSWORDS=1` skips the step; it never fails the install,
   and `explorer update` never touches sshd. `explorer doctor` warns (as root)
   when `sshd -T` still reports `passwordauthentication yes` or
   `permitrootlogin yes`.
2. Creates the `explorer` system user and `/opt/explorer`.
3. Downloads the latest signed release (or `--tag`) and verifies it:
   `SHA256SUMS` + `.sigstore.json` and `explorer-linux-<arch>` +
   `.sigstore.json` against the identity
   `.github/workflows/release.yml@refs/heads/main` with the pinned `cosign`,
   and `release.json` for the tag, the commit and this architecture's SHA-256.
   A re-run refuses a "latest" older than the installed release.
4. Installs the binary as `/opt/explorer/bin/explorer`, with its commit in
   `/opt/explorer/.explorer-revision` and its tag, commit and SHA-256 in
   `/opt/explorer/.explorer-release`. Anything else in `/opt/explorer`
   that is not the env files (a Python-era install's source copy and
   `.venv`, an env backup, your own files, other files in `bin/`) is moved
   to `/opt/explorer-preserved/<time>/`, never deleted. Remove that folder
   yourself once you have looked at it.
5. Prompts for an authentication mode and its required values, a TLS hostname,
   `EMAIL_S3_BUCKET`, and `AWS_REGION`; generates
   `EXPLORER_SESSION_SECRET`; writes `/opt/explorer/.env` mode `0600`, owned
   by `explorer`.
6. Installs the systemd unit, the tmpfiles rule and `/usr/local/bin/explorer`
   (a copy of the binary), all from the files compiled into it.
7. Enables and starts `explorer.service`, then health checks
   `http://127.0.0.1:8080/health`.
8. Optionally installs Caddy with Let's Encrypt or `tls internal`.
9. Installs `deploy/motd` to `/etc/motd`.

Given a public hostname, bootstrap also names the box after it, so prompts stop
reading `root@vultr`. It renames only when the current static hostname is an
unset cloud-image default (`vultr.guest`, `localhost`, `localhost.localdomain`);
any other name, short ones included, is left alone and bootstrap prints the
`hostnamectl set-hostname <fqdn>` to run. `EXPLORER_SET_HOSTNAME=1` forces the
rename, `EXPLORER_SET_HOSTNAME=0` skips the step. A rename runs `hostnamectl
set-hostname`, writes `/etc/cloud/cloud.cfg.d/99-preserve-hostname.cfg`
(`preserve_hostname: true`, `manage_etc_hosts: false`) when `/etc/cloud`
exists, and replaces the old hostname on the `127.0.0.1`/`::1` lines in `/etc/hosts`
with `<fqdn> <short>`, keeping every other alias on the line (localhost names
are never replaced). When no line names the FQDN, it appends both loopback lines. It is idempotent, never
fails the install, and `explorer update` never renames a box
(`internal/ops/hostsetup.go`).

**AWS keys are deliberately not prompted for.** Bootstrap leaves
`AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` commented out in the generated
`.env`. Add them with `sudo explorer env edit`, or skip them entirely and
attach an instance role — the AWS SDK falls back to the ambient credential
chain when both are blank.

### Scripted installs

Set `EXPLORER_BOOTSTRAP_NON_INTERACTIVE=1` plus the values you want; any
prompt with no value and no default aborts the run.

```bash
curl -fsSLO https://raw.githubusercontent.com/ElcanoTek/explorer/main/install.sh
sudo EXPLORER_BOOTSTRAP_NON_INTERACTIVE=1 \
     EXPLORER_AUTH_MODE='elcano' \
     AUTH_SIGNING_PUBKEY='...' \
     EMAIL_S3_BUCKET='my-email-archive' \
     AWS_REGION='us-east-1' \
     EXPLORER_BOOTSTRAP_HOSTNAME='explorer.example.com' \
     EXPLORER_BOOTSTRAP_SETUP_CADDY=Y \
     EXPLORER_BOOTSTRAP_USE_LETSENCRYPT=Y \
     EXPLORER_BOOTSTRAP_LE_EMAIL='ops@example.com' \
     bash install.sh
```

For a client deployment, use `EXPLORER_AUTH_MODE='central'` and also provide
`AUTH_ISSUER_URL`, `EXPLORER_PUBLIC_URL`, `AUTH_CLIENT_ID`, and the registered
`AUTH_CLIENT_SECRET`. sudo logs every `NAME=value` written on its command line, so
export `AUTH_CLIENT_SECRET` (and any other secret) in a root shell
(`sudo -i`) and run `bash install.sh` from there
rather than putting it in the `sudo` line above. After bootstrap, grant the first user access with
`sudo explorer access grant user@example.com`.

Leave `EXPLORER_BOOTSTRAP_HOSTNAME` empty to skip the proxy entirely and
front Explorer with your own.
Set `EXPLORER_SET_HOSTNAME=0` to keep bootstrap from renaming the box, or `1`
to rename it to `EXPLORER_BOOTSTRAP_HOSTNAME` whatever its current name.

### Optional: encrypted config bundles

`sudo explorer provision` decrypts
`/etc/elcano/explorer/clients/<name>.env.enc` (root-only; the format `openssl enc -aes-256-cbc -pbkdf2 -iter 600000` writes; Explorer
decrypts it natively) and merges the `KEY=VALUE` pairs into `/opt/explorer/.env`
inside a marked block, leaving everything outside that block untouched. It is
a convenience for pushing one shared config to several hosts and is entirely
optional — a hand-written `.env` is equally valid.

**No bundle ships in this repository**, by design: an encrypted blob of live
credentials in a public tree is a credential leak waiting for a passphrase
guess. Create your own from `provision/clients/_template.env`, keep it in
private infrastructure, and see `provision/README.md`. With no `*.env.enc`
present, bootstrap silently skips this step.

## Service user and directory layout

| Path | Owner | What it is |
|---|---|---|
| `/opt/explorer` | `root:root`, `0755` | Application directory. Holds only the binary, its two markers and the dotenv files. |
| `/opt/explorer/bin/explorer` | `root:root`, `0755` | The service binary. Templates, static assets, the systemd unit, the Caddy template and the motd are compiled into it. |
| `/opt/explorer/.explorer-revision` | `root:root`, `0644` | Commit the installed binary was built from; prevents a rolled-back install being mistaken for current. |
| `/opt/explorer/.explorer-release` | `root:root`, `0644` | The installed signed release: tag, commit and binary SHA-256. `explorer update` refuses to go below it, `explorer rebuild` reinstalls it, and `explorer doctor` checks the binary against it. |
| `/opt/explorer/.env` | `explorer:explorer`, `0600` | Configuration and secrets. Never overwritten by an update. |
| `/var/cache/explorer-build/cosign` | `root:root`, `0700` | The pinned `cosign`, and the verified bundles of the releases last installed here (`releases/<tag>`). |
| `/etc/elcano/explorer/clients` | `root:root`, `0700` | Optional encrypted config bundles for `explorer provision`. |
| `/var/lib/explorer/access.db` | `explorer:explorer`, `0600` | Central-mode email access list and app-scoped session hashes. Contains no passwords. |
| `/etc/systemd/system/explorer.service` | root | Unit, reinstalled on every update. |
| `/etc/tmpfiles.d/explorer.conf` | root | Creates `/var/lib/explorer` on boot. |
| `/usr/local/bin/explorer` | root, `0755` | Operator CLI: a copy of the same binary. |
| Caddy's imported snippet directory | root | Explorer site block, if Caddy was installed (for example, Fedora uses `/etc/caddy/Caddyfile.d/explorer.caddyfile`). |

The service runs as the unprivileged `explorer` user (`nologin` shell) under
a hardened unit (`deploy/systemd/explorer.service`): `NoNewPrivileges`, an
empty capability bounding set, `PrivateTmp`, `PrivateDevices`,
`ProtectSystem=strict`, `ProtectHome`, `ProtectKernel*`, `ProtectClock`,
`ProtectHostname`, `ProtectProc=invisible`, `RestrictNamespaces`,
`RestrictSUIDSGID`, `MemoryDenyWriteExecute`, `LockPersonality`,
`SystemCallArchitectures=native`, `UMask=027` and
`RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6`. The only writable path
is its `StateDirectory`, `/var/lib/explorer`: the process cannot write its
own binary, its configuration, or anywhere else on disk.

`explorer serve` binds **`127.0.0.1:8080`** (`EXPLORER_LISTEN_ADDR`). It
trusts `X-Forwarded-Proto` only from a loopback peer (the local proxy). It is
not reachable off-box without a reverse proxy, which is intentional; see
[TLS and the reverse proxy](#tls-and-the-reverse-proxy).

## Environment variables

Written to `/opt/explorer/.env` (mode `0600`). Edit with `sudo explorer env
edit`, then `sudo explorer restart` — values are read once at startup.
`sudo explorer env` prints the file with anything matching
`TOKEN|KEY|SECRET|PASSWORD` redacted.

`explorer serve` reads `/opt/explorer/.env.shared` first and then `.env` on
top of it, so a fleet-wide file plus per-host overrides works. Values already
in the process environment (a systemd `Environment=` line) beat `.env.shared`
but lose to `.env`. The merged values are exported to the process, so AWS SDK
settings such as `AWS_PROFILE` or `AWS_ENDPOINT_URL_S3` work from `.env` too.

### Startup validation

`explorer serve` checks its configuration before it opens a socket and
**refuses to start** (exit status 78) rather than run half-configured. The
journal gets one `configuration refused` line per problem. Each names the
setting and the rule and never the value, so no secret, key or credential is
logged. The unit has `RestartPreventExitStatus=78`: systemd does not
restart-loop a service whose configuration needs an operator.

```bash
sudo -u explorer /opt/explorer/bin/explorer serve --check-config   # the verdict, without starting
sudo explorer doctor                                               # the same problems, as `startup-config`
```

A deployment must pass all of these:

| Area | Rule |
|---|---|
| Auth mode | `EXPLORER_AUTH_MODE` is `elcano` or `central`. |
| Elcano mode | `AUTH_SIGNING_PUBKEY` (and any `AUTH_SIGNING_PREVIOUS_PUBKEYS`) is a base64 32-byte Ed25519 key; `AUTH_LOGIN_URL` is `https://`. |
| Central mode | Everything the central provider refuses when the service builds it, from the auth client's own validators: `AUTH_SIGNING_PUBKEY` is a base64 32-byte Ed25519 key; `AUTH_ISSUER_URL` and `EXPLORER_PUBLIC_URL` are HTTPS origins with no path, query or credentials; `AUTH_CLIENT_ID` is 1–128 characters without `:`; `AUTH_CLIENT_SECRET` is 32 bytes to 256 characters without `:`; `AUTH_HTTP_TIMEOUT_SECONDS` is a number above 0 and at most 60. Also: `EXPLORER_AUTH_COOKIE_SECURE` is on, and `EXPLORER_ACCESS_DB` is an absolute path whose directory is not a link and not writable by group or others, and whose file (once it exists) is not readable by others. These client rules apply in development mode too. |
| Session | `EXPLORER_SESSION_SECRET` is set, not a placeholder, at least 32 bytes and not a repeated pattern; `EXPLORER_UI_COOKIE_SECURE` is on; `AUTH_ALLOW_INSECURE_HTTP` is off. |
| S3 | `EMAIL_S3_BUCKET` is a real bucket name, not an example; `EMAIL_S3_PREFIX` is not empty and `EMAIL_S3_DATE_PREFIX_FORMAT` starts with a literal prefix (unless `EMAIL_S3_ALLOW_WHOLE_BUCKET=1`); `AWS_REGION` is a region name. |
| Credentials | Either both `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` (static keys) or neither (the AWS credential chain: instance role, `AWS_PROFILE`). One without the other is refused, as is a session token without the pair. |
| Token database | `EXPLORER_API_TOKEN_DB` passes the same location rules as the access database. |
| Numbers | Search days and body-search days 1–3660; header bytes 512–16 MiB; search job and API seconds 1–3600; session lifetimes 60 s–400 days with idle ≤ absolute. |

`EMAIL_S3_DATE_PREFIX_FORMAT` may still be empty (no per-day partitions);
the prefix then bounds the archive on its own.

**Before a restart.** `explorer update` (the new version judges the
configuration before the running one is stopped), `explorer restart`,
`explorer start` and `explorer provision` run the same check first. If the
configuration would be refused they print the problems and change nothing,
so the version that is running keeps serving. `explorer bootstrap` installs
and enables the service but does not start it while values left "to fill in
later" are missing.

**Development mode.** `EXPLORER_DEV_MODE=1` relaxes the deployment rules
(bucket, prefix, session secret, signing key, HTTPS and `Secure` cookies) so
`explorer serve` runs on a laptop with nothing configured. The auth-mode,
credential-pair and number rules still apply. The service logs a warning at
startup and `explorer doctor` fails `dev-mode` while it is on. Never set it
on a host that serves real mail.

### Authentication

| Variable | Required | Default | Purpose |
|---|---|---|---|
| `EXPLORER_AUTH_MODE` | no | `elcano` | Selects exactly one provider. `elcano` preserves Elcano's external magic-link cookie; `central` delegates login to the new auth service. Any other value fails startup. |
| `AUTH_SIGNING_PUBKEY` | yes | *(empty)* | Base64-encoded 32-byte Ed25519 **public** key of the auth service. Elcano mode verifies the session cookie's signature with it (a parse failure means "everyone is logged out"). Central mode verifies the sign-in `id_token` and signed back-channel tokens with it (plus keys Auth publishes at `/jwks.json`) and refuses to start without a valid key. Safe to store in plaintext config — a public key cannot mint sessions. |
| `AUTH_LOGIN_URL` | no | `https://auth.elcanotek.com` | Where unauthenticated browsers are redirected, as `<url>/?return_to=<escaped current url>`. Set it to your own auth service. Trailing slashes are stripped. |
| `AUTH_COOKIE_NAME` | no | `elcano_auth` | Cookie the auth service mints. Must match. |
| `AUTH_ISSUER_URL` | central mode | *(empty)* | HTTPS origin of the client's central auth service, without a path or query. |
| `EXPLORER_PUBLIC_URL` | central mode | *(empty)* | Explorer's public HTTPS origin. The callback is exactly `<origin>/auth/callback`. |
| `AUTH_CLIENT_ID` | central mode | `explorer` | Client identifier registered at the auth service. |
| `AUTH_CLIENT_SECRET` | central mode | *(empty)* | Unique per-deployment client secret, at least 32 bytes. |
| `AUTH_HTTP_TIMEOUT_SECONDS` | no | `10` | Backchannel code-exchange timeout; must be greater than 0 and no more than 60 seconds. |
| `AUTH_SIGNING_PREVIOUS_PUBKEYS` | no | *(empty)* | Comma-separated prior Ed25519 public keys. Rarely needed now: in central mode Explorer also reads Auth's published `/jwks.json` (cached 10 minutes, refreshed once when a token names an unknown key), so an Auth key rotation needs no env edit here. |
| `EXPLORER_ACCESS_DB` | central mode | `/var/lib/explorer/access.db` | SQLite email access list and Explorer session hashes. Keep it outside the application tree and mode `0600`. |
| `EXPLORER_AUTH_COOKIE_SECURE` | central mode | `1` | Controls `Secure` on `__Host-explorer_session`. Central mode refuses an insecure setting in production. |
| `EXPLORER_SESSION_IDLE_SECONDS` | no | `43200` | Explorer app-session idle lifetime. Activity refreshes this deadline but never extends the absolute deadline. |
| `EXPLORER_SESSION_ABSOLUTE_SECONDS` | no | `86400` | Explorer app-session absolute lifetime. |

Central mode owns no passwords. Auth is the normal source of application
membership: granting or revoking Explorer in Auth asynchronously updates this
local authorization list. The CLI remains available for recovery and manual
deployments:

```bash
sudo explorer access grant user@example.com
sudo explorer access list
sudo explorer access revoke user@example.com
```

Granting access creates no credential; the user signs in with the central auth
service. Revoking access immediately invalidates all Explorer sessions for
that email.

#### Central auth service contract

Explorer expects an OAuth-style authorization-code handoff with exact
redirect-URI matching, state, nonce, and S256 PKCE:

1. `GET <AUTH_ISSUER_URL>/authorize` receives `response_type=code`,
   `client_id`, `redirect_uri`, `scope=email`, `state`, `nonce`,
   `code_challenge`, and `code_challenge_method=S256`.
2. After central authentication, auth redirects to the registered Explorer
   callback with `code` and the unchanged `state`. The code must be random,
   single-use, short-lived, and bound to the client ID, exact callback,
   central account/session, nonce, and PKCE challenge.
3. Explorer sends `POST <AUTH_ISSUER_URL>/token` as
   `application/x-www-form-urlencoded` with `grant_type=authorization_code`,
   `code`, `client_id`, exact `redirect_uri`, and `code_verifier`. It
   authenticates with HTTP Basic using the client ID and secret.
4. A successful exchange returns JSON with an `id_token`: an EdDSA-signed
   JWT (`typ` `JWT`, a `kid` naming one of Auth's keys) whose claims carry
   `sub`, `email`, `nonce`, the exact issuer and audience, and a live
   `iat`/`exp`. Explorer takes identity only from that signed token, requires
   the nonce to match, then applies its local allowlist and issues an app
   session. A `400` means the code was rejected (the user retries); any other
   failure is reported as an outage. Errors must not return identity data.

Auth also delivers signed, durable application-access and back-channel logout
events to the same endpoint. Register this deployment's exact endpoint after
creating the application:

```bash
auth app set-backchannel explorer \
  https://explorer.example.com/auth/backchannel-logout
```

Explorer validates each token's Ed25519 signature, issuer, audience, event
type, subject, and replay/version data. A newer access grant enables the email;
a newer revoke disables it and ends its Explorer sessions. Per-subject versions
make delayed and replayed deliveries harmless, and Auth retains the latest
desired state until Explorer acknowledges it, so an outage converges after
recovery. Logout delivery remains idempotent and subject-scoped.
Account disablement, password replacement, and an explicit central
sign-out-everywhere take effect without waiting for Explorer's idle timeout.
Explorer's own logout is that sign-out-everywhere: it revokes the local
session, clears the cookie, and redirects to
`<AUTH_ISSUER_URL>/logout?client_id=<AUTH_CLIENT_ID>`, where Auth ends every
central session of the account and fans the logout out to every application.
The browser lands on Auth's login page.

#### Replacing the removed local-password mode

An existing `EXPLORER_AUTH_MODE=local` configuration now fails closed at
startup; it is never silently converted. Create the matching user in the
central auth service, register Explorer's client and exact callback, replace
the auth variables in `/opt/explorer/.env`, and grant the same email locally:

```bash
sudo explorer env edit
# EXPLORER_AUTH_MODE="central"
# AUTH_ISSUER_URL="https://auth.client.example"
# EXPLORER_PUBLIC_URL="https://explorer.client.example"
# AUTH_CLIENT_ID="explorer"
# AUTH_CLIENT_SECRET="<registered per-deployment secret>"
# EXPLORER_ACCESS_DB="/var/lib/explorer/access.db"
sudo explorer restart
sudo explorer access grant user@example.com
```

The old `/var/lib/explorer/auth.db` is not read or migrated because central
auth—not Explorer—now owns credentials. Keep that file only until the new flow
has been verified and your retention policy allows its secure disposal.

### AWS and S3

| Variable | Required | Default | Purpose |
|---|---|---|---|
| `EMAIL_S3_BUCKET` | **yes** | *(empty)* | Bucket holding SES-written MIME objects. Empty, an example value (such as `my-email-archive`) or not a bucket name ⇒ the service refuses to start. |
| `EMAIL_S3_PREFIX` | no | `emails/` | Archive prefix. Also a security boundary: `is_allowed_s3_key` refuses any key not under it (or under the literal head of the date format). A missing trailing slash is added, so the boundary always ends at a whole path segment (`clientA` never admits `clientA_other/`). Empty ⇒ the service refuses to start, because the boundary would be the whole bucket. |
| `EMAIL_S3_ALLOW_WHOLE_BUCKET` | no | `0` | Set to `1` only when the mail really is at the bucket root: it says an empty `EMAIL_S3_PREFIX` is intended. |
| `EMAIL_S3_DATE_PREFIX_FORMAT` | no | `emails/%Y/%m/%d/` | `strftime` pattern expanded to one prefix per day of the requested range. Must be a *key prefix* — normally starts with `EMAIL_S3_PREFIX` and ends with `/`. Empty string disables per-day scanning and lists the whole prefix on every search. |
| `EMAIL_S3_MAX_DATE_PREFIX_DAYS` | no | `62` | Widest span still expanded per day. Wider spans fall back to one LIST of the root prefix, and also cap what the UI accepts in one search. |
| `EMAIL_S3_MAX_BODY_SEARCH_DAYS` | no | `14` | Extra cap for a fuzzy search with **Body** ticked, which downloads whole objects instead of header ranges. |
| `EMAIL_HEADER_FETCH_BYTES` | no | `65536` | Bytes per ranged `GET` when reading headers for a result row. Raise only if messages in your archive carry unusually large header blocks (long `Received:` chains, big DKIM sets); every extra byte is paid on every row. A zero-byte object answers `InvalidRange` and is treated as headerless rather than failing the page. |
| `EMAIL_SEARCH_JOB_MAX_SECONDS` | no | `120` | A search job that exceeds this cancels itself server-side (in-flight S3 calls included), so one wide query cannot run on unbounded. |
| `EMAIL_S3_FORCE_PATH_STYLE` | no | `0` | Path-style bucket addressing, for S3-compatible stores (MinIO, LocalStack) reached through `AWS_ENDPOINT_URL_S3`. |
| `AWS_REGION` | no | `us-east-2` | Region of the bucket. |
| `AWS_ACCESS_KEY_ID` | no | *(empty)* | Read-only access key. Leave **both** key variables blank to use the ambient chain (instance role, `~/.aws/credentials`, `AWS_PROFILE`) — preferred on EC2. |
| `AWS_SECRET_ACCESS_KEY` | no | *(empty)* | Secret for the above. |

### Agent API and MCP (`/mcp`, `/api/v1/`)

Fleet's agents search the archive through `POST /mcp` with a bearer token from
`sudo explorer token create --label fleet-<deployment>` (shown once; set
`EXPLORER_MCP_URL=https://<host>/mcp` and `EXPLORER_API_TOKEN` in Fleet's
`.env`). Caddy needs no change: these are ordinary routes on the same origin.
The contract, the tools and their failure behaviour are in
[API.md](API.md). These settings apply to the API only; the web UI ignores
them.

| Variable | Required | Default | Purpose |
|---|---|---|---|
| `EMAIL_SENDER_AUTH` | no | `required` | Return only mail whose From domain the receiver authenticated (DMARC, or aligned SPF/DKIM). `off` restores the forgeable header-text sender match; every result then carries a warning. |
| `EMAIL_AUTHSERV_ID` | no | `amazonses.com` | The receiver's authserv-id; only the topmost `Authentication-Results` carrying it is read. |
| `EMAIL_S3_ARCHIVE_PREFIX` | no | `emails/attachments/` | The link archiver's cached payloads and manifests (production-support `ses-s3`). Never listed or opened as mail (web UI `s3_key`, inbox listings, API); `get_download_link` serves cached copies from it. A missing trailing `/` is added. |
| `EXPLORER_API_TOKEN_DB` | no | `/var/lib/explorer/api_tokens.db` | Token database (hashes only), private to the service user. Back it up with the access database. |
| `EXPLORER_API_MAX_SECONDS` | no | `240` | One API/MCP call is stopped after this (below the server's 5-minute write timeout). |

### Resource limits

Explorer bounds what one request, one person and the whole service may spend
on S3, memory and CPU. Nothing is queued: work over a limit is refused at
once with a clear status, and every refusal is logged as
`request refused` / `search refused` with the name of the limit (never the
search terms, the S3 key or the file name).

| Variable | Default | Purpose |
|---|---|---|
| `EXPLORER_MAX_CONCURRENT_SEARCHES` | `8` | Searches running at once across the service: the web UI's background searches, Outbox searches, and the API/MCP search operations share this one counter. (1–256) |
| `EXPLORER_MAX_SEARCHES_PER_USER` | `2` | Background searches one signed-in person may have running, counted by account, so a second browser does not double it. (1–256) |
| `EXPLORER_MAX_API_SEARCHES_PER_TOKEN` | `4` | Search operations one API token may have running. Fleet runs several tasks on one token; raise this (and the global limit) if agents see `busy`. (1–256) |
| `EMAIL_MAX_MESSAGE_BYTES` | `134217728` (128 MiB) | Largest stored message Explorer downloads whole, for the message view, an attachment or a body search. SES accepts at most 40 MB. (up to 1 GiB) |
| `EMAIL_MAX_ATTACHMENT_BYTES` | `104857600` (100 MiB) | Largest decoded attachment Explorer serves. |

What happens at each limit:

| Limit | Response |
|---|---|
| Concurrent searches (per person, per token or global) | `429 Too Many Requests` with `Retry-After: 5`. The inbox page says which limit; the API answers `code: busy`, `retryable: true`. No job, goroutine or S3 call is created. A slot is held until the scan has really stopped, so a cancelled or timed-out search frees it as soon as its in-flight S3 calls end. |
| The same search started twice by one browser | One job: the second request is sent to the search already running. |
| Retained search jobs and view cursors | At most 256 jobs and 2,048 pagination cursors are kept in memory across the service. Past that, adding one drops the oldest finished job (never a running one) or the oldest cursor; whoever reloads it sees "This search session expired" or starts again from the first page. |
| Message over `EMAIL_MAX_MESSAGE_BYTES` | `413` (API: `code: too_large`), decided from the size S3 reports before any of the body is read. A body search skips such a message. |
| Attachment over `EMAIL_MAX_ATTACHMENT_BYTES` | `413` (API: `code: too_large`). |
| Query string over 16 KiB (`/` and `/outbox`) | `414 URI Too Long`. |
| Sender, recipient, subject or sent-by filter over 256 characters; keywords over 1,024 characters in total or more than 20 of them; more than 31 date ranges | The page explains the bound and no search starts. (API arguments are bounded by its 64 KiB request body.) |
| Days per search | `EMAIL_S3_MAX_DATE_PREFIX_DAYS`, `EMAIL_S3_MAX_BODY_SEARCH_DAYS` (above). |
| Runtime | `EMAIL_SEARCH_JOB_MAX_SECONDS` per UI search, `EXPLORER_API_MAX_SECONDS` per API call; both cancel the in-flight S3 calls. |

**S3 calls.** The service builds one S3 client at startup and every search
shares it. Each call is bounded: 5 s to connect (and again for the TLS
handshake), 20 s for S3 to start answering, 45 s in total for a LIST or a
ranged header read, 3 minutes for a whole message. The SDK's standard retryer
makes at most 3 attempts (throttling, 5xx and connection errors, jittered
backoff of at most 5 s), all inside those totals. These are fixed in
`internal/archive/store.go`, not settings. Link-cache payloads
(`get_download_link`) are streamed to the client rather than held in memory,
so the message limit does not apply to them; the API's download deadline
bounds the transfer.

### Session and CSRF cookie

| Variable | Required | Default | Purpose |
|---|---|---|---|
| `EXPLORER_SESSION_SECRET` | **required** | `explorer-dev-session-secret` (refused) | Signs central login state/PKCE data and the `explorer_ui` cookie holding a per-browser `search_owner_id`. Startup refuses an empty one, the placeholder, one under 32 bytes or one that is plainly not random. Bootstrap generates one; to rotate: |
| `EXPLORER_UI_COOKIE_SECURE` | no | `1` | Adds `Secure` to `explorer_ui`. Startup refuses `0` outside development mode. |

```bash
openssl rand -hex 32
sudo explorer env edit          # set EXPLORER_SESSION_SECRET
sudo explorer restart           # invalidates login state and in-flight searches
```

## Explorer access database and backups

The central-mode database contains the service-specific email access list and
SHA-256 hashes of Explorer session identifiers. It contains no password hashes
and no central auth cookie, but its identity data is still sensitive. Vultr
instance backups are useful disaster recovery; keep a separate, regularly
tested database backup as well.

`explorer access backup` makes a transactionally consistent copy (SQLite's
`VACUUM INTO`) while Explorer is running, owner-only:

```bash
sudo install -d -m 0700 -o explorer -g explorer /var/backups/explorer
sudo explorer access backup          # prints /var/backups/explorer/access-<UTC time>.db
sudo explorer access backup /var/backups/explorer/before-migration.db
```

Copy that file to access-controlled storage outside the VM and test restoration
periodically. Restoring an old database can otherwise resurrect a session that
was valid at backup time: stop Explorer, replace `access.db`, delete every row
from `sessions`, verify `PRAGMA integrity_check`, restore owner/mode, and only
then start the service.

## AWS IAM policy

Explorer makes exactly two S3 calls: `ListObjectsV2` (to enumerate day
prefixes) and `GetObject` (ranged, for headers; whole, for a message or an
attachment). Nothing else. Grant nothing else:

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

Notes:

- Replace `my-email-archive` and `emails/` with your bucket and
  `EMAIL_S3_PREFIX`.
- The `s3:prefix` condition means a stolen key cannot list the rest of the
  bucket. Drop the condition only if you must list the bucket root.
- SSE-KMS bucket? Add `kms:Decrypt` on that key, or `GetObject` returns
  `AccessDenied`.
- Prefer an EC2 instance profile over a long-lived key. With no keys in
  `.env`, the AWS SDK picks the role up automatically.
- Do **not** grant `s3:PutObject` or `s3:DeleteObject`. Explorer never
  writes to S3, and a read-only key limits the damage if the box is lost.

## Attachments

Opening an attachment makes Explorer read the message, extract that MIME part
in memory and stream it to the browser. **Nothing is written to disk**, so
there is no scratch directory to sweep and no cleanup timer: an excerpt of
private correspondence cannot be left behind by an aborted download or a
crashed process. Memory is bounded instead: the message is held to
`EMAIL_MAX_MESSAGE_BYTES` and the part to `EMAIL_MAX_ATTACHMENT_BYTES`, and
anything larger is refused with `413` ([Resource limits](#resource-limits)).

Attachment responses carry `Content-Disposition: attachment`,
`Content-Security-Policy: default-src 'none'; sandbox`,
`X-Content-Type-Options: nosniff` and `Cache-Control: private, no-store`.
Images (so `cid:` inline images render), plain text, CSV and PDF keep their
type; anything a browser would execute (HTML, SVG, XML, JavaScript) is sent
as `application/octet-stream`.

Boxes upgraded from the Python release had an
`explorer-attachment-cleanup.timer`; `explorer update` disables and removes
it, and `explorer doctor` warns if it is still installed.

## TLS and the reverse proxy

**Explorer must run on loopback behind a proxy.** Two reasons:

1. It speaks plain HTTP. Session cookies over plain HTTP on a routable
   interface is not acceptable for a mail archive.
2. Authentication is origin-sensitive. Elcano mode receives its shared cookie
   only below the configured parent domain. Central mode uses a host-only
   Explorer cookie and an exact registered HTTPS callback. In either mode,
   serve Explorer as `https://explorer.example.com`, not by IP.

### Caddy (what bootstrap installs)

Answer the hostname prompt and bootstrap will `dnf install caddy`, render
`deploy/explorer.caddy` with your hostname into a directory already imported
by `/etc/caddy/Caddyfile` (or add `import conf.d/*.caddy` when none exists), add
`email ...` for Let's Encrypt (if you supplied one) and `servers { protocols h1 h2 }`
to the Caddyfile's one global options block (creating it when there is none), open
80/443 in `firewalld` when it is active, and reload Caddy.

HTTP/3 is off on purpose: firewalld's `https` service opens only TCP 443, so
an HTTP/3 advertisement (`Alt-Svc: h3`) would make every browser try QUIC on
UDP 443, time out and fall back. `explorer doctor` warns (`caddy-protocols`)
when the global block does not limit protocols to `h1 h2`; on an older box add
the option by hand and run `explorer tls reload`:

```caddyfile
{
	email ops@example.com
	servers {
		protocols h1 h2
	}
}
```

The rendered site block reverse-proxies to `127.0.0.1:8080` and sets HSTS.
`X-Content-Type-Options`, `X-Frame-Options: DENY` and `Referrer-Policy` are
Explorer's own; Caddy adds them only to a response that lacks them, so it
never doubles them or weakens a stricter one (the sign-in callback's
`Referrer-Policy: no-referrer`). Its
access log is redacted: no query strings, cookies or tokens
([Logs, audit and retention](#logs-audit-and-retention)).
Certificates renew automatically about 30 days before expiry — no cron.

Bootstrap pre-checks DNS (comparing the host's A record against the box's
public IP) and warns rather than aborting, so you can still choose
`tls internal` (a self-signed cert) on a host with no public reachability.

```bash
explorer tls status     # hostname, cert subject/issuer/dates, Caddy state
explorer tls reload     # graceful reload, validates before applying
explorer tls restart
```

### Your own proxy

Caddy is the default on single-box installs (`explorer bootstrap`), or you can
answer "no" to the Caddy prompt and point your own reverse proxy (or a
same-pod sidecar proxy in Kubernetes) at `127.0.0.1:8080`. Requirements:
terminate TLS, use the hostname in `EXPLORER_PUBLIC_URL` (and, in Elcano mode,
one under the auth cookie's domain), and forward `Host` and
`X-Forwarded-Proto` from a loopback peer (Explorer believes `X-Forwarded-Proto`
only from loopback). Attachments can be large; raise your proxy's read timeout
and max body size if you see truncated downloads. **Do not log query
strings**: configure the proxy's access log to record the path only, and to
leave out `Referer`, `Location`, `Cookie`, `Set-Cookie` and `Authorization`
([Logs, audit and retention](#logs-audit-and-retention) says why).

## Logs, audit and retention

Explorer's URLs carry client data in the query string: sender, recipient and
subject filters, keywords, dates, the S3 key of an opened message
(`/email?s3_key=…`), attachment names (`/attachment?…&filename=…`) and
signed download tickets (`/api/v1/download?ticket=…`, a credential until it
expires). The rule for every log is therefore: **the path, never the query**,
and never a cookie, token, message body or attachment.

### What is written, and where

| Record | Where | Fields | Never recorded |
|---|---|---|---|
| Caddy access log | journal of `caddy.service` | time, client IP and port, protocol, method, host, **path** (the URI is cut at `?` and logged as `/path?redacted`), remaining request headers (User-Agent, Accept, …), status, size, duration, remaining response headers | the query string; `Referer` and `Location` (both repeat full URLs); `Cookie`, `Set-Cookie`, `Authorization` |
| Explorer request log | journal of `explorer.service`, one `request` line per non-static request | method, path, status, `duration_ms` | the query string, the signed-in user, headers, bodies |
| Explorer API log | same journal, `api search_emails` and similar | operation, objects scanned, matches, full fetches, elapsed time | search arguments, results, the token |
| Explorer error log | same journal | what failed and the storage or auth error. An S3 error can name the bucket, an object key or an AWS request id. This is why these stay in the service journal and the page or API response gets a fixed sentence | passwords, session cookies, CSRF tokens, bearer tokens, AWS credentials, message bodies, attachment content |
| Access database (central mode) | `EXPLORER_ACCESS_DB` | access list (email, enabled, created/updated); sessions (token **hash**, subject, email, created, last seen, expiry, revoked); processed logout and access-provisioning events (event id, issuer, subject, version, times) | raw session tokens, anything about what a person searched or opened |
| API token database | `EXPLORER_API_TOKEN_DB` | label, token prefix, token **hash**, scopes, created, last used, revoked | raw tokens, requests |
| sudo log (operator CLI) | wherever sudo logs on the host: the journal, `/var/log/secure`, or a sudoers `logfile` | when a non-root operator runs a verb that needs root: user, terminal, working directory, the command (`explorer <verb>` and its arguments) and `ENV=NAME=value` for each variable the CLI keeps across sudo (paths, switches, scripted answers such as `EMAIL_S3_BUCKET` or `AWS_REGION`; see [Managing the service](#managing-the-service)) | the value of any secret-bearing variable: the CLI does not pass those through sudo |

Search jobs and view cursors live in memory only and are dropped after 15
idle minutes, a restart, or when the store is full (256 jobs, 2,048
cursors; [Resource limits](#resource-limits)). Attachments are never
written to disk.

A form POST refused by the same-origin or CSRF check (starting or
cancelling a search, signing out) is logged as `request refused` with
`check=csrf` and the route name; nothing from the request is logged.

Revocation is not deletion: a revoked token and a disabled access entry
keep their rows (see [Retention](#retention)).

**There is no per-message audit trail.** Explorer does not record who opened
which message or ran which search: the request log has paths without
identities, and the databases above record sign-in state, not activity. If a
client requires "who read what", that has to be added as its own structured
record (acting user and a stable object identifier, no bodies or search
text) rather than recovered from access logs. Until then, S3 server access
logging or CloudTrail data events on the bucket show object reads, attributed
to Explorer's AWS identity, not to a person.

### Retention

Explorer sets no retention of its own; these are the operator's decisions.

| Record | Kept until | To change |
|---|---|---|
| Caddy and Explorer journals | journald's limits on the host (by default a share of the disk, with no age limit) | `SystemMaxUse=` / `MaxRetentionSec=` in `/etc/systemd/journald.conf`, then `sudo systemctl restart systemd-journald`. Choose an age limit that matches the client's policy; 30 days is a reasonable ceiling for access logs. |
| Sessions and logout events (central mode) | sessions end at `EXPLORER_SESSION_IDLE_SECONDS` / `EXPLORER_SESSION_ABSOLUTE_SECONDS`; revoked and expired rows are deleted at the next sign-in, old logout events when the next one arrives | those settings |
| Access list (central mode) | **indefinitely.** Revoking access (`explorer access revoke`, or a revocation from Auth) disables the entry and ends that person's sessions; it does not delete the row. The email address and its created/updated times stay in the database. | Explorer has no purge command. Removing a disabled entry means deleting its row from `access_entries` in the access database by hand, with the service stopped and a backup taken. |
| API tokens | **indefinitely.** `explorer token revoke` sets `revoked_at` and the token stops working; the row (label, prefix, token hash, scopes, created, last used, revoked) is kept. | As above: no purge command; delete the row from `api_tokens` by hand if policy requires it. |
| Backups of the two databases | wherever the operator put them ([Explorer access database and backups](#explorer-access-database-and-backups)) | the backup job |

Anything shipped off the box (a log collector, a support bundle, a pasted
`journalctl` excerpt) carries these rules with it. `explorer env` redacts
secrets when printing the configuration; send that, not the file.

### Redaction in the Caddy site

`explorer bootstrap` renders this `log` block (`deploy/explorer.caddy`):

```caddyfile
	log {
		output stdout
		format filter {
			wrap console
			fields {
				request>uri regexp "[?].*" "?redacted"
				request>headers>Referer delete
				request>headers>Cookie delete
				request>headers>Authorization delete
				resp_headers>Location delete
				resp_headers>Set-Cookie delete
			}
		}
	}
```

The URI rule does not list parameter names, so a parameter added later is
covered without touching this file. Caddy masks cookies and `Authorization`
by default; they are deleted here so that does not depend on a default.

**Boxes installed before this change keep their old site file** (`format
console`, full URLs) because `explorer update` does not rewrite Caddy's
configuration. `explorer doctor` warns `caddy-log-redaction` on them. To fix
one, replace the `log { … }` block in the site file doctor names (normally
`/etc/caddy/conf.d/explorer.caddy`) with the block above, or rerun bootstrap,
then:

```bash
sudo explorer tls reload                 # validates, then reloads
sudo explorer doctor                     # caddy-log-redaction: ok
```

Old journal entries are not rewritten, and journald cannot delete one
unit's entries: `journalctl --vacuum-time=…` removes archived entries for
every unit on the host. If the client's policy requires the old access-log
lines gone, decide that with whoever owns the host's logs.

### Verifying it

```bash
# 1. The configuration Caddy actually loaded has the filter on request>uri:
sudo caddy adapt --config /etc/caddy/Caddyfile --adapter caddyfile \
  | jq '.logging.logs[] | select(.encoder.format == "filter") | .encoder.fields["request>uri"]'
#    → {"filter": "regexp", "regexp": "[?].*", "value": "?redacted"}

# 2. A request with a recognisable query leaves no trace of it:
curl -sk -o /dev/null "https://$(hostname -f)/?run_search=1&sender=canary-7f3a@example.com"
sudo journalctl -u caddy -u explorer --since '1 minute ago' | grep -c canary-7f3a      # → 0
sudo journalctl -u caddy --since '1 minute ago' | grep -o '"uri": "[^"]*"' | tail -1  # → "uri": "/?redacted"
```

The unit tests pin the same thing without a host: the rendered Caddyfile
must carry the filter, and its pattern is run against Explorer's own URLs
(`internal/ops/caddylog_test.go`).

## Managing the service

`/usr/local/bin/explorer` is the same binary as the service, so the operator
CLI and the server always agree on paths and configuration. Verbs that need
root re-run themselves through `sudo`. Everything it does is also doable by
hand.

The re-run keeps an exact list of the operator's variables that the CLI
reads and that never hold a secret (paths such as `SRC_DIR` or
`EXPLORER_APP_DIR`, switches such as `DRY_RUN` or `EXPLORER_UPDATE_YES`,
bootstrap answers such as `EMAIL_S3_BUCKET`, `AWS_REGION` or
`AUTH_SIGNING_PUBKEY`, plus `TERM`, `EDITOR` and `VISUAL`; the list is
`passthroughNames` in `internal/ops/ops.go`), by name with
`sudo --preserve-env=NAMES`, so no value is on the command line. sudo does
write each kept variable to its log with its value (`ENV=NAME=value`), so
nothing else is kept: not a secret the CLI reads (`AWS_ACCESS_KEY_ID`,
`AWS_SECRET_ACCESS_KEY`, `AUTH_CLIENT_SECRET`, `EXPLORER_SESSION_SECRET`,
`EXPLORER_PROVISION_PASSPHRASE`, `GITHUB_TOKEN`, `GH_TOKEN`), not a listed URL that carries a user or
password, and not any other variable, whatever its prefix. The CLI names the
secrets and URLs it left out, and the elevated command reads secrets from
`/opt/explorer/.env` or prompts for them. To script a secret into `explorer bootstrap` or `explorer provision`, export it
in a root shell (`sudo -i`) and run the command there: a value written on a
`sudo NAME=value ...` command line is logged by sudo too.

| Command | Equivalent |
|---|---|
| `explorer start` / `stop` / `restart` / `status` | `sudo systemctl <verb> explorer.service` |
| `explorer logs` | `sudo journalctl -fu explorer.service` |
| `explorer logs -n 200 --since '1 hour ago'` | extra args pass straight through to `journalctl` |
| `explorer update` | download and verify the latest signed release, staged swap, health check, automatic rollback |
| `explorer rebuild` | the same for the release already installed: repairs a damaged binary, unit or CLI |
| `explorer doctor [--json] [--strict]` | read-only diagnostics; exits 1 when a check fails (`--strict`: or warns). `--check` is accepted and means the same |
| `explorer bootstrap` | re-run the installer (safe; keeps every setting it does not manage) |
| `explorer provision [--client=NAME]` | merge an encrypted config bundle into `.env` |
| `explorer env` | print `/opt/explorer/.env`, secrets redacted |
| `explorer env edit` | `$EDITOR /opt/explorer/.env` (creates it if missing) |
| `explorer access grant\|list\|revoke\|backup` | manage the central-mode email access list |
| `explorer tls status` / `reload` / `restart` | Caddy controls |
| `explorer version` | the commit the binary was built from |
| `explorer --help` | full usage |

## Updating and rolling back

```bash
sudo explorer update                        # latest signed release, asks to confirm
sudo explorer update --yes                  # unattended (latest signed release)
sudo explorer update --tag v2026.11.07.1    # install a specific signed release
echo y | sudo explorer update               # also works over a non-interactive ssh
sudo EXPLORER_UPDATE_YES=1 explorer update
```

The update is **staged and automatically rolled back**. Before it stops the
running service, the new version checks the configuration in
`/opt/explorer` against its own [startup rules](#startup-validation); if it
would refuse to start, the update stops there with the list of problems and
nothing is changed. It takes `/run/lock/explorer-update.lock` so two updates
cannot interleave.

1. Ask GitHub's Releases API for the latest published release (`vYYYY.MM.DD.N`),
   or take the `--tag` requested. Stop when it is already installed and
   healthy, refuse one older than `/opt/explorer/.explorer-release` unless
   `--allow-downgrade` is passed, print a link to the changes, and confirm. When
   no release is recorded (a binary that was not a signed release), the update
   says it cannot compare versions and goes on.
2. Parse `.env.shared` and `.env` as data (never shell source) and check that
   `AUTH_SIGNING_PUBKEY` is present; on a terminal it offers to add it.
3. Stage the new binary into a root-private staging directory beside
   `/opt/explorer` (not in `/tmp`, so no `tmp_t` SELinux label follows it):
   ensure the pinned `cosign` in `/var/cache/explorer-build/cosign`, then
   download and verify `SHA256SUMS` (+ `.sigstore.json`), `release.json` (tag,
   commit and this architecture's SHA-256) and `explorer-linux-<arch>`
   (+ `.sigstore.json`) against the release workflow's Sigstore OIDC identity.
   Any failure aborts here; the live install is untouched.
4. Hand over to the **new** binary's apply step, so a release's own update
   logic always performs its swap. It snapshots the installed binary, unit,
   tmpfiles rule, CLI and MOTD in a root-private directory, stops the
   service, installs the binary and its markers, installs every
   privileged file from the copies compiled into that binary, runs
   `systemd-tmpfiles`, `restorecon` and `daemon-reload`, and starts the
   service.
5. Health check `http://127.0.0.1:8080/health` (10 attempts) and verify the
   ownership layout. Any failure after the swap restores the snapshot and
   restarts the previous version; an incomplete restore leaves the path to
   the root-only backup in the error output.

### Rollback

If the new release starts but misbehaves, roll back to a previous signed
release tag with `--allow-downgrade`:

```bash
sudo explorer update --tag v2026.11.07.1 --allow-downgrade
```

GitHub Releases keeps the newest 20 releases, and each box also keeps the
verified bundles it last installed in
`/var/cache/explorer-build/cosign/releases/<tag>`, so going back to the
previously installed release works after GitHub has pruned it. A tag that is
in neither place cannot be installed: revert the change on `main` and let CI
publish a new release instead.

Boxes never build, so `--from-source` and `EXPLORER_FROM_SOURCE=1` are refused.

**Rolling back to a release from before boxes became binary-only** works with
the same command and needs no checkout. That release's own `explorer update`
does want one, so move forward again with the installer instead:

```bash
curl -fsSL https://raw.githubusercontent.com/ElcanoTek/explorer/main/install.sh | sudo bash -s -- --update
```

The same command recovers a box whose `explorer` binary is missing or broken.
Re-run it, or `sudo explorer rebuild`, at any time: both only ever install a
verified release.

### Removing what older installs left behind

Installs before the binary-only standard kept a Git checkout in
`/opt/explorer-src`, and those that built from source also have Go and its
caches. Nothing uses them any more. `explorer doctor` (`binary-only`) warns
while any remain and prints the commands:

```bash
sudo rm -rf /opt/explorer-src
sudo rm -rf /var/cache/explorer-build/{gopath,mod,go-build}
sudo dnf remove golang      # unless something else on the box needs it
```

If you keep encrypted config bundles in
`/opt/explorer-src/provision/clients`, move them to
`/etc/elcano/explorer/clients` first; they are not in Git.

`/opt/explorer/.env` is never touched by an update, a rebuild or a rollback.
Neither is anything else in `/opt/explorer`: an update replaces only the
binary and its markers, and moves any other entry there (Python-era
leftovers included) to `/opt/explorer-preserved/<time>/` first, so the
directory passes its root-owned layout check without losing it. A rolled-back
update moves those entries back.
A rollback to a commit from before the Go rewrite is not possible with
`explorer update`: those versions were never published as signed releases.

## Health checks

Explorer exposes a deliberately public, data-free `/health` route. It returns
`200` only after application startup succeeds, including access-store and
central-client configuration in central mode.

```bash
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8080/health  # expect 200
curl -sI https://explorer.example.com/health | head -1                 # through proxy
systemctl is-active explorer.service
```

`000`/connection refused means the process is down; `502` from the proxy means
the proxy is up but Explorer is not. The health route deliberately does not
prove credentials work; verify sign-in separately with a browser.

## Troubleshooting

### Infinite redirect loop between Explorer and the login page

This section applies to `EXPLORER_AUTH_MODE=elcano`.

Sign-in bounces you to auth, auth bounces you back, forever. Almost always
`AUTH_SIGNING_PUBKEY` is missing or wrong, so Explorer treats a perfectly
good cookie as "logged out" and redirects again.

```bash
sudo explorer env | grep AUTH_        # SIGNING_PUBKEY shows as [REDACTED] if set at all
```

Check, in order:

- **Set at all?** If the line is absent, `verify_session` returns `None` for
  every request.
- **Right key?** It must be the public key of the service at
  `AUTH_LOGIN_URL`. A key from a different environment (staging vs
  production) verifies nothing.
- **Valid encoding?** Standard base64 of exactly 32 raw bytes. Anything else
  is silently discarded. Verify:
  ```bash
  echo -n '<pubkey>' | base64 -d | wc -c    # must print 32
  ```
- **Cookie name?** `AUTH_COOKIE_NAME` must match what auth mints
  (default `elcano_auth`).
- **Cookie domain?** The cookie is scoped to the parent domain. Reaching
  Explorer by IP or by a hostname outside that domain means the browser never
  sends it. Use the proper hostname.
- **Restarted?** Config is read at import. `sudo explorer restart`.

The public key is cached and re-parsed only when the environment value
changes, so a rotation needs a restart to be picked up from `.env`.

### Central sign-in returns 400, 403, or 502

This section applies to `EXPLORER_AUTH_MODE=central`.

- `400` means the callback lacked a matching live state transaction, was
  replayed, expired after ten minutes, or auth returned an error. Start again
  at `/auth/login`; do not reuse a callback URL.
- `403` means central authentication succeeded but the returned email is not
  currently enabled. Run `sudo explorer access list`, then grant the exact
  email if appropriate.
- `502` means the server-to-server `/token` exchange failed or returned an
  invalid subject/email/nonce. Confirm the issuer URL, exact callback, client
  ID/secret, TLS certificate, and that the auth service implements the
  documented contract.

The auth service must be reachable from the Explorer box, not only from the
operator's browser. Use `sudo explorer logs -n 100` for startup errors; secrets
remain redacted in `sudo explorer env`.

### `AccessDenied` / `NoSuchBucket` from S3

Symptom: searching shows an error banner (the S3 error code is in it), or
`explorer logs` shows the same `api error` line.

Check from the box with the AWS CLI, using the same credentials Explorer has
(or the instance role):

```bash
aws s3api list-objects-v2 --bucket my-email-archive --prefix emails/ --max-items 3
```

Then check:

- `AccessDenied` on **list** — the policy lacks `s3:ListBucket` on the
  *bucket* ARN, or your `s3:prefix` condition does not cover
  `EMAIL_S3_PREFIX`.
- `AccessDenied` on **get** — `s3:GetObject` is missing on the *object* ARN
  (`arn:aws:s3:::bucket/emails/*`), or the bucket is SSE-KMS encrypted and
  the key policy denies `kms:Decrypt`.
- `NoSuchBucket` / `PermanentRedirect` — wrong `AWS_REGION` for the bucket.
- `InvalidAccessKeyId` / `SignatureDoesNotMatch` — stale key, or a partly
  pasted secret. Rotate and re-enter.
- Nothing in `.env` and no instance role — the AWS SDK finds no credentials
  and fails on the first call.

### Search returns zero results but the archive is not empty

Nearly always the date-prefix pattern. Explorer lists
`EMAIL_S3_DATE_PREFIX_FORMAT` expanded per day; if that does not match your
real layout, it lists prefixes that do not exist and finds nothing — with no
error, because "no objects under this prefix" is a perfectly valid answer.

Compare a real key with a rendered prefix:

```bash
aws s3 ls s3://my-email-archive/emails/ --recursive | head -3
date -u +'emails/%Y/%m/%d/'
```

Things that bite:

- Layout is `emails/2026-08-27/` but the format says `emails/%Y/%m/%d/`.
- No date partitioning at all — set `EMAIL_S3_DATE_PREFIX_FORMAT=""`.
- Missing trailing `/`, so the prefix matches nothing.
- The format does not start with `EMAIL_S3_PREFIX`, so keys that *are* found
  get rejected by the prefix confinement check when you click them.
- SES writes objects at the bucket root with `EMAIL_S3_PREFIX="emails/"`
  configured.
- The range is wider than `EMAIL_S3_MAX_DATE_PREFIX_DAYS`, silently falling
  back to a root LIST — which may be slow but should still return results.

With a daily `EMAIL_S3_DATE_PREFIX_FORMAT`, the day in the key decides: a
message under `emails/2024/03/10/` is found by searching 2024-03-10, even
when the archive was bulk-copied into S3 later and every object's
`LastModified` is the copy date.

**The time on a result row** (day view, Search and Fuzzy Search alike) never
comes from `LastModified` under a day partition, so migrated mail does not
list with its copy time:

| The object is listed under | The message's `Date` header | The row shows and sorts by |
|---|---|---|
| a day partition | parses (RFC 5322) and is within one day either side of the partition day | the `Date` header, as a full timestamp |
| a day partition | missing, unreadable, or further from the partition day than that | the partition day alone (`March 10, 2024`, no time) |
| a prefix that gives no day (below) | any | `LastModified` |

The sender writes the `Date` header, so it is believed only while the
partition, which the receiving side wrote, agrees with it; the one day of
slack covers a partition named in another time zone, mail queued overnight
and ordinary clock error. A row with only its day sorts as the start of that
day, after the day's timed rows. Opening the message always shows its own
`Date` header as sent. The agent API's `received_at` is unchanged: it is
`LastModified` (docs/API.md).

**`LastModified`** is the test only where the key gives no day: with no date
format, for a range wider than `EMAIL_S3_MAX_DATE_PREFIX_DAYS` (the root
LIST), and for a format that does not name one calendar day: a coarser one
(`%Y/%m/`) or one that repeats (`%j/`, `%m/%d/`, `%y/%m/%d/`). A format
names a day when it has `%Y` and either `%j` or a month and a day. In those
cases a bulk-copied archive is found under its copy date, not the mail date,
and its rows show the copy time; partition it by day to search by mail date.

### Clock skew

Elcano session tokens carry `exp`, and central login transactions plus local
Explorer sessions use server timestamps. A fast clock can reject valid state
or sessions; a slow clock can honor them longer than intended.

```bash
timedatectl status              # want: "System clock synchronized: yes"
sudo systemctl enable --now chronyd
chronyc tracking
```

Skew also skews dates: the host's local date picks the default day for a search, and
day prefixes are computed in **UTC**. A box on a non-UTC timezone with a
correct clock is fine; a box with a wrong *date* searches the wrong partition.

### Service will not start

```bash
sudo explorer status
sudo explorer logs -n 100
```

- `203/EXEC` — the binary is not executable by the unit, typically an
  SELinux label. Re-run `sudo explorer rebuild` (it stages beside
  `/opt/explorer` and runs `restorecon`).
- `configuration refused` / `startup refused` in the log, exit status 78 —
  configuration the service will not run with (no bucket or an example one,
  an empty prefix, no or a malformed `AUTH_SIGNING_PUBKEY`, a placeholder or
  short session secret, an `http://` issuer, half an AWS key pair, an
  unknown `EXPLORER_AUTH_MODE`, a non-numeric or out-of-range setting). Each
  line names the setting; see [Startup validation](#startup-validation).
  `sudo explorer doctor` reports the same problems without restarting.
  systemd does not retry this exit status: fix the setting, then
  `sudo explorer restart`.
- `Address already in use` — something else holds 8080:
  `sudo ss -ltnp | grep 8080`.
- `open access database` errors — `/var/lib/explorer` is not owned by
  `explorer`; `sudo systemd-tmpfiles --create /etc/tmpfiles.d/explorer.conf`.

### Searches time out or feel slow

Wide ranges mean many LISTs plus one ranged GET per candidate object.

- Narrow the range, or raise `EMAIL_SEARCH_JOB_MAX_SECONDS` if 120s truly is
  not enough. Header reads run twelve at a time, so latency to the bucket's
  region matters more than object count.
- Untick **Body** in fuzzy search — body matching downloads whole objects.
- Deploy in the **same region** as the bucket. Cross-region round-trips
  dominate at thousands of objects.
- Check `EMAIL_HEADER_FETCH_BYTES` has not been raised far above 64 KB; it is
  paid per result row.

### "This search session expired"

Search jobs and pagination cursors are held in memory, keyed to a
`search_owner_id` in the signed session cookie, and expire after 15 minutes
(sooner when the service holds 256 jobs or 2,048 cursors).
A restart, or changing `EXPLORER_SESSION_SECRET`, invalidates them. Run the
search again. These caches are per process — do not run several Explorer
processes behind one load balancer, or a poll can land on a process that has
never heard of the job.

## Upgrading from the Python release

Run the usual command on the box:

```bash
echo y | sudo explorer update
```

The Python-era `explorer update` fetches the new commits, sees that
`scripts/update.sh` changed, and re-runs the new one. That script runs
`install.sh --update`, which downloads and verifies the latest signed release
binary with the pinned `cosign` and hands over to that binary's
`explorer update`, which swaps it in exactly as above. On top of the normal
update it:

- moves the old Python tree (`app/`, `.venv`, `.tmp`, scripts) out of
  `/opt/explorer` — into the rollback snapshot while the update runs, then
  deletes it once the new version is healthy;
- disables and removes `explorer-attachment-cleanup.timer` and its service;
- replaces the bash `/usr/local/bin/explorer` with the binary.

`/opt/explorer/.env`, `.env.shared` and `/var/lib/explorer/access.db` are
kept as they are: the configuration format, the variable names and the
database schema are unchanged, so existing sessions and the access list
carry over. If the new version fails its health check, the Python install,
its venv, the bash CLI and the cleanup timer are all restored.

Afterwards, `sudo explorer doctor` should have one thing left to say: how to
remove the `/opt/explorer-src` checkout, which nothing uses any more.

## Manual install (without install.sh)

On a non-dnf distribution, reproduce what the installer does. Download and
verify a release by hand, on any machine with `cosign`:

```bash
tag=vYYYY.MM.DD.N arch=amd64        # or arm64
base=https://github.com/ElcanoTek/explorer/releases/download/$tag
for f in SHA256SUMS release.json explorer-linux-$arch; do curl -fsSLO "$base/$f"; done
for f in SHA256SUMS explorer-linux-$arch; do
  curl -fsSLO "$base/$f.sigstore.json"
  cosign verify-blob --bundle "$f.sigstore.json" \
    --certificate-identity https://github.com/ElcanoTek/explorer/.github/workflows/release.yml@refs/heads/main \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com "$f" || break
done
sha256sum --check --ignore-missing SHA256SUMS
grep '"tag"' release.json           # must name $tag
```

Only when every check passes, install it. The unit files are in this
repository under `deploy/systemd/`; take them from the same tag:

```bash
sudo useradd --system --home-dir /opt/explorer --shell /usr/sbin/nologin explorer
sudo install -d -o root -g root -m 0755 /opt/explorer /opt/explorer/bin
sudo install -d -m 0700 -o explorer -g explorer /var/lib/explorer
sudo install -m 0755 explorer-linux-$arch /opt/explorer/bin/explorer
sudo install -m 0755 explorer-linux-$arch /usr/local/bin/explorer

sudo install -o explorer -g explorer -m 0600 /dev/null /opt/explorer/.env
sudo "$EDITOR" /opt/explorer/.env          # see .env.example

raw=https://raw.githubusercontent.com/ElcanoTek/explorer/$tag/deploy/systemd
curl -fsSLO "$raw/explorer.service"
curl -fsSLO "$raw/explorer.tmpfiles.conf"
sudo install -m 0644 explorer.service /etc/systemd/system/
sudo install -m 0644 explorer.tmpfiles.conf /etc/tmpfiles.d/explorer.conf
sudo systemd-tmpfiles --create /etc/tmpfiles.d/explorer.conf
sudo systemctl daemon-reload
sudo systemctl enable --now explorer.service
```

Then front it with a TLS-terminating proxy as above. `explorer update` works
from here on any distribution with systemd (its first run records the release);
only `explorer bootstrap` needs `dnf`.
