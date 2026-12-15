// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 ElcanoTek, Inc.

// Package config reads Explorer's settings from the environment, layered
// over the deployment's dotenv files exactly as the Python service did:
// .env overrides everything, the process environment comes next, and
// .env.shared fills in only what is still unset.
package config

import (
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/ElcanoTek/explorer/internal/dotenv"
)

// DevSessionSecret is the placeholder used when EXPLORER_SESSION_SECRET is
// unset. Only development mode (EXPLORER_DEV_MODE=1) starts with it.
const DevSessionSecret = "explorer-dev-session-secret" //nolint:gosec // G101: a public placeholder that Validate refuses, not a credential.

// MaxMessageBytesCeiling is the most EMAIL_MAX_MESSAGE_BYTES may be set to:
// a message is parsed in memory, so the bound has to stay a bound. SES
// accepts at most 40 MB per message.
const MaxMessageBytesCeiling = 1 << 30

// Settings is every knob Explorer reads. Field comments name the variable.
type Settings struct {
	// AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY / AWS_SESSION_TOKEN: static
	// credentials. Blank means the ambient AWS credential chain.
	AWSAccessKeyID     string
	AWSSecretAccessKey string
	AWSSessionToken    string
	AWSRegion          string // AWS_REGION

	Bucket              string // EMAIL_S3_BUCKET
	Prefix              string // EMAIL_S3_PREFIX
	DatePrefixFormat    string // EMAIL_S3_DATE_PREFIX_FORMAT
	MaxDatePrefixDays   int    // EMAIL_S3_MAX_DATE_PREFIX_DAYS
	MaxBodySearchDays   int    // EMAIL_S3_MAX_BODY_SEARCH_DAYS
	HeaderFetchBytes    int    // EMAIL_HEADER_FETCH_BYTES
	SearchJobMaxSeconds int    // EMAIL_SEARCH_JOB_MAX_SECONDS
	// EMAIL_S3_FORCE_PATH_STYLE: bucket in the path, not the host name, for
	// S3-compatible stores (MinIO, LocalStack) behind AWS_ENDPOINT_URL_S3.
	S3ForcePathStyle bool

	// Resource bounds (docs/DEPLOYMENT.md, "Resource limits").
	//
	// EMAIL_MAX_MESSAGE_BYTES: the largest stored message Explorer downloads
	// whole (message view, attachments, body search). Larger objects are
	// refused from their S3 size, before any of the body is read.
	MaxMessageBytes int
	// EMAIL_MAX_ATTACHMENT_BYTES: the largest decoded attachment served.
	MaxAttachmentBytes int
	// EXPLORER_MAX_CONCURRENT_SEARCHES: searches running at once, UI and
	// API together.
	MaxConcurrentSearches int
	// EXPLORER_MAX_SEARCHES_PER_USER: background searches one signed-in
	// person may have running.
	MaxSearchesPerUser int
	// EXPLORER_MAX_API_SEARCHES_PER_TOKEN: searches one API token may have
	// running (Fleet runs several tasks on one token).
	MaxAPISearchesPerToken int

	// Agent search API (/mcp, /api/v1). The web UI is unaffected by these.
	//
	// EMAIL_SENDER_AUTH: "required" (default) returns only mail whose From
	// domain the receiver authenticated, and matches sender filters against
	// the parsed From mailbox; "off" is the forgeable header-text match, for
	// an inbox whose receiver adds no Authentication-Results.
	SenderAuth string
	// EMAIL_AUTHSERV_ID: the receiver's authserv-id in Authentication-Results
	// (default amazonses.com, lower-cased).
	AuthservID string
	// EMAIL_S3_ARCHIVE_PREFIX: where the link-archive lambda writes payloads
	// and manifests under the email prefix; never returned as mail.
	ArchivePrefix string
	// EMAIL_S3_OUTBOX_PREFIX: the client Outbox, where Fleet's sender copies
	// every email it sends as <day>/<id>.eml plus a <day>/<id>.json record
	// (example-config mcp/outbox.py). Beside the inbox prefix, never under
	// it, so inbox search never lists sent mail. Empty turns the Outbox off.
	OutboxPrefix string
	// EXPLORER_API_MAX_SECONDS bounds one API or MCP call (a
	// find_latest_report walks several days within it).
	APIMaxSeconds int
	// EXPLORER_API_TOKEN_DB: the API token database (`explorer token`).
	APITokenDB string

	// EXPLORER_SESSION_SECRET signs the UI cookie (search ownership and the
	// central-login transaction).
	SessionSecret  string
	UICookieSecure bool // EXPLORER_UI_COOKIE_SECURE

	AuthMode string // EXPLORER_AUTH_MODE: "elcano" or "central"

	AuthSigningPubkey          string   // AUTH_SIGNING_PUBKEY
	AuthSigningPreviousPubkeys []string // AUTH_SIGNING_PREVIOUS_PUBKEYS (comma separated)
	AuthLoginURL               string   // AUTH_LOGIN_URL (Elcano mode)
	AuthCookieName             string   // AUTH_COOKIE_NAME (Elcano mode)

	AuthIssuerURL          string // AUTH_ISSUER_URL
	PublicURL              string // EXPLORER_PUBLIC_URL
	AuthClientID           string // AUTH_CLIENT_ID
	AuthClientSecret       string // AUTH_CLIENT_SECRET
	AuthHTTPTimeoutRaw     string // AUTH_HTTP_TIMEOUT_SECONDS (validated by the auth client)
	AuthAllowInsecureHTTP  bool   // AUTH_ALLOW_INSECURE_HTTP (development only)
	AccessDB               string // EXPLORER_ACCESS_DB
	AuthCookieSecure       bool   // EXPLORER_AUTH_COOKIE_SECURE
	SessionIdleSeconds     int    // EXPLORER_SESSION_IDLE_SECONDS
	SessionAbsoluteSeconds int    // EXPLORER_SESSION_ABSOLUTE_SECONDS

	ListenAddr string // EXPLORER_LISTEN_ADDR (default 127.0.0.1:8080)

	// EXPLORER_DEV_MODE: explicit development mode. Validate then accepts
	// the built-in development defaults (no bucket, the placeholder session
	// secret, no signing key, plain-HTTP auth endpoints, non-Secure
	// cookies). Never set on a host that serves real mail.
	DevMode bool
	// EMAIL_S3_ALLOW_WHOLE_BUCKET: the archive really is the whole bucket,
	// so an empty EMAIL_S3_PREFIX is intended and not an oversight.
	AllowWholeBucket bool
}

// Load layers appDir's dotenv files over the process environment and
// parses the result.
func Load(appDir string) (Settings, map[string]string, error) {
	env := dotenv.Layer(appDir, dotenv.Environ())
	s, err := FromEnv(env)
	return s, env, err
}

// Truthy is the set of values every Explorer boolean accepts.
func Truthy(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// FromEnv parses settings from an environment map.
func FromEnv(env map[string]string) (Settings, error) {
	get := func(key, def string) string {
		if v, ok := env[key]; ok {
			return v
		}
		return def
	}
	var errs []string
	num := func(key, def string) int {
		raw := strings.TrimSpace(get(key, def))
		n, err := strconv.Atoi(raw)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s must be an integer (got %q)", key, raw))
			n, _ = strconv.Atoi(def)
		}
		return n
	}
	var previous []string
	for _, k := range strings.Split(get("AUTH_SIGNING_PREVIOUS_PUBKEYS", ""), ",") {
		if k = strings.TrimSpace(k); k != "" {
			previous = append(previous, k)
		}
	}
	s := Settings{
		AWSAccessKeyID:     get("AWS_ACCESS_KEY_ID", ""),
		AWSSecretAccessKey: get("AWS_SECRET_ACCESS_KEY", ""),
		AWSSessionToken:    get("AWS_SESSION_TOKEN", ""),
		AWSRegion:          get("AWS_REGION", "us-east-2"),

		Bucket:              get("EMAIL_S3_BUCKET", ""),
		Prefix:              dirPrefix(get("EMAIL_S3_PREFIX", "emails/")),
		DatePrefixFormat:    get("EMAIL_S3_DATE_PREFIX_FORMAT", "emails/%Y/%m/%d/"),
		MaxDatePrefixDays:   num("EMAIL_S3_MAX_DATE_PREFIX_DAYS", "62"),
		MaxBodySearchDays:   num("EMAIL_S3_MAX_BODY_SEARCH_DAYS", "14"),
		HeaderFetchBytes:    num("EMAIL_HEADER_FETCH_BYTES", "65536"),
		SearchJobMaxSeconds: num("EMAIL_SEARCH_JOB_MAX_SECONDS", "120"),
		S3ForcePathStyle:    Truthy(get("EMAIL_S3_FORCE_PATH_STYLE", "0")),

		MaxMessageBytes:        num("EMAIL_MAX_MESSAGE_BYTES", "134217728"),
		MaxAttachmentBytes:     num("EMAIL_MAX_ATTACHMENT_BYTES", "104857600"),
		MaxConcurrentSearches:  num("EXPLORER_MAX_CONCURRENT_SEARCHES", "8"),
		MaxSearchesPerUser:     num("EXPLORER_MAX_SEARCHES_PER_USER", "2"),
		MaxAPISearchesPerToken: num("EXPLORER_MAX_API_SEARCHES_PER_TOKEN", "4"),

		SenderAuth:    strings.ToLower(strings.TrimSpace(get("EMAIL_SENDER_AUTH", "required"))),
		AuthservID:    strings.ToLower(strings.TrimSpace(get("EMAIL_AUTHSERV_ID", "amazonses.com"))),
		ArchivePrefix: dirPrefix(get("EMAIL_S3_ARCHIVE_PREFIX", "emails/attachments/")),
		OutboxPrefix:  strings.TrimSpace(get("EMAIL_S3_OUTBOX_PREFIX", "outbox/")),
		APIMaxSeconds: num("EXPLORER_API_MAX_SECONDS", "240"),
		APITokenDB:    get("EXPLORER_API_TOKEN_DB", "/var/lib/explorer/api_tokens.db"),

		SessionSecret:  get("EXPLORER_SESSION_SECRET", DevSessionSecret),
		UICookieSecure: Truthy(get("EXPLORER_UI_COOKIE_SECURE", "1")),

		AuthMode: strings.ToLower(strings.TrimSpace(get("EXPLORER_AUTH_MODE", "elcano"))),

		AuthSigningPubkey:          strings.TrimSpace(get("AUTH_SIGNING_PUBKEY", "")),
		AuthSigningPreviousPubkeys: previous,
		AuthLoginURL:               strings.TrimRight(get("AUTH_LOGIN_URL", "https://auth.elcanotek.com"), "/"),
		AuthCookieName:             get("AUTH_COOKIE_NAME", "elcano_auth"),

		AuthIssuerURL:          get("AUTH_ISSUER_URL", ""),
		PublicURL:              get("EXPLORER_PUBLIC_URL", ""),
		AuthClientID:           get("AUTH_CLIENT_ID", "explorer"),
		AuthClientSecret:       get("AUTH_CLIENT_SECRET", ""),
		AuthHTTPTimeoutRaw:     get("AUTH_HTTP_TIMEOUT_SECONDS", "10"),
		AuthAllowInsecureHTTP:  Truthy(get("AUTH_ALLOW_INSECURE_HTTP", "0")),
		AccessDB:               get("EXPLORER_ACCESS_DB", "/var/lib/explorer/access.db"),
		AuthCookieSecure:       Truthy(get("EXPLORER_AUTH_COOKIE_SECURE", "1")),
		SessionIdleSeconds:     num("EXPLORER_SESSION_IDLE_SECONDS", "43200"),
		SessionAbsoluteSeconds: num("EXPLORER_SESSION_ABSOLUTE_SECONDS", "86400"),

		ListenAddr: get("EXPLORER_LISTEN_ADDR", "127.0.0.1:8080"),

		DevMode:          Truthy(get("EXPLORER_DEV_MODE", "0")),
		AllowWholeBucket: Truthy(get("EMAIL_S3_ALLOW_WHOLE_BUCKET", "0")),
	}
	if s.SenderAuth == "" {
		s.SenderAuth = "required"
	}
	if s.SenderAuth != "required" && s.SenderAuth != "off" {
		errs = append(errs, fmt.Sprintf("EMAIL_SENDER_AUTH must be required or off (got %q)", s.SenderAuth))
	}
	if s.AuthservID == "" {
		s.AuthservID = "amazonses.com"
	}
	if _, set := env["EMAIL_S3_OUTBOX_PREFIX"]; !set && len(s.AllowedKeyRoots()) == 0 {
		// The inbox is the whole bucket (both inbox prefixes empty, as an
		// install may predate the Outbox): no room beside it, so the default
		// Outbox stays off rather than refusing to start.
		s.OutboxPrefix = ""
	}
	if s.OutboxPrefix != "" {
		inbox := s.AllowedKeyRoots()
		switch {
		case !strings.HasSuffix(s.OutboxPrefix, "/"):
			errs = append(errs, fmt.Sprintf("EMAIL_S3_OUTBOX_PREFIX must end with / (got %q)", s.OutboxPrefix))
		case len(inbox) == 0 || slices.ContainsFunc(inbox, func(r string) bool {
			return strings.HasPrefix(r, s.OutboxPrefix) || strings.HasPrefix(s.OutboxPrefix, r)
		}):
			errs = append(errs, fmt.Sprintf("EMAIL_S3_OUTBOX_PREFIX %q must not overlap the inbox prefixes %v "+
				"(set it empty to turn the Outbox off)", s.OutboxPrefix, inbox))
		}
	}
	if s.APIMaxSeconds <= 0 {
		errs = append(errs, "EXPLORER_API_MAX_SECONDS must be positive")
	}
	if s.HeaderFetchBytes <= 0 {
		errs = append(errs, "EMAIL_HEADER_FETCH_BYTES must be positive")
	}
	if s.SearchJobMaxSeconds <= 0 {
		errs = append(errs, "EMAIL_SEARCH_JOB_MAX_SECONDS must be positive")
	}
	for _, b := range []struct {
		name     string
		value    int
		min, max int
	}{
		{"EMAIL_MAX_MESSAGE_BYTES", s.MaxMessageBytes, 1, MaxMessageBytesCeiling},
		{"EMAIL_MAX_ATTACHMENT_BYTES", s.MaxAttachmentBytes, 1, MaxMessageBytesCeiling},
		{"EXPLORER_MAX_CONCURRENT_SEARCHES", s.MaxConcurrentSearches, 1, 256},
		{"EXPLORER_MAX_SEARCHES_PER_USER", s.MaxSearchesPerUser, 1, 256},
		{"EXPLORER_MAX_API_SEARCHES_PER_TOKEN", s.MaxAPISearchesPerToken, 1, 256},
	} {
		if b.value < b.min || b.value > b.max {
			errs = append(errs, fmt.Sprintf("%s must be from %d to %d (got %d)", b.name, b.min, b.max, b.value))
		}
	}
	if len(errs) > 0 {
		return s, fmt.Errorf("invalid configuration: %s", strings.Join(errs, "; "))
	}
	return s, nil
}

// LoadFiles reads the configuration the service will run with from appDir's
// dotenv files alone: the systemd unit passes the service nothing else, so
// the environment of whoever runs the check (root, in `explorer update`)
// must not leak into the verdict.
func LoadFiles(appDir string) (Settings, error) {
	return FromEnv(dotenv.Layer(appDir, map[string]string{}))
}

// CheckFiles is LoadFiles followed by Validate: the question "would the
// service start with what is in appDir right now?".
func CheckFiles(appDir string) error {
	s, err := LoadFiles(appDir)
	if err != nil {
		return err
	}
	return s.Validate()
}

// AppDir is where the service reads its dotenv files: EXPLORER_APP_DIR, or
// the working directory (the systemd unit sets /opt/explorer).
func AppDir() string {
	if d := os.Getenv("EXPLORER_APP_DIR"); d != "" {
		return d
	}
	if wd, err := os.Getwd(); err == nil {
		return wd
	}
	return "."
}

// SigningKeys is AUTH_SIGNING_PUBKEY followed by any previous keys.
func (s Settings) SigningKeys() []string {
	var keys []string
	if s.AuthSigningPubkey != "" {
		keys = append(keys, s.AuthSigningPubkey)
	}
	return append(keys, s.AuthSigningPreviousPubkeys...)
}

// dirPrefix is a non-empty key prefix as a directory: "clientA" becomes
// "clientA/", so the boundary never admits a sibling such as
// "clientA_other/" in a shared bucket. Empty stays empty.
func dirPrefix(p string) string {
	if p != "" && !strings.HasSuffix(p, "/") {
		return p + "/"
	}
	return p
}

// AllowedEmailKey reports whether key may be opened or listed as a message:
// under an inbox root (AllowedKeyRoots) but not in the link archive
// (ArchivePrefix, which sits under the inbox prefix and holds no mail), or a
// sent .eml under the Outbox. Every s3_key boundary (web, API) and every
// inbox listing asks this one question.
func (s Settings) AllowedEmailKey(key string) bool {
	if s.ArchivePrefix != "" && strings.HasPrefix(key, s.ArchivePrefix) {
		return false
	}
	if s.OutboxPrefix != "" && strings.HasPrefix(key, s.OutboxPrefix) {
		return strings.HasSuffix(key, ".eml")
	}
	roots := s.AllowedKeyRoots()
	if len(roots) == 0 {
		return true
	}
	for _, root := range roots {
		if strings.HasPrefix(key, root) {
			return true
		}
	}
	return false
}

// AllowedKeyRoots are the S3 key prefixes Explorer may read: the archive
// prefix and the literal head of the date-partition format.
func (s Settings) AllowedKeyRoots() []string {
	seen := map[string]bool{}
	var roots []string
	for _, r := range []string{s.Prefix, strings.SplitN(s.DatePrefixFormat, "%", 2)[0]} {
		if r != "" && !seen[r] {
			seen[r] = true
			roots = append(roots, r)
		}
	}
	return roots
}
