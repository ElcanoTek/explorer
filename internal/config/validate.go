// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 ElcanoTek, Inc.

package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/ElcanoTek/explorer/internal/centralauth"
)

// ExitConfig is the exit status of `explorer serve` when the configuration
// is refused (sysexits' EX_CONFIG). The systemd unit does not restart on it:
// a configuration fault is fixed by an operator, not by trying again.
const ExitConfig = 78

// MinSessionSecretBytes is the shortest EXPLORER_SESSION_SECRET accepted
// outside development mode (`openssl rand -hex 32` is 64).
const MinSessionSecretBytes = 32

// placeholderBuckets are bucket names that only ever came from an example,
// never from a deployment's own configuration.
//
// The Python service's old built-in default is deliberately not listed: it
// is also the real, explicitly configured bucket of a production deployment,
// and a bucket cannot be renamed. This service has no built-in default, so
// an unset EMAIL_S3_BUCKET is still refused as "not set".
var placeholderBuckets = map[string]bool{
	"my-email-archive": true, // .env.example and the docs
	"your-bucket":      true,
	"your-bucket-name": true,
	"example-bucket":   true,
	"changeme":         true,
}

// placeholderSecrets are session secrets copied from documentation.
var placeholderSecrets = map[string]bool{
	DevSessionSecret: true,
	"changeme":       true, "change-me": true, "change_me": true,
	"secret": true, "your-session-secret": true, "replace-me": true,
}

var (
	bucketRE = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
	regionRE = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)+$`)
	cookieRE = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
)

// ValidationErrors is every reason a configuration was refused. Each entry names
// the variable and the rule; none carries a value, so the list is safe to
// log and to show in a terminal.
type ValidationErrors []string

func (p ValidationErrors) Error() string {
	return "invalid configuration: " + strings.Join(p, "; ")
}

// Validate is the startup gate: `explorer serve` refuses to run unless it
// returns nil, and `explorer update` / `explorer restart` run it before they
// touch the running service.
//
// A deployment must say everything load-bearing itself. A missing bucket, a
// placeholder or short session secret, an unbounded S3 key scope, a missing
// or malformed signing key, plain-HTTP auth endpoints and non-Secure cookies
// are refused. EXPLORER_DEV_MODE=1 (development only, never on a host that
// serves real mail) relaxes exactly those deployment checks so a laptop can
// run `explorer serve` with nothing configured; checks that would be wrong
// anywhere (an unknown auth mode, half a credential pair, out-of-range
// numbers) apply in both.
func (s Settings) Validate() error {
	var p ValidationErrors
	add := func(format string, args ...any) { p = append(p, fmt.Sprintf(format, args...)) }
	s.validateEverywhere(add)
	s.validateCentral(add)
	if !s.DevMode {
		s.validateStorage(add)
		s.validateSession(add)
		s.validateAuth(add)
		if s.AuthMode == "central" {
			p = append(p, stateFileProblems("EXPLORER_ACCESS_DB", s.AccessDB)...)
		}
		p = append(p, stateFileProblems("EXPLORER_API_TOKEN_DB", s.APITokenDB)...)
	}
	if len(p) > 0 {
		return p
	}
	return nil
}

type addProblem func(format string, args ...any)

// validateEverywhere holds the rules that apply in development mode too.
func (s Settings) validateEverywhere(add addProblem) {
	if s.AuthMode != "elcano" && s.AuthMode != "central" {
		add(`EXPLORER_AUTH_MODE must be "elcano" or "central"`)
	}
	id, secret := strings.TrimSpace(s.AWSAccessKeyID) != "", strings.TrimSpace(s.AWSSecretAccessKey) != ""
	switch {
	case id != secret:
		add("AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY must be set together, " +
			"or both left blank to use the AWS credential chain (instance role, AWS_PROFILE)")
	case !id && strings.TrimSpace(s.AWSSessionToken) != "":
		add("AWS_SESSION_TOKEN is set without AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY")
	}
	if !regionRE.MatchString(s.AWSRegion) {
		add("AWS_REGION must be an AWS region name such as us-east-2")
	}
	for _, n := range []struct {
		name     string
		value    int
		min, max int
	}{
		{"EMAIL_S3_MAX_DATE_PREFIX_DAYS", s.MaxDatePrefixDays, 1, 3660},
		{"EMAIL_S3_MAX_BODY_SEARCH_DAYS", s.MaxBodySearchDays, 1, 3660},
		{"EMAIL_HEADER_FETCH_BYTES", s.HeaderFetchBytes, 512, 16 << 20},
		{"EMAIL_SEARCH_JOB_MAX_SECONDS", s.SearchJobMaxSeconds, 1, 3600},
		{"EXPLORER_API_MAX_SECONDS", s.APIMaxSeconds, 1, 3600},
		{"EXPLORER_SESSION_IDLE_SECONDS", s.SessionIdleSeconds, 60, 400 * 86400},
		{"EXPLORER_SESSION_ABSOLUTE_SECONDS", s.SessionAbsoluteSeconds, 60, 400 * 86400},
	} {
		if n.value < n.min || n.value > n.max {
			add("%s must be from %d to %d (got %d)", n.name, n.min, n.max, n.value)
		}
	}
	if s.SessionIdleSeconds > s.SessionAbsoluteSeconds {
		add("EXPLORER_SESSION_IDLE_SECONDS may not exceed EXPLORER_SESSION_ABSOLUTE_SECONDS")
	}
	if !listenAddrOK(s.ListenAddr) {
		add("EXPLORER_LISTEN_ADDR must be host:port with a port from 1 to 65535, such as 127.0.0.1:8080")
	}
	if s.AuthMode == "elcano" && !cookieRE.MatchString(s.AuthCookieName) {
		add("AUTH_COOKIE_NAME must be a cookie name (letters, digits, _ . -)")
	}
}

// validateStorage: which bucket, and how much of it.
func (s Settings) validateStorage(add addProblem) {
	switch {
	case s.Bucket == "":
		add("EMAIL_S3_BUCKET is not set")
	case placeholderBuckets[strings.ToLower(s.Bucket)]:
		add("EMAIL_S3_BUCKET is still an example value; set this deployment's bucket")
	case !bucketRE.MatchString(s.Bucket) || strings.Contains(s.Bucket, ".."):
		add("EMAIL_S3_BUCKET is not a valid S3 bucket name")
	}
	if !s.AllowWholeBucket {
		// The prefixes are the boundary on which keys may be listed and
		// opened; empty ones make it the whole bucket.
		if s.Prefix == "" {
			add("EMAIL_S3_PREFIX is empty, which would let Explorer list the whole bucket; " +
				"set the archive prefix (or EMAIL_S3_ALLOW_WHOLE_BUCKET=1 if the mail really is at the bucket root)")
		}
		if s.DatePrefixFormat != "" && strings.SplitN(s.DatePrefixFormat, "%", 2)[0] == "" {
			add("EMAIL_S3_DATE_PREFIX_FORMAT must start with a literal prefix such as emails/ " +
				"(or set EMAIL_S3_ALLOW_WHOLE_BUCKET=1)")
		}
	}
	for _, v := range []struct{ name, value string }{{"EMAIL_S3_PREFIX", s.Prefix}, {"EMAIL_S3_DATE_PREFIX_FORMAT", s.DatePrefixFormat}} {
		if strings.HasPrefix(v.value, "/") {
			add("%s must not start with /", v.name)
		}
	}
}

// validateSession: the cookie-signing secret and the development switches.
func (s Settings) validateSession(add addProblem) {
	switch {
	case s.SessionSecret == "":
		add("EXPLORER_SESSION_SECRET is not set; generate one with: openssl rand -hex 32")
	case placeholderSecrets[strings.ToLower(strings.TrimSpace(s.SessionSecret))]:
		add("EXPLORER_SESSION_SECRET is a placeholder; generate one with: openssl rand -hex 32")
	case len(s.SessionSecret) < MinSessionSecretBytes:
		add("EXPLORER_SESSION_SECRET is shorter than %d bytes; generate one with: openssl rand -hex 32", MinSessionSecretBytes)
	case distinctBytes(s.SessionSecret) < 10:
		add("EXPLORER_SESSION_SECRET is not random enough; generate one with: openssl rand -hex 32")
	}
	if !s.UICookieSecure {
		add("EXPLORER_UI_COOKIE_SECURE must stay on outside development mode")
	}
	if s.AuthAllowInsecureHTTP {
		add("AUTH_ALLOW_INSECURE_HTTP is for development only; remove it")
	}
}

// validateAuth: Elcano mode's verification key and login URL. Central mode
// is validateCentral.
func (s Settings) validateAuth(add addProblem) {
	if s.AuthMode != "elcano" {
		return
	}
	if s.AuthSigningPubkey == "" {
		add("AUTH_SIGNING_PUBKEY is not set; it is the auth service's public key (run 'auth pubkey' on the auth host)")
	} else if !ed25519Key(s.AuthSigningPubkey) {
		add("AUTH_SIGNING_PUBKEY must hold base64 32-byte Ed25519 public keys")
	}
	for _, k := range s.AuthSigningPreviousPubkeys {
		if !ed25519Key(k) {
			add("AUTH_SIGNING_PREVIOUS_PUBKEYS must hold base64 32-byte Ed25519 public keys")
			break
		}
	}
	if !httpsURL(s.AuthLoginURL) {
		add("AUTH_LOGIN_URL must be an https:// URL")
	}
}

// validateCentral is everything the central provider refuses when the
// service builds it (web.newCentralProvider): the auth client's own rules
// for the issuer and public origins, client id, client secret and HTTP
// timeout (centralauth.ValidateClientSettings, the function NewClient
// itself runs), the signing keys, the cookie and session-secret rules, and
// the access database path. It applies in development mode too, because
// the provider applies it there: a configuration this gate accepts must
// never be one the service then fails to start on.
func (s Settings) validateCentral(add addProblem) {
	if s.AuthMode != "central" {
		return
	}
	for _, err := range centralauth.ValidateClientSettings(centralauth.ClientOptions{
		IssuerURL: s.AuthIssuerURL, PublicURL: s.PublicURL, ClientID: s.AuthClientID, ClientSecret: s.AuthClientSecret,
		TimeoutRaw: s.AuthHTTPTimeoutRaw, AllowInsecureHTTP: s.AuthAllowInsecureHTTP,
	}) {
		add("%s", err.Error())
	}
	if err := centralauth.RequireSigningKeys(s.SigningKeys()); err != nil {
		add("%s", err.Error())
	}
	if s.AccessDB == "" || strings.ContainsAny(s.AccessDB, "?#") {
		add("EXPLORER_ACCESS_DB must be a file path")
	}
	if !s.DevMode {
		// The deployment rules already demand Secure cookies and a real
		// session secret, more strictly than the provider does.
		if !s.AuthCookieSecure {
			add("EXPLORER_AUTH_COOKIE_SECURE must stay on outside development mode")
		}
		return
	}
	if (!s.AuthCookieSecure || !s.UICookieSecure) && !s.AuthAllowInsecureHTTP {
		add("central mode needs Secure app and UI cookies (EXPLORER_AUTH_COOKIE_SECURE, EXPLORER_UI_COOKIE_SECURE) " +
			"unless AUTH_ALLOW_INSECURE_HTTP=1")
	}
	if s.SessionSecret == "" || s.SessionSecret == DevSessionSecret {
		add("central mode needs a generated EXPLORER_SESSION_SECRET, in development mode too: openssl rand -hex 32")
	}
}

func ed25519Key(k string) bool {
	raw, err := base64.StdEncoding.DecodeString(k)
	return err == nil && len(raw) == 32
}

// listenAddrOK reports whether addr is something the service can listen on
// and be found at: host:port with a numeric port from 1 to 65535.
// net.SplitHostPort alone accepts 127.0.0.1:99999, which only fails when the
// socket is opened, after a restart has already stopped the running service.
// Port 0 (any free port) is refused too: the proxy and the health check
// need to know where the service is.
func listenAddrOK(addr string) bool {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || strings.ContainsAny(host, " /") {
		return false
	}
	if port == "" || len(port) > 5 || strings.Trim(port, "0123456789") != "" {
		return false // empty, signed, spaced, or a service name
	}
	n, err := strconv.Atoi(port)
	return err == nil && n >= 1 && n <= 65535
}

func distinctBytes(s string) int {
	seen := map[byte]bool{}
	for i := 0; i < len(s); i++ {
		seen[s[i]] = true
	}
	return len(seen)
}

func httpsURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil
}

// stateFileProblems checks where a database that holds sessions, the access
// list or token hashes lives: an explicit absolute path, in a directory
// that is not a link and that only its owner (and at most its group, for
// reading) can use, and a file nobody else can read. The directory is
// created 0700 at startup when it does not exist yet; whether the service
// account can write there is proven then, by opening the database.
func stateFileProblems(name, path string) ValidationErrors {
	var p ValidationErrors
	if path == "" || !filepath.IsAbs(path) || strings.ContainsAny(path, "?#") {
		return ValidationErrors{name + " must be an absolute file path"}
	}
	dir := filepath.Dir(path)
	switch st, err := os.Lstat(dir); {
	case os.IsNotExist(err), os.IsPermission(err):
		// Not there yet, or private to the service account and this is an
		// operator's shell: nothing to judge.
	case err != nil:
		p = append(p, fmt.Sprintf("%s: its directory cannot be inspected (%s)", name, errKind(err)))
	case !st.IsDir():
		p = append(p, name+": its parent is not a directory (or is a symbolic link)")
	case st.Mode().Perm()&0o022 != 0:
		p = append(p, name+": its directory is writable by group or others; it must be private to the service account (chmod 700)")
	}
	switch st, err := os.Lstat(path); {
	case os.IsNotExist(err), os.IsPermission(err):
	case err != nil:
		p = append(p, fmt.Sprintf("%s cannot be inspected (%s)", name, errKind(err)))
	case !st.Mode().IsRegular():
		p = append(p, name+" is not a regular file")
	case st.Mode().Perm()&0o027 != 0:
		p = append(p, name+" is readable or writable by others; it must be private to the service account (chmod 600)")
	}
	return p
}

// errKind is an error without the path the standard library puts in it.
func errKind(err error) string {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err.Error()
	}
	return "unreadable"
}
