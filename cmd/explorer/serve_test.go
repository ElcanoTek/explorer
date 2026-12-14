// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 ElcanoTek, Inc.

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ElcanoTek/explorer/internal/config"
)

const (
	servePubkey = "11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="
	serveSecret = "5f1c0e9a7b3d4426819fa0c2de7b6453a1f09e8d7c6b5a4938271605f4e3d2c1"
)

// deployment writes dir/.env for a complete Elcano-mode deployment, with
// extra lines appended (a later line wins). Every setting the checks read
// is written, so the developer's or CI's own environment cannot decide a
// test: .env overrides the process environment.
func deployment(t *testing.T, extra string) string {
	t.Helper()
	dir := t.TempDir()
	text := "EXPLORER_DEV_MODE=0\nEXPLORER_AUTH_MODE=elcano\nEMAIL_S3_BUCKET=acme-mail-archive\n" +
		"EMAIL_S3_PREFIX=emails/\nEMAIL_S3_DATE_PREFIX_FORMAT=emails/%Y/%m/%d/\nEMAIL_S3_ALLOW_WHOLE_BUCKET=0\n" +
		"AWS_REGION=us-east-2\nAWS_ACCESS_KEY_ID=\nAWS_SECRET_ACCESS_KEY=\nAWS_SESSION_TOKEN=\n" +
		"AUTH_SIGNING_PUBKEY=" + servePubkey + "\nAUTH_SIGNING_PREVIOUS_PUBKEYS=\nAUTH_LOGIN_URL=https://auth.example.com\n" +
		"AUTH_COOKIE_NAME=elcano_auth\nAUTH_ALLOW_INSECURE_HTTP=0\nEXPLORER_UI_COOKIE_SECURE=1\n" +
		"EXPLORER_SESSION_SECRET=" + serveSecret + "\nEXPLORER_LISTEN_ADDR=127.0.0.1:8080\n" +
		"EXPLORER_API_TOKEN_DB=" + filepath.Join(dir, "state", "api_tokens.db") + "\n" +
		"EXPLORER_ACCESS_DB=" + filepath.Join(dir, "state", "access.db") + "\n" + extra
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("EXPLORER_APP_DIR", dir)
	return dir
}

func checkConfigIn(t *testing.T, extra string) (int, string, string) {
	t.Helper()
	deployment(t, extra)
	var out, errb bytes.Buffer
	code := checkConfig(&out, &errb)
	return code, out.String(), errb.String()
}

func TestCheckConfigAcceptsACompleteDeployment(t *testing.T) {
	code, out, errOut := checkConfigIn(t, "")
	if code != 0 || !strings.Contains(out, "configuration ok (auth mode elcano; deployment checks passed)") || errOut != "" {
		t.Fatalf("code %d\nstdout %q\nstderr %q", code, out, errOut)
	}
}

// Each of these used to start a half-working service; now the start is
// refused with the sysexits configuration status and one line per problem.
func TestServeRefusesUnsafeConfiguration(t *testing.T) {
	central := "EXPLORER_AUTH_MODE=central\nAUTH_ISSUER_URL=https://auth.example.com\nEXPLORER_PUBLIC_URL=https://explorer.example.com\n" +
		"AUTH_CLIENT_ID=explorer\nAUTH_CLIENT_SECRET=" + serveSecret + "\nAUTH_HTTP_TIMEOUT_SECONDS=10\nEXPLORER_AUTH_COOKIE_SECURE=1\n"
	if code, _, errOut := checkConfigIn(t, central); code != 0 {
		t.Fatalf("a complete central deployment was refused: %s", errOut)
	}
	for name, tc := range map[string]struct{ extra, want string }{
		"no bucket":              {"EMAIL_S3_BUCKET=\n", "EMAIL_S3_BUCKET is not set"},
		"python default bucket":  {"EMAIL_S3_BUCKET=victoria-email-inbox\n", "EMAIL_S3_BUCKET is still an example value"},
		"default session secret": {"EXPLORER_SESSION_SECRET=explorer-dev-session-secret\n", "EXPLORER_SESSION_SECRET is a placeholder"},
		"blank session secret":   {"EXPLORER_SESSION_SECRET=\n", "EXPLORER_SESSION_SECRET is not set"},
		"empty prefix":           {"EMAIL_S3_PREFIX=\n", "EMAIL_S3_PREFIX is empty"},
		"unknown auth mode":      {"EXPLORER_AUTH_MODE=local\n", "EXPLORER_AUTH_MODE must be"},
		"elcano without a key":   {"AUTH_SIGNING_PUBKEY=\n", "AUTH_SIGNING_PUBKEY is not set"},
		"malformed key":          {"AUTH_SIGNING_PUBKEY=zzzz\n", "AUTH_SIGNING_PUBKEY must hold"},
		"insecure cookie":        {"EXPLORER_UI_COOKIE_SECURE=0\n", "EXPLORER_UI_COOKIE_SECURE must stay on"},
		"http login URL":         {"AUTH_LOGIN_URL=http://auth.example.com\n", "AUTH_LOGIN_URL must be an https:// URL"},
		"half a credential pair": {"AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n", "must be set together"},
		"central, nothing else":  {"EXPLORER_AUTH_MODE=central\n", "AUTH_ISSUER_URL must be an HTTPS origin"},
		// What the central auth client refuses is refused here, with the
		// configuration status, not discovered after the service is stopped.
		"central, short client secret":  {central + "AUTH_CLIENT_SECRET=abc\n", "AUTH_CLIENT_SECRET must contain at least 32 bytes"},
		"central, issuer with a path":   {central + "AUTH_ISSUER_URL=https://auth.example.com/realms/acme\n", "AUTH_ISSUER_URL must be an HTTPS origin without a path or query"},
		"central, public URL path":      {central + "EXPLORER_PUBLIC_URL=https://explorer.example.com/app\n", "EXPLORER_PUBLIC_URL must be an HTTPS origin without a path or query"},
		"central, bad HTTP timeout":     {central + "AUTH_HTTP_TIMEOUT_SECONDS=soon\n", "AUTH_HTTP_TIMEOUT_SECONDS must be a number"},
		"central, endless HTTP timeout": {central + "AUTH_HTTP_TIMEOUT_SECONDS=600\n", "AUTH_HTTP_TIMEOUT_SECONDS must be between 0 and 60"},
		"port out of range":             {"EXPLORER_LISTEN_ADDR=127.0.0.1:99999\n", "EXPLORER_LISTEN_ADDR must be host:port with a port from 1 to 65535"},
		"port zero":                     {"EXPLORER_LISTEN_ADDR=127.0.0.1:0\n", "EXPLORER_LISTEN_ADDR must be host:port with a port from 1 to 65535"},
		"port not a number":             {"EXPLORER_LISTEN_ADDR=127.0.0.1:http\n", "EXPLORER_LISTEN_ADDR must be host:port with a port from 1 to 65535"},
		"not a number":                  {"EMAIL_SEARCH_JOB_MAX_SECONDS=soon\n", "EMAIL_SEARCH_JOB_MAX_SECONDS must be an integer"},
		"out of range":                  {"EMAIL_S3_MAX_DATE_PREFIX_DAYS=0\n", "EMAIL_S3_MAX_DATE_PREFIX_DAYS must be from 1"},
	} {
		t.Run(name, func(t *testing.T) {
			code, out, errOut := checkConfigIn(t, tc.extra)
			if code != config.ExitConfig || out != "" || !strings.Contains(errOut, "  - ") || !strings.Contains(errOut, tc.want) {
				t.Fatalf("--check-config: code %d\nstdout %q\nstderr %q", code, out, errOut)
			}
			// The same verdict from the real start: it returns before it
			// builds the service or opens a socket.
			if code := run([]string{"serve"}); code != config.ExitConfig {
				t.Fatalf("explorer serve exited %d, want %d", code, config.ExitConfig)
			}
		})
	}
}

func TestServeRefusesAnUnconfiguredDirectory(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("EXPLORER_APP_DIR", dir)
	for _, k := range []string{"EXPLORER_DEV_MODE", "EMAIL_S3_BUCKET", "EXPLORER_SESSION_SECRET", "AUTH_SIGNING_PUBKEY"} {
		t.Setenv(k, "")
	}
	if code := run([]string{"serve"}); code != config.ExitConfig {
		t.Fatalf("explorer serve with nothing configured exited %d", code)
	}
}

// Problems name settings; the values, secret or not, stay out of the output.
func TestRefusalDoesNotPrintSecrets(t *testing.T) {
	code, out, errOut := checkConfigIn(t, "EXPLORER_SESSION_SECRET=hunter2-too-short\n"+
		"AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\nAUTH_SIGNING_PUBKEY=c2VjcmV0LWxvb2tpbmctdmFsdWU=\n")
	if code != config.ExitConfig {
		t.Fatalf("code %d", code)
	}
	for _, secret := range []string{"hunter2", "wJalrXUtnFEMI", "c2VjcmV0LWxvb2tpbmctdmFsdWU"} {
		if strings.Contains(out+errOut, secret) {
			t.Errorf("output repeats %q:\n%s", secret, errOut)
		}
	}
}

// Development defaults need the explicit switch, and the verdict says so.
func TestDevelopmentModeMustBeAskedFor(t *testing.T) {
	bare := "EMAIL_S3_BUCKET=\nEXPLORER_SESSION_SECRET=explorer-dev-session-secret\nAUTH_SIGNING_PUBKEY=\n" +
		"EXPLORER_UI_COOKIE_SECURE=0\nAUTH_LOGIN_URL=http://localhost:9000\n"
	if code, _, _ := checkConfigIn(t, bare); code != config.ExitConfig {
		t.Fatalf("development defaults accepted without EXPLORER_DEV_MODE: %d", code)
	}
	code, out, errOut := checkConfigIn(t, bare+"EXPLORER_DEV_MODE=1\n")
	if code != 0 || !strings.Contains(out, "DEVELOPMENT MODE") {
		t.Fatalf("development mode: code %d\nstdout %q\nstderr %q", code, out, errOut)
	}
	// Development mode is not a way around what is wrong everywhere.
	if code, _, errOut := checkConfigIn(t, bare+"EXPLORER_DEV_MODE=1\nEXPLORER_AUTH_MODE=ldap\n"); code != config.ExitConfig ||
		!strings.Contains(errOut, "EXPLORER_AUTH_MODE must be") {
		t.Fatalf("development mode accepted an unknown auth mode: %d %q", code, errOut)
	}
}

func TestServeArguments(t *testing.T) {
	deployment(t, "")
	if code := run([]string{"serve", "--check-config"}); code != 0 {
		t.Fatalf("serve --check-config: %d", code)
	}
	if code := run([]string{"serve", "--help"}); code != 0 {
		t.Fatalf("serve --help: %d", code)
	}
	for _, args := range [][]string{{"serve", "--port=1"}, {"serve", "--check-config", "extra"}} {
		if code := run(args); code != 2 {
			t.Fatalf("%v: exit %d, want 2", args, code)
		}
	}
}
