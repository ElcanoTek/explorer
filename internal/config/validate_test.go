// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 ElcanoTek, Inc.

package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	testPubkey  = "11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="
	testSecret  = "5f1c0e9a7b3d4426819fa0c2de7b6453a1f09e8d7c6b5a4938271605f4e3d2c1"
	testAWSKey  = "AKIAIOSFODNN7EXAMPLE"
	testAWSPass = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
	testClient  = "client-secret-0f9e8d7c6b5a49382716"
)

// elcanoEnv is a complete Elcano-mode deployment; state files live in dir.
func elcanoEnv(dir string) map[string]string {
	return map[string]string{
		"EXPLORER_AUTH_MODE":      "elcano",
		"EMAIL_S3_BUCKET":         "acme-mail-archive",
		"AUTH_SIGNING_PUBKEY":     testPubkey,
		"AUTH_LOGIN_URL":          "https://auth.example.com",
		"EXPLORER_SESSION_SECRET": testSecret,
		"EXPLORER_API_TOKEN_DB":   filepath.Join(dir, "state", "api_tokens.db"),
		"EXPLORER_ACCESS_DB":      filepath.Join(dir, "state", "access.db"),
	}
}

// centralEnv is a complete central-mode deployment.
func centralEnv(dir string) map[string]string {
	env := elcanoEnv(dir)
	for k, v := range map[string]string{
		"EXPLORER_AUTH_MODE":  "central",
		"AUTH_ISSUER_URL":     "https://auth.example.com",
		"EXPLORER_PUBLIC_URL": "https://explorer.example.com",
		"AUTH_CLIENT_ID":      "explorer",
		"AUTH_CLIENT_SECRET":  testClient,
	} {
		env[k] = v
	}
	return env
}

func with(env map[string]string, changes ...string) map[string]string {
	out := map[string]string{}
	for k, v := range env {
		out[k] = v
	}
	for i := 0; i+1 < len(changes); i += 2 {
		if changes[i+1] == "<unset>" {
			delete(out, changes[i])
		} else {
			out[changes[i]] = changes[i+1]
		}
	}
	return out
}

func validate(t *testing.T, env map[string]string) error {
	t.Helper()
	s, err := FromEnv(env)
	if err != nil {
		return err
	}
	return s.Validate()
}

func TestCompleteDeploymentsAreAccepted(t *testing.T) {
	dir := t.TempDir()
	for name, env := range map[string]map[string]string{
		"elcano":  elcanoEnv(dir),
		"central": centralEnv(dir),
		"static credentials": with(elcanoEnv(dir), "AWS_ACCESS_KEY_ID", testAWSKey, "AWS_SECRET_ACCESS_KEY", testAWSPass,
			"AWS_SESSION_TOKEN", "token"),
		"previous signing keys": with(elcanoEnv(dir), "AUTH_SIGNING_PREVIOUS_PUBKEYS", testPubkey+", "+testPubkey),
		"no date partitions":    with(elcanoEnv(dir), "EMAIL_S3_DATE_PREFIX_FORMAT", ""),
		"whole bucket, said so": with(elcanoEnv(dir), "EMAIL_S3_PREFIX", "", "EMAIL_S3_DATE_PREFIX_FORMAT", "",
			"EMAIL_S3_ALLOW_WHOLE_BUCKET", "1"),
		"dotted bucket": with(elcanoEnv(dir), "EMAIL_S3_BUCKET", "mail.archive.example"),
	} {
		if err := validate(t, env); err != nil {
			t.Errorf("%s: refused: %v", name, err)
		}
	}
}

// Every setting a deployment must say for itself: absent, malformed,
// contradictory or still a development default is refused, and the message
// names the variable.
func TestUnsafeOrIncompleteDeploymentsAreRefused(t *testing.T) {
	dir := t.TempDir()
	elcano, central := elcanoEnv(dir), centralEnv(dir)
	for name, tc := range map[string]struct {
		env  map[string]string
		want string
	}{
		// Auth mode.
		"unknown auth mode":   {with(elcano, "EXPLORER_AUTH_MODE", "ldap"), "EXPLORER_AUTH_MODE must be"},
		"local is not a mode": {with(elcano, "EXPLORER_AUTH_MODE", "local"), "EXPLORER_AUTH_MODE must be"},
		"blank auth mode":     {with(elcano, "EXPLORER_AUTH_MODE", " "), "EXPLORER_AUTH_MODE must be"},

		// Bucket and key scope.
		"no bucket":             {with(elcano, "EMAIL_S3_BUCKET", "<unset>"), "EMAIL_S3_BUCKET is not set"},
		"blank bucket":          {with(elcano, "EMAIL_S3_BUCKET", ""), "EMAIL_S3_BUCKET is not set"},
		"python default bucket": {with(elcano, "EMAIL_S3_BUCKET", "victoria-email-inbox"), "EMAIL_S3_BUCKET is still an example value"},
		"example bucket":        {with(elcano, "EMAIL_S3_BUCKET", "my-email-archive"), "EMAIL_S3_BUCKET is still an example value"},
		"bucket as a URL":       {with(elcano, "EMAIL_S3_BUCKET", "s3://acme-mail"), "EMAIL_S3_BUCKET is not a valid S3 bucket name"},
		"bucket in capitals":    {with(elcano, "EMAIL_S3_BUCKET", "Acme-Mail"), "EMAIL_S3_BUCKET is not a valid S3 bucket name"},
		"empty prefix":          {with(elcano, "EMAIL_S3_PREFIX", ""), "EMAIL_S3_PREFIX is empty"},
		"empty prefix and format": {with(elcano, "EMAIL_S3_PREFIX", "", "EMAIL_S3_DATE_PREFIX_FORMAT", ""),
			"EMAIL_S3_PREFIX is empty"},
		"rootless date format": {with(elcano, "EMAIL_S3_DATE_PREFIX_FORMAT", "%Y/%m/%d/"), "EMAIL_S3_DATE_PREFIX_FORMAT must start with a literal prefix"},
		"absolute prefix":      {with(elcano, "EMAIL_S3_PREFIX", "/emails/"), "EMAIL_S3_PREFIX must not start with /"},
		"bad region":           {with(elcano, "AWS_REGION", "Ohio"), "AWS_REGION must be"},
		"blank region":         {with(elcano, "AWS_REGION", ""), "AWS_REGION must be"},

		// Credentials: the provider chain (both blank) or a complete pair.
		"access key only": {with(elcano, "AWS_ACCESS_KEY_ID", testAWSKey), "must be set together"},
		"secret key only": {with(elcano, "AWS_SECRET_ACCESS_KEY", testAWSPass), "must be set together"},
		"token only":      {with(elcano, "AWS_SESSION_TOKEN", "token"), "AWS_SESSION_TOKEN is set without"},

		// Session secret.
		"default session secret": {with(elcano, "EXPLORER_SESSION_SECRET", "<unset>"), "EXPLORER_SESSION_SECRET is a placeholder"},
		"dev session secret":     {with(elcano, "EXPLORER_SESSION_SECRET", DevSessionSecret), "EXPLORER_SESSION_SECRET is a placeholder"},
		"blank session secret":   {with(elcano, "EXPLORER_SESSION_SECRET", ""), "EXPLORER_SESSION_SECRET is not set"},
		"short session secret":   {with(elcano, "EXPLORER_SESSION_SECRET", "abc123def456"), "EXPLORER_SESSION_SECRET is shorter than 32 bytes"},
		"repeated session secret": {with(elcano, "EXPLORER_SESSION_SECRET", strings.Repeat("ab", 32)),
			"EXPLORER_SESSION_SECRET is not random enough"},
		"changeme session secret": {with(elcano, "EXPLORER_SESSION_SECRET", "ChangeMe"), "EXPLORER_SESSION_SECRET is a placeholder"},

		// Cookies and development switches.
		"insecure UI cookie":  {with(elcano, "EXPLORER_UI_COOKIE_SECURE", "0"), "EXPLORER_UI_COOKIE_SECURE must stay on"},
		"insecure HTTP flag":  {with(central, "AUTH_ALLOW_INSECURE_HTTP", "1"), "AUTH_ALLOW_INSECURE_HTTP is for development only"},
		"insecure app cookie": {with(central, "EXPLORER_AUTH_COOKIE_SECURE", "0"), "EXPLORER_AUTH_COOKIE_SECURE must stay on"},
		"bad cookie name":     {with(elcano, "AUTH_COOKIE_NAME", "bad name;"), "AUTH_COOKIE_NAME must be"},

		// Elcano mode.
		"elcano without a key":      {with(elcano, "AUTH_SIGNING_PUBKEY", "<unset>"), "AUTH_SIGNING_PUBKEY is not set"},
		"elcano with a blank key":   {with(elcano, "AUTH_SIGNING_PUBKEY", ""), "AUTH_SIGNING_PUBKEY is not set"},
		"elcano with a bad key":     {with(elcano, "AUTH_SIGNING_PUBKEY", "not!!base64"), "AUTH_SIGNING_PUBKEY must hold base64 32-byte Ed25519"},
		"elcano with a short key":   {with(elcano, "AUTH_SIGNING_PUBKEY", "c2hvcnQ="), "AUTH_SIGNING_PUBKEY must hold base64 32-byte Ed25519"},
		"bad previous key":          {with(elcano, "AUTH_SIGNING_PREVIOUS_PUBKEYS", "nope"), "AUTH_SIGNING_PREVIOUS_PUBKEYS must hold"},
		"elcano with http login":    {with(elcano, "AUTH_LOGIN_URL", "http://auth.example.com"), "AUTH_LOGIN_URL must be an https:// URL"},
		"elcano with no login host": {with(elcano, "AUTH_LOGIN_URL", "https://"), "AUTH_LOGIN_URL must be an https:// URL"},
		"login URL with a password": {with(elcano, "AUTH_LOGIN_URL", "https://u:p@auth.example.com"), "AUTH_LOGIN_URL must be an https:// URL"},

		// Central mode.
		"central without a key":       {with(central, "AUTH_SIGNING_PUBKEY", "<unset>"), "AUTH_SIGNING_PUBKEY is not set"},
		"central without an issuer":   {with(central, "AUTH_ISSUER_URL", "<unset>"), "AUTH_ISSUER_URL must be an https:// URL"},
		"central with an http issuer": {with(central, "AUTH_ISSUER_URL", "http://auth.example.com"), "AUTH_ISSUER_URL must be an https:// URL"},
		"central without public URL":  {with(central, "EXPLORER_PUBLIC_URL", "<unset>"), "EXPLORER_PUBLIC_URL must be an https:// URL"},
		"central without a client id": {with(central, "AUTH_CLIENT_ID", " "), "AUTH_CLIENT_ID is not set"},
		"central without a secret":    {with(central, "AUTH_CLIENT_SECRET", "<unset>"), "AUTH_CLIENT_SECRET is not set"},
		"central, relative database":  {with(central, "EXPLORER_ACCESS_DB", "access.db"), "EXPLORER_ACCESS_DB must be an absolute file path"},
		"central, blank database":     {with(central, "EXPLORER_ACCESS_DB", ""), "EXPLORER_ACCESS_DB must be an absolute file path"},
		"relative token database":     {with(elcano, "EXPLORER_API_TOKEN_DB", "tokens.db"), "EXPLORER_API_TOKEN_DB must be an absolute file path"},

		// Numbers.
		"zero search days":       {with(elcano, "EMAIL_S3_MAX_DATE_PREFIX_DAYS", "0"), "EMAIL_S3_MAX_DATE_PREFIX_DAYS must be from 1 to 3660"},
		"negative body days":     {with(elcano, "EMAIL_S3_MAX_BODY_SEARCH_DAYS", "-3"), "EMAIL_S3_MAX_BODY_SEARCH_DAYS must be from 1 to 3660"},
		"huge search days":       {with(elcano, "EMAIL_S3_MAX_DATE_PREFIX_DAYS", "100000"), "EMAIL_S3_MAX_DATE_PREFIX_DAYS must be from 1 to 3660"},
		"tiny header read":       {with(elcano, "EMAIL_HEADER_FETCH_BYTES", "16"), "EMAIL_HEADER_FETCH_BYTES must be from 512"},
		"huge header read":       {with(elcano, "EMAIL_HEADER_FETCH_BYTES", "999999999"), "EMAIL_HEADER_FETCH_BYTES must be from 512"},
		"endless job":            {with(elcano, "EMAIL_SEARCH_JOB_MAX_SECONDS", "86400"), "EMAIL_SEARCH_JOB_MAX_SECONDS must be from 1 to 3600"},
		"endless API call":       {with(elcano, "EXPLORER_API_MAX_SECONDS", "86400"), "EXPLORER_API_MAX_SECONDS must be from 1 to 3600"},
		"zero idle timeout":      {with(central, "EXPLORER_SESSION_IDLE_SECONDS", "0"), "EXPLORER_SESSION_IDLE_SECONDS must be from 60"},
		"idle beyond absolute":   {with(central, "EXPLORER_SESSION_IDLE_SECONDS", "7200", "EXPLORER_SESSION_ABSOLUTE_SECONDS", "3600"), "may not exceed EXPLORER_SESSION_ABSOLUTE_SECONDS"},
		"listen address no port": {with(elcano, "EXPLORER_LISTEN_ADDR", "127.0.0.1"), "EXPLORER_LISTEN_ADDR must be host:port"},
		"not a number":           {with(elcano, "EMAIL_HEADER_FETCH_BYTES", "lots"), "EMAIL_HEADER_FETCH_BYTES must be an integer"},
	} {
		err := validate(t, tc.env)
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error %q does not say %q", name, err, tc.want)
		}
	}
}

// With nothing configured at all, the service does not start, and the
// refusal lists every missing piece at once.
func TestAnEmptyEnvironmentIsRefused(t *testing.T) {
	err := validate(t, map[string]string{})
	var problems ValidationErrors
	if !errors.As(err, &problems) {
		t.Fatalf("got %v", err)
	}
	joined := strings.Join(problems, "\n")
	for _, want := range []string{"EMAIL_S3_BUCKET is not set", "EXPLORER_SESSION_SECRET is a placeholder", "AUTH_SIGNING_PUBKEY is not set"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %q in:\n%s", want, joined)
		}
	}
}

// Development mode has to be asked for. It accepts the development
// defaults, and still refuses what is wrong anywhere.
func TestDevelopmentModeIsExplicitAndStillChecksTheBasics(t *testing.T) {
	dev := map[string]string{"EXPLORER_DEV_MODE": "1"}
	if err := validate(t, dev); err != nil {
		t.Fatalf("an unconfigured development run was refused: %v", err)
	}
	if err := validate(t, with(dev, "EXPLORER_UI_COOKIE_SECURE", "0", "AUTH_LOGIN_URL", "http://localhost:9000",
		"EMAIL_S3_PREFIX", "")); err != nil {
		t.Fatalf("plain-HTTP development was refused: %v", err)
	}
	for _, off := range []string{"0", "", "no", "false", "development"} {
		if validate(t, map[string]string{"EXPLORER_DEV_MODE": off}) == nil {
			t.Errorf("EXPLORER_DEV_MODE=%q turned development mode on", off)
		}
	}
	for name, tc := range map[string]struct {
		env  map[string]string
		want string
	}{
		"unknown auth mode": {with(dev, "EXPLORER_AUTH_MODE", "ldap"), "EXPLORER_AUTH_MODE must be"},
		"half a key pair":   {with(dev, "AWS_ACCESS_KEY_ID", testAWSKey), "must be set together"},
		"bad number":        {with(dev, "EMAIL_S3_MAX_DATE_PREFIX_DAYS", "0"), "EMAIL_S3_MAX_DATE_PREFIX_DAYS"},
	} {
		if err := validate(t, tc.env); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("development mode, %s: %v", name, err)
		}
	}
}

// A refusal names settings and rules. It never repeats a configured value,
// so it can go to the journal and a terminal as it is.
func TestRefusalsNeverCarryConfiguredValues(t *testing.T) {
	dir := t.TempDir()
	secrets := map[string]string{
		"EXPLORER_SESSION_SECRET": "hunter2-hunter2-hunter2-hunter2-hunter2", // wrong on purpose below
		"AUTH_CLIENT_SECRET":      testClient,
		"AWS_ACCESS_KEY_ID":       testAWSKey,
		"AWS_SECRET_ACCESS_KEY":   testAWSPass,
		"AWS_SESSION_TOKEN":       "FwoGZXIvYXdzEXAMPLETOKEN",
		"AUTH_SIGNING_PUBKEY":     "bm90LWEta2V5LWJ1dC1zZWNyZXQtbG9va2luZw==",
		"EMAIL_S3_BUCKET":         "Customer_Secret_Bucket",
		"AUTH_ISSUER_URL":         "http://user:pass@auth.internal.example",
		"EXPLORER_PUBLIC_URL":     "ftp://explorer.internal.example",
	}
	for name, env := range map[string]map[string]string{
		"everything wrong at once": with(centralEnv(dir),
			"EXPLORER_SESSION_SECRET", "short-"+secrets["EXPLORER_SESSION_SECRET"][:8],
			"AUTH_SIGNING_PUBKEY", secrets["AUTH_SIGNING_PUBKEY"], "EMAIL_S3_BUCKET", secrets["EMAIL_S3_BUCKET"],
			"AUTH_ISSUER_URL", secrets["AUTH_ISSUER_URL"], "EXPLORER_PUBLIC_URL", secrets["EXPLORER_PUBLIC_URL"],
			"AWS_ACCESS_KEY_ID", secrets["AWS_ACCESS_KEY_ID"], "AWS_SESSION_TOKEN", secrets["AWS_SESSION_TOKEN"],
			"EXPLORER_AUTH_MODE", "central"),
		"secret key without its id": with(elcanoEnv(dir), "AWS_SECRET_ACCESS_KEY", secrets["AWS_SECRET_ACCESS_KEY"],
			"EXPLORER_AUTH_MODE", "S3cretMode"),
	} {
		err := validate(t, env)
		if err == nil {
			t.Fatalf("%s: accepted", name)
		}
		for key, value := range secrets {
			for _, needle := range []string{value, "hunter2", "S3cretMode", "user:pass", "internal.example"} {
				if strings.Contains(err.Error(), needle) {
					t.Errorf("%s: the refusal repeats the value of %s: %s", name, key, err)
				}
			}
		}
	}
}

// The databases holding sessions, the access list and token hashes must be
// somewhere only the service account can use.
func TestStateFileLocationMustBePrivate(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	db := filepath.Join(state, "access.db")
	env := with(centralEnv(dir), "EXPLORER_ACCESS_DB", db)

	// Not created yet: the service creates it 0700 at startup.
	if err := validate(t, env); err != nil {
		t.Fatalf("missing state directory refused: %v", err)
	}
	if err := os.Mkdir(state, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(db, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := validate(t, env); err != nil {
		t.Fatalf("0700 directory, 0600 database refused: %v", err)
	}

	expect := func(what, want string) {
		t.Helper()
		if err := validate(t, env); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", what, err)
		}
	}
	_ = os.Chmod(state, 0o777)
	expect("world-writable directory", "EXPLORER_ACCESS_DB: its directory is writable by group or others")
	_ = os.Chmod(state, 0o770)
	expect("group-writable directory", "EXPLORER_ACCESS_DB: its directory is writable by group or others")
	_ = os.Chmod(state, 0o700)
	_ = os.Chmod(db, 0o644)
	expect("world-readable database", "EXPLORER_ACCESS_DB is readable or writable by others")
	_ = os.Chmod(db, 0o600)

	// A directory that is a symbolic link is not a location to trust.
	link := filepath.Join(dir, "link")
	if err := os.Symlink(state, link); err != nil {
		t.Fatal(err)
	}
	env = with(env, "EXPLORER_ACCESS_DB", filepath.Join(link, "access.db"))
	expect("linked directory", "EXPLORER_ACCESS_DB: its parent is not a directory")

	// Elcano mode has no access database, so its location is not judged;
	// the API token database is, in both modes.
	if err := validate(t, with(elcanoEnv(dir), "EXPLORER_ACCESS_DB", "relative.db")); err != nil {
		t.Errorf("elcano mode judged the access database: %v", err)
	}
	_ = os.Chmod(state, 0o777)
	if err := validate(t, with(elcanoEnv(dir), "EXPLORER_API_TOKEN_DB", filepath.Join(state, "api_tokens.db"))); err == nil ||
		!strings.Contains(err.Error(), "EXPLORER_API_TOKEN_DB: its directory is writable") {
		t.Errorf("token database in a world-writable directory: %v", err)
	}
}

// CheckFiles judges what the service will read from its dotenv files and
// nothing from the environment of whoever asks.
func TestCheckFilesIgnoresTheCallersEnvironment(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("EMAIL_S3_BUCKET", "from-roots-shell")
	t.Setenv("EXPLORER_DEV_MODE", "1")
	var b strings.Builder
	for k, v := range with(elcanoEnv(dir), "EMAIL_S3_BUCKET", "<unset>") {
		b.WriteString(k + "=\"" + v + "\"\n")
	}
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	err := CheckFiles(dir)
	if err == nil || !strings.Contains(err.Error(), "EMAIL_S3_BUCKET is not set") {
		t.Fatalf("the caller's environment leaked into the verdict: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(b.String()+"EMAIL_S3_BUCKET=acme-mail\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := CheckFiles(dir); err != nil {
		t.Fatalf("complete dotenv refused: %v", err)
	}
	if err := CheckFiles(t.TempDir()); err == nil {
		t.Fatal("a directory with no configuration was accepted")
	}
}
