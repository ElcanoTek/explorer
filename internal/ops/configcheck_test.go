// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 ElcanoTek, Inc.

package ops

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ElcanoTek/explorer/deploy"
	"github.com/ElcanoTek/explorer/internal/config"
)

// The operator tooling asks the same question the service asks at startup
// (config.CheckFiles), and reports every problem without a value in it.
func TestConfigAcceptedReportsWhatWouldBeRefused(t *testing.T) {
	app := t.TempDir()
	p := Paths{AppDir: app, CheckConfig: config.CheckFiles}
	if PathsFromEnv().CheckConfig == nil {
		t.Fatal("the real paths do not check the configuration")
	}

	writeFile(t, filepath.Join(app, ".env"), "EXPLORER_AUTH_MODE=elcano\nEMAIL_S3_BUCKET=victoria-email-inbox\n"+
		"EXPLORER_SESSION_SECRET=hunter2\nAUTH_SIGNING_PUBKEY="+validPubkey+"\n", 0o600)
	u, out := testUI()
	if configAccepted(u, p, "nothing was restarted") {
		t.Fatal("a placeholder bucket and a short session secret were accepted")
	}
	for _, want := range []string{"would be refused at startup", "EMAIL_S3_BUCKET is still an example value",
		"EXPLORER_SESSION_SECRET is shorter than 32 bytes", "nothing was restarted", "explorer env edit"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in:\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String(), "hunter2") {
		t.Errorf("the session secret was printed:\n%s", out.String())
	}

	writeFile(t, filepath.Join(app, ".env"), healthyDotenv()+"EMAIL_S3_BUCKET=acme-mail-archive\n"+
		"EXPLORER_API_TOKEN_DB="+filepath.Join(app, "state", "api_tokens.db")+"\n", 0o600)
	u, out = testUI()
	if !configAccepted(u, p, "nothing was restarted") || out.Len() != 0 {
		t.Fatalf("a complete configuration was refused:\n%s", out.String())
	}

	// Tests of the file mechanics leave the question out.
	if !configAccepted(u, Paths{AppDir: app}, "") {
		t.Fatal("a nil check refused")
	}
	u, out = testUI()
	if configAccepted(u, Paths{AppDir: app, CheckConfig: func(string) error { return errors.New("boom") }}, "x") ||
		!strings.Contains(out.String(), "boom") {
		t.Fatalf("a failing check was not reported:\n%s", out.String())
	}
}

// An update is judged by the new version before the running one is
// stopped: a refused configuration leaves every installed file as it was.
func TestLifecycleUpdateStopsBeforeTouchingAnythingWhenConfigIsRefused(t *testing.T) {
	lc := newLifecycle(t)
	lc.p.CheckConfig = config.CheckFiles // the legacy fixture's .env has no bucket, key or secret
	before := map[string]string{}
	for _, target := range systemTargets(lc.p) {
		before[target] = readFile(t, target)
	}
	err := lc.apply()
	if err == nil || !strings.Contains(err.Error(), "configuration would be refused") {
		t.Fatalf("update with a refused configuration: %v", err)
	}
	for _, c := range lc.f.calls {
		if strings.HasPrefix(c, "systemctl stop") || strings.HasPrefix(c, "systemctl start") || strings.HasPrefix(c, "systemctl restart") {
			t.Fatalf("the service was touched: %s", c)
		}
	}
	for target, text := range before {
		if readFile(t, target) != text {
			t.Errorf("%s was replaced", target)
		}
	}
	if readFile(t, filepath.Join(lc.p.AppDir, "app", "old-marker")) != "old-app\n" {
		t.Error("the installed application was moved")
	}
	noBackupsLeft(t, lc.base)
}

func TestDoctorReportsWhatStartupWouldRefuse(t *testing.T) {
	checks := newDoctorFixture(t, healthyDotenv()).run(t)
	if c := checks["startup-config"]; c.Status != "ok" {
		t.Fatalf("healthy configuration: %+v", c)
	}
	if _, present := checks["dev-mode"]; present {
		t.Fatal("dev-mode reported on a deployment")
	}

	bad := newDoctorFixture(t, strings.Replace(healthyDotenv(), "EMAIL_S3_BUCKET=archive", "EMAIL_S3_BUCKET=victoria-email-inbox", 1)+
		"EMAIL_S3_PREFIX=\nAWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n").run(t)
	c := bad["startup-config"]
	if c.Status != "fail" {
		t.Fatalf("%+v", c)
	}
	for _, want := range []string{"the service will refuse to start", "EMAIL_S3_BUCKET is still an example value",
		"EMAIL_S3_PREFIX is empty", "must be set together"} {
		if !strings.Contains(c.Detail, want) {
			t.Errorf("missing %q in %q", want, c.Detail)
		}
	}
	if strings.Contains(c.Detail, "AKIAIOSFODNN7EXAMPLE") {
		t.Errorf("a credential was printed: %q", c.Detail)
	}

	// A placeholder secret of acceptable length is a session-secret fault.
	weak := newDoctorFixture(t, strings.Replace(healthyDotenv(), testSessionSecret, strings.Repeat("a", 40), 1)).run(t)
	if c := weak["session-secret"]; c.Status != "fail" || !strings.Contains(c.Detail, "not random enough") {
		t.Fatalf("%+v", c)
	}

	dev := newDoctorFixture(t, "EXPLORER_DEV_MODE=1\n").run(t)
	if c := dev["dev-mode"]; c.Status != "fail" || !strings.Contains(c.Detail, "EXPLORER_DEV_MODE is on") {
		t.Fatalf("development mode on a host: %+v", c)
	}
}

// The packaged unit gives the service a private state directory and does
// not restart-loop on a refused configuration.
func TestServiceUnitStateDirectoryAndConfigExit(t *testing.T) {
	unit := "\n" + string(deploy.ServiceUnit)
	for _, want := range []string{"\nUser=explorer\n", "\nStateDirectory=explorer\n", "\nStateDirectoryMode=0700\n",
		"\nProtectSystem=strict\n", "\nRestartPreventExitStatus=78\n"} {
		if !strings.Contains(unit, want) {
			t.Errorf("explorer.service lacks %q", strings.TrimSpace(want))
		}
	}
	if config.ExitConfig != 78 {
		t.Fatalf("ExitConfig = %d; the unit's RestartPreventExitStatus must match", config.ExitConfig)
	}
}
