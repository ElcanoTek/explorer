// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 ElcanoTek, Inc.

// Package ops is Explorer's operator CLI: service control, staged updates,
// the interactive bootstrap, read-only diagnostics, encrypted config
// bundles, and the env/TLS helpers. cmd/explorer handles `serve`,
// `version` and `access` and hands every other verb to Run.
//
// The install trust boundary is the one the shell tooling enforced: root
// owns the binary and every file outside the service's
// own state, and root never executes or installs anything from a path the
// service account can write. A box holds no source checkout and no build
// toolchain: every binary installed here is a signed CI release.
package ops

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"

	"golang.org/x/term"

	"github.com/ElcanoTek/explorer/internal/config"
)

// configAccepted reports whether the service would start with the
// configuration in the app directory. When it would not, every problem is
// printed (settings and rules, never values) with what was left untouched
// and how to fix it.
func configAccepted(u *ui, p Paths, untouched string) bool {
	if p.CheckConfig == nil {
		return true
	}
	err := p.CheckConfig(p.AppDir)
	if err == nil {
		return true
	}
	u.fail("the configuration in " + p.AppDir + " would be refused at startup:")
	var problems config.ValidationErrors
	if errors.As(err, &problems) {
		for _, problem := range problems {
			u.warnf("    • %s", problem)
		}
	} else {
		u.warnf("    • %v", err)
	}
	u.warnf("%s. Fix it with: explorer env edit   (check with: explorer doctor)", untouched)
	return false
}

// Usage is the operator help text printed by `explorer help`.
const Usage = `explorer — email-archive service operator CLI

SERVICE
  explorer serve                    run the web service (what explorer.service runs)
  explorer start | stop | restart | status
  explorer logs [journalctl args...]
  explorer version                  print the source revision of this binary

UPDATES
  explorer update [--yes]           verify + install the latest signed release + health check
                                    (--tag vYYYY.MM.DD.N, --allow-downgrade; also
                                    EXPLORER_UPDATE_YES=1; rolls back when unhealthy)
  explorer rebuild                  verify + reinstall the installed release (repairs the
                                    binary, unit and CLI; never builds)
  explorer doctor [--json] [--strict]
                                    read-only diagnostics: configuration, service,
                                    readiness, TLS, disk, packages (--check is accepted
                                    and means the same: doctor never changes anything)
  explorer bootstrap                re-run the interactive installer (safe to re-run)

  explorer provision [--client=N]   decrypt an encrypted config bundle and merge it
                                    into .env, then restart (--no-restart to skip;
                                    --non-interactive for scripts)

TLS (when Caddy was installed by bootstrap)
  explorer tls status               show hostname + certificate validity + Caddy state
  explorer tls reload               reload /etc/caddy/Caddyfile
  explorer tls restart              restart Caddy

CONFIG
  explorer env                      print /opt/explorer/.env (secrets redacted)
  explorer env edit                 edit /opt/explorer/.env

CENTRAL-AUTH ACCESS (EXPLORER_AUTH_MODE=central)
  explorer access grant EMAIL       allow a central account to use Explorer
  explorer access list [--all]      list allowed (or all known) emails
  explorer access revoke EMAIL      deny access and revoke Explorer sessions
  explorer access backup [PATH]     consistent copy of the access database

API TOKENS (for /mcp and /api/v1: Fleet and scripts)
  explorer token create --label NAME [--scope S]... [--json]
                                    mint a token (shown once); scopes email:search,
                                    email:read (both by default)
  explorer token list               show tokens (never their secrets)
  explorer token revoke ID          revoke a token by id

Exit codes: 0 ok · 1 failure (doctor: a check failed) · 2 usage error.
`

// applyVerb is the hidden verb the staged binary runs to perform the swap,
// so the new build's own install logic always does the install.
const applyVerb = "__apply-update"

// Run executes one operator verb and returns the process exit code.
func Run(argv []string) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	u := newUI(os.Stdout, os.Stderr)
	if len(argv) == 0 {
		fmt.Fprint(os.Stdout, Usage)
		return 0
	}
	verb, args := argv[0], argv[1:]
	r := execRunner{}
	p := PathsFromEnv()
	switch verb {
	case "help", "-h", "--help":
		fmt.Fprint(os.Stdout, Usage)
		return 0
	case "start", "stop", "restart", "status":
		if code, done := elevate(verb, args); done {
			return code
		}
		if verb == "start" || verb == "restart" {
			// Ask before stopping anything: a restart into a configuration
			// the service refuses would only take the running one down.
			if !configAccepted(u, p, "nothing was restarted; the service is as it was") {
				return config.ExitConfig
			}
		}
		return r.Interactive(ctx, Cmd{Name: "systemctl", Args: []string{verb, p.Service}})
	case "logs":
		if code, done := elevate(verb, args); done {
			return code
		}
		if len(args) > 0 {
			return r.Interactive(ctx, Cmd{Name: "journalctl", Args: append([]string{"-u", p.Service}, args...)})
		}
		return r.Interactive(ctx, Cmd{Name: "journalctl", Args: []string{"-fu", p.Service}})
	case "update", "rebuild":
		if code, done := elevate(verb, args); done {
			return code
		}
		return exitCode(u, runUpdate(ctx, u, r, p, verb == "rebuild", args, os.Stdin))
	case applyVerb:
		return exitCode(u, runApply(ctx, u, r, p))
	case "doctor":
		if code, done := elevate(verb, args); done {
			return code
		}
		return runDoctorCLI(ctx, u, r, p, args)
	case "provision":
		if code, done := elevate(verb, args); done {
			return code
		}
		return exitCode(u, runProvision(ctx, u, r, p, args))
	case "bootstrap":
		if code, done := elevate(verb, args); done {
			return code
		}
		return exitCode(u, runBootstrap(ctx, u, r, p, args))
	case "env":
		return runEnv(ctx, u, r, p, args)
	case "tls":
		return runTLS(ctx, u, r, p, args)
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n\n", verb)
		fmt.Fprint(os.Stderr, Usage)
		return 2
	}
}

// usageError marks a bad command line (exit 2).
type usageError struct{ msg string }

func (e usageError) Error() string { return e.msg }

func exitCode(u *ui, err error) int {
	if err == nil {
		return 0
	}
	var ue usageError
	if errors.As(err, &ue) {
		fmt.Fprintln(u.errw, "error: "+ue.msg)
		return 2
	}
	var ec exitCodeError
	if errors.As(err, &ec) {
		return ec.code
	}
	u.fail(err.Error())
	return 1
}

// exitCodeError carries a child's exit code through unchanged (no extra message).
type exitCodeError struct{ code int }

func (e exitCodeError) Error() string { return fmt.Sprintf("exit status %d", e.code) }

// passthroughNames are the environment variables an elevated re-exec keeps:
// sudo resets the environment, and a custom path, a switch or a scripted
// answer must survive the hop. The list is exact, never a prefix: sudo logs
// every kept variable with its value (see sudoArgv), so a name is listed
// only when its value is never a secret. TestElevatePassthroughCoversWhatOpsReads
// makes every new setting the operator CLI reads take a side here or in
// withheldSecrets.
var passthroughNames = map[string]bool{
	// Paths and service names (PathsFromEnv, hostsetup, release).
	"SRC_DIR": true, "APP_DIR": true, "APP_USER": true,
	"EXPLORER_SRC_DIR": true, "EXPLORER_APP_DIR": true, "EXPLORER_STATE_DIR": true,
	"EXPLORER_BUILD_CACHE": true, "EXPLORER_SYSTEMD_DIR": true, "EXPLORER_TMPFILES_DIR": true,
	"EXPLORER_CLI_TARGET": true, "EXPLORER_MOTD_TARGET": true, "EXPLORER_UPDATE_LOCK": true,
	"EXPLORER_HEALTH_URL": true, "EXPLORER_HEALTH_ATTEMPTS": true, "EXPLORER_SERVICE": true,
	"EXPLORER_CADDYFILE": true, "EXPLORER_BUNDLES_DIR": true, "EXPLORER_CLOUD_DIR": true, "EXPLORER_HOSTS_FILE": true,
	"ELCANO_PASSPHRASE_FILE": true,
	// Signed releases.
	"EXPLORER_COSIGN_BIN": true, "EXPLORER_COSIGN_CACHE": true, "EXPLORER_COSIGN_URL": true,
	"EXPLORER_SIGSTORE_TRUSTED_ROOT": true, "EXPLORER_RELEASE_BASE_URL": true,
	"EXPLORER_RELEASE_LATEST_URL": true, "EXPLORER_RELEASE_STAGING": true,
	"EXPLORER_RELEASE_COMMIT": true, "EXPLORER_RELEASE_TAG": true,
	// Update, rebuild and provision switches.
	"EXPLORER_FROM_SOURCE": true, "EXPLORER_UPDATE_FROM_SOURCE": true, "EXPLORER_UPDATE_TAG": true,
	"EXPLORER_UPDATE_YES": true, "EXPLORER_UPDATE_ALLOW_DOWNGRADE": true, "EXPLORER_UPDATE_RELEASE": true,
	"EXPLORER_UPDATE_BINARY": true, "EXPLORER_UPDATE_BEFORE": true, "EXPLORER_UPDATE_AFTER": true,
	"EXPLORER_UPDATE_LOCKED": true, "EXPLORER_PROVISION_CLIENT": true,
	// Host setup switches.
	"DRY_RUN": true, "EXPLORER_KEEP_COCKPIT": true, "EXPLORER_KEEP_SSH_PASSWORDS": true,
	"EXPLORER_SET_HOSTNAME": true,
	// Bootstrap's scripted answers that are not secrets.
	"EXPLORER_BOOTSTRAP_NON_INTERACTIVE": true, "EXPLORER_BOOTSTRAP_PROVISION": true,
	"EXPLORER_BOOTSTRAP_PROVISION_CLIENT": true, "EXPLORER_BOOTSTRAP_HOSTNAME": true,
	"EXPLORER_BOOTSTRAP_SETUP_CADDY": true, "EXPLORER_BOOTSTRAP_USE_LETSENCRYPT": true,
	"EXPLORER_BOOTSTRAP_LE_EMAIL": true, "EXPLORER_AUTH_MODE": true, "EXPLORER_PUBLIC_URL": true,
	"EXPLORER_ACCESS_DB": true, "EXPLORER_SESSION_IDLE_SECONDS": true,
	"EXPLORER_SESSION_ABSOLUTE_SECONDS": true, "AUTH_SIGNING_PUBKEY": true,
	"AUTH_ISSUER_URL": true, "AUTH_CLIENT_ID": true, "EMAIL_S3_BUCKET": true, "AWS_REGION": true,
	// The terminal and the editor `explorer env edit` opens.
	"TERM": true, "EDITOR": true, "VISUAL": true,
}

// withheldSecrets are the secrets an elevated command would read from its
// environment (bootstrap's and provision's scripted answers). They are not
// kept, and elevate names them back so the operator knows to use .env, the
// prompt or a root shell instead.
var withheldSecrets = map[string]bool{
	"AWS_ACCESS_KEY_ID": true, "AWS_SECRET_ACCESS_KEY": true, "AUTH_CLIENT_SECRET": true,
	"EXPLORER_SESSION_SECRET": true, "EXPLORER_PROVISION_PASSPHRASE": true,
	// Optional: releases are public, a token only raises GitHub's rate limit.
	"GITHUB_TOKEN": true, "GH_TOKEN": true,
}

// elevate re-executes the current command through sudo when not root.
// done is false when the caller is already root and should continue.
func elevate(verb string, args []string) (code int, done bool) {
	if os.Geteuid() == 0 {
		return 0, false
	}
	self, err := os.Executable()
	if err != nil {
		fmt.Fprintln(os.Stderr, "error: cannot locate the explorer binary:", err)
		return 1, true
	}
	sudo, err := lookPath("sudo")
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: `explorer %s` needs root; run it as root (sudo is not installed)\n", verb)
		return 1, true
	}
	environ := os.Environ()
	argv, withheld := sudoArgv(self, verb, args, environ)
	if len(withheld) > 0 {
		fmt.Fprintf(os.Stderr, "note: not passing %s through sudo, which would write the value to the system log; "+
			"the command reads secrets from the app's .env (explorer env edit) or asks for them. "+
			"To script one, or a URL with a password in it, run the command from a root shell.\n", strings.Join(withheld, ", "))
		environ = withoutNames(environ, withheld)
	}
	if err := syscall.Exec(sudo, argv, environ); err != nil { //nolint:gosec // G204: fixed system commands with installer-built arguments.
		fmt.Fprintln(os.Stderr, "error: sudo:", err)
		return 1, true
	}
	return 0, true
}

// sudoArgv is the command line elevate execs, and the variables it
// withheld that the operator should hear about. The variables to keep are
// only named, with --preserve-env, and sudo carries their values over from
// this process's environment, so no value appears on the command line,
// which any local user can read in /proc/<pid>/cmdline. sudo does log every
// preserved variable with its value (ENV=NAME=value in the sudo log, the
// journal and /var/log/secure), so only the exact non-secret names in
// passthroughNames are kept, and even one of those is withheld when its
// value is a URL carrying a user or password. A secret (an AWS key, the
// session secret, the auth client secret, the provision passphrase) is
// never kept: the elevated command reads it from the root-owned .env it
// manages, or prompts for it.
func sudoArgv(self, verb string, args, environ []string) (argv, withheld []string) {
	var keep []string
	for _, kv := range environ {
		name, value, _ := strings.Cut(kv, "=")
		switch {
		case withheldSecrets[name], passthroughNames[name] && hasURLCredentials(value):
			withheld = append(withheld, name)
		case passthroughNames[name]:
			keep = append(keep, name)
		}
	}
	argv = []string{"sudo"}
	if len(keep) > 0 {
		argv = append(argv, "--preserve-env="+strings.Join(keep, ","))
	}
	argv = append(argv, "--", self, verb)
	return append(argv, args...), withheld
}

// hasURLCredentials reports whether value is a URL with a user or password
// in it (https://user:secret@host/), which sudo would log in full.
func hasURLCredentials(value string) bool {
	if !strings.Contains(value, "@") || !strings.Contains(value, "://") {
		return false
	}
	u, err := url.Parse(strings.TrimSpace(value))
	return err != nil || u.User != nil
}

// withoutNames is environ less the variables named, so sudo itself never
// holds a withheld secret (a sudoers env_keep cannot carry it over either).
func withoutNames(environ, names []string) []string {
	out := make([]string, 0, len(environ))
	for _, kv := range environ {
		name, _, _ := strings.Cut(kv, "=")
		if !slices.Contains(names, name) {
			out = append(out, kv)
		}
	}
	return out
}

// ui prints the installer's status lines in the shell tooling's style.
type ui struct {
	out, errw io.Writer
	color     bool
}

func newUI(out, errw io.Writer) *ui {
	color := false
	if f, ok := out.(*os.File); ok {
		color = term.IsTerminal(int(f.Fd())) && os.Getenv("TERM") != "dumb"
	}
	return &ui{out: out, errw: errw, color: color}
}

func (u *ui) paint(code, s string) string {
	if !u.color {
		return s
	}
	return code + s + "\033[0m"
}

func (u *ui) sayf(format string, a ...any) { fmt.Fprintf(u.out, format+"\n", a...) }
func (u *ui) infof(format string, a ...any) {
	fmt.Fprintln(u.out, u.paint("\033[2m", "» "+fmt.Sprintf(format, a...)))
}

func (u *ui) stepf(format string, a ...any) {
	fmt.Fprintln(u.out, "\n"+u.paint("\033[1m", "▸ "+fmt.Sprintf(format, a...)))
}

func (u *ui) okf(format string, a ...any) {
	fmt.Fprintln(u.out, u.paint("\033[0;32m", "✓ "+fmt.Sprintf(format, a...)))
}

func (u *ui) warnf(format string, a ...any) {
	fmt.Fprintln(u.errw, u.paint("\033[0;33m", "! "+fmt.Sprintf(format, a...)))
}
func (u *ui) fail(msg string) { fmt.Fprintln(u.errw, u.paint("\033[0;31m", "✗ "+msg)) }

func (u *ui) bold(s string) string { return u.paint("\033[1m", s) }
func (u *ui) dim(s string) string  { return u.paint("\033[2m", s) }
