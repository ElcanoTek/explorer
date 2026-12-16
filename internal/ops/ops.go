// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 ElcanoTek, Inc.

// Package ops is Explorer's operator CLI: service control, staged updates,
// the interactive bootstrap, read-only diagnostics, encrypted config
// bundles, and the env/TLS helpers. cmd/explorer handles `serve`,
// `version` and `access` and hands every other verb to Run.
//
// The install trust boundary is the one the shell tooling enforced: root
// owns the source checkout, the binary and every file outside the service's
// own state, and root never executes or installs anything from a path the
// service account can write.
package ops

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"regexp"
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
                                    (--tag vYYYY.MM.DD.N, --allow-downgrade, --from-source;
                                    also EXPLORER_UPDATE_YES=1; rolls back when unhealthy)
  explorer rebuild                  reinstall the current checkout (signed release or source;
                                    no fetch — use after a manual rollback)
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

// passthroughPrefixes are the environment variables an elevated re-exec
// keeps: sudo resets the environment, and a custom path or a scripted answer
// must survive the hop (by name only, and never a secret; see sudoArgv).
var passthroughPrefixes = []string{
	"EXPLORER_", "AUTH_", "AWS_", "EMAIL_S3_", "ELCANO_",
}

var passthroughNames = map[string]bool{
	"SRC_DIR": true, "APP_DIR": true, "APP_USER": true, "DRY_RUN": true,
	"TERM": true, "EDITOR": true, "VISUAL": true,
}

// secretNameRE marks a name as secret-bearing. It is deliberately broad: a
// setting wrongly taken for a secret only has to come from .env, a prompt or
// a root shell, while a secret wrongly kept lands in the system log.
var secretNameRE = regexp.MustCompile(`(?i)SECRET|TOKEN|PASS|KEY|CREDENTIAL|PRIVATE`)

// notSecretNames are the settings Explorer reads that secretNameRE catches
// but whose value is not a secret: a public key, a path, a switch.
var notSecretNames = map[string]bool{
	"AUTH_SIGNING_PUBKEY":           true, // the auth service's public key
	"AUTH_SIGNING_PREVIOUS_PUBKEYS": true, // its earlier public keys
	"AWS_SHARED_CREDENTIALS_FILE":   true, // a path
	"ELCANO_PASSPHRASE_FILE":        true, // a path
	"EXPLORER_API_TOKEN_DB":         true, // a path
	"EXPLORER_KEEP_SSH_PASSWORDS":   true, // a switch
}

func secretBearing(name string) bool {
	return secretNameRE.MatchString(name) && !notSecretNames[name]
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
			"To script one, run the command from a root shell.\n", strings.Join(withheld, ", "))
		environ = withoutNames(environ, withheld)
	}
	if err := syscall.Exec(sudo, argv, environ); err != nil { //nolint:gosec // G204: fixed system commands with installer-built arguments.
		fmt.Fprintln(os.Stderr, "error: sudo:", err)
		return 1, true
	}
	return 0, true
}

// sudoArgv is the command line elevate execs, and the secret-bearing names
// it withheld. The variables to keep are only named, with --preserve-env,
// and sudo carries their values over from this process's environment, so
// no value appears on the command line, which any local user can read in
// /proc/<pid>/cmdline. sudo does log every preserved variable with its
// value (ENV=NAME=value in the sudo log, the journal and /var/log/secure),
// so a secret (an AWS key, the session secret, the auth client secret, the
// provision passphrase) is never kept: the elevated command reads it from
// the root-owned .env it manages, or prompts for it. A name that could not
// be listed safely (one holding a comma) is not kept either.
func sudoArgv(self, verb string, args, environ []string) (argv, withheld []string) {
	var keep []string
	for _, kv := range environ {
		name, _, _ := strings.Cut(kv, "=")
		kept := passthroughNames[name] || hasAnyPrefix(name, passthroughPrefixes)
		if !kept || !envNameRE.MatchString(name) {
			continue
		}
		if secretBearing(name) {
			withheld = append(withheld, name)
			continue
		}
		keep = append(keep, name)
	}
	argv = []string{"sudo"}
	if len(keep) > 0 {
		argv = append(argv, "--preserve-env="+strings.Join(keep, ","))
	}
	argv = append(argv, "--", self, verb)
	return append(argv, args...), withheld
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

var envNameRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

func hasAnyPrefix(s string, prefixes []string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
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
