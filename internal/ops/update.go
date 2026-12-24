// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 ElcanoTek, Inc.

package ops

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"

	"github.com/ElcanoTek/explorer/deploy"
	"github.com/ElcanoTek/explorer/internal/config"
	"github.com/ElcanoTek/explorer/internal/dotenv"
)

// acquireLock takes the update lock (non-blocking). The returned file holds
// it until closed or the process exits.
func acquireLock(path string) (*os.File, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { //nolint:gosec // G301: a public, root-owned directory by design.
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0o644) //nolint:gosec // G304: a path the installer chose, not request input.
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		return nil, errors.New("another Explorer update is already running")
	}
	return f, nil
}

// readLine reads one answer from in (a pipe works: `echo y | explorer update`).
func readLine(in io.Reader) string {
	line, _ := bufio.NewReader(in).ReadString('\n')
	return strings.TrimSpace(line)
}

func confirmed(answer string) bool {
	switch strings.ToLower(answer) {
	case "y", "yes":
		return true
	}
	return false
}

type updateOpts struct {
	yes            bool
	rebuild        bool // reinstall the installed release
	allowDowngrade bool
	tag            string
}

// noSourceBuilds is the answer to every request to build on the box.
const noSourceBuilds = "Explorer installs signed CI releases only and never builds on the box: " +
	"merge to main, let CI publish the release, then run: explorer update"

// refuseSourceBuildEnv rejects the switches that used to select an on-box
// build, rather than quietly installing something else than was asked for.
func refuseSourceBuildEnv() error {
	for _, name := range []string{"EXPLORER_FROM_SOURCE", "EXPLORER_UPDATE_FROM_SOURCE"} {
		if config.Truthy(os.Getenv(name)) {
			return usageError{name + " is set, but " + noSourceBuilds}
		}
	}
	return nil
}

func parseUpdateArgs(args []string, rebuild bool) (updateOpts, error) {
	o := updateOpts{
		yes:            rebuild || config.Truthy(os.Getenv("EXPLORER_UPDATE_YES")),
		rebuild:        rebuild,
		allowDowngrade: config.Truthy(os.Getenv("EXPLORER_UPDATE_ALLOW_DOWNGRADE")),
		tag:            envOr("", "EXPLORER_RELEASE_TAG", "EXPLORER_UPDATE_TAG"),
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--yes" || a == "-y":
			o.yes = true
		case a == "--from-source":
			return o, usageError{noSourceBuilds}
		case a == "--artifact" || a == "--no-pull":
			// The signed release is the only mode and there is nothing to pull.
			// Still accepted: scripts/update.sh of an older checkout passes
			// --no-pull to the release it verified.
		case a == "--allow-downgrade":
			o.allowDowngrade = true
		case a == "--tag" && i+1 < len(args):
			i++
			o.tag = strings.TrimSpace(args[i])
			if o.tag == "" {
				return o, usageError{"--tag requires a release tag (vYYYY.MM.DD.N)"}
			}
		case a == "--tag":
			return o, usageError{"--tag requires a release tag (vYYYY.MM.DD.N)"}
		case strings.HasPrefix(a, "--tag="):
			o.tag = strings.TrimSpace(strings.TrimPrefix(a, "--tag="))
			if o.tag == "" {
				return o, usageError{"--tag requires a release tag (vYYYY.MM.DD.N)"}
			}
		default:
			return o, usageError{"unknown update flag: " + a + " (try: explorer update [--yes] [--tag vYYYY.MM.DD.N] [--allow-downgrade])"}
		}
	}
	return o, refuseSourceBuildEnv()
}

// runUpdate is phase one of an update: choose the release, download and
// verify it into staging, and hand the swap to that new binary (runApply), so
// the new release's own install logic always performs the install.
func runUpdate(ctx context.Context, u *ui, r Runner, p Paths, rebuild bool, args []string, stdin io.Reader) error {
	o, err := parseUpdateArgs(args, rebuild)
	if err != nil {
		return err
	}
	if os.Geteuid() != 0 {
		return errors.New("run as root: sudo explorer update")
	}
	if fi, err := os.Lstat(p.AppDir); err != nil || !fi.IsDir() || fi.Mode()&fs.ModeSymlink != 0 {
		return fmt.Errorf("no existing install at %s (run install.sh)", p.AppDir)
	}
	lock, err := acquireLock(p.LockFile)
	if err != nil {
		return err
	}
	defer lock.Close()

	u.stepf("1/4  Finding the signed release")
	cur := readInstalledRelease(p)
	target, install, err := chooseRelease(ctx, u, p, o, cur, stdin)
	if err != nil || !install {
		return err
	}
	if err := ensureAuthPubkey(u, p, stdin); err != nil {
		return err
	}

	u.stepf("2/4  Verifying signed release binary in staging")
	staging, err := newStaging(p, ".explorer-release.")
	if err != nil {
		return err
	}
	defer os.RemoveAll(staging)
	staged := filepath.Join(staging, "explorer")
	commit, err := stageSignedRelease(ctx, p, target, pinnedCommit(target, cur), cur.tagString(), o.allowDowngrade, staging, staged)
	if err != nil {
		return fmt.Errorf("%w\nrelease verification failed — the installed service was not changed", err)
	}
	u.okf("verified signed release %s (%s)", target, short(commit))

	before, _ := readMarker(p.RevisionFile())
	env := append(os.Environ(), p.Env()...)
	env = append(env, "EXPLORER_UPDATE_BINARY="+staged, "EXPLORER_UPDATE_BEFORE="+before,
		"EXPLORER_UPDATE_AFTER="+commit, "EXPLORER_UPDATE_RELEASE="+target.String(), "EXPLORER_UPDATE_LOCKED=1",
		// A rollback to a release from before the binary-only standard: its
		// layout check wants a root-owned source tree at EXPLORER_SRC_DIR and
		// would roll the swap back without one. The staging directory passes.
		"EXPLORER_SRC_DIR="+staging)
	if code := r.Interactive(ctx, Cmd{Name: staged, Args: []string{applyVerb}, Env: env}); code != 0 {
		return exitCodeError{code}
	}
	if _, recorded := readMarker(p.ReleaseFile()); !recorded {
		// Such a release does not write the record either; keep it here so
		// the next update still knows what is installed.
		if err := writeInstalledRelease(p, target, commit); err != nil {
			u.warnf("could not record the installed release: %v", err)
		}
		u.warnf("%s predates binary-only updates: its own `explorer update` wants a source checkout.", target)
		u.warnf("  To move forward again: curl -fsSL %s | sudo bash -s -- --update", installScriptURL)
	}
	return nil
}

const installScriptURL = "https://raw.githubusercontent.com/" + ReleaseRepository + "/main/install.sh"

// installedRelease is the record of the signed release on this box.
type installedRelease struct {
	tag            Tag
	commit, sha256 string
}

// tagString is the installed tag, or "" when no signed release is recorded.
func (i *installedRelease) tagString() string {
	if i == nil {
		return ""
	}
	return i.tag.String()
}

func parseInstalledRelease(text string) *installedRelease {
	f := strings.Fields(text)
	if len(f) != 3 || len(f[1]) != 40 || !validRevision(f[1]) || len(f[2]) != 64 {
		return nil
	}
	tag, err := ParseTag(f[0])
	if err != nil {
		return nil
	}
	return &installedRelease{tag: tag, commit: f[1], sha256: f[2]}
}

// readInstalledRelease returns the recorded signed release, or nil when none
// is known. A record that contradicts the revision marker is stale (something
// else was installed since) and does not count.
func readInstalledRelease(p Paths) *installedRelease {
	revision, haveRevision := readMarker(p.RevisionFile())
	if text, ok := readMarker(p.ReleaseFile()); ok {
		if rec := parseInstalledRelease(text); rec != nil && (!haveRevision || rec.commit == revision) {
			return rec
		}
	}
	raw, err := os.ReadFile(p.legacyReleaseReceipt())
	if err != nil {
		return nil
	}
	if rec := parseInstalledRelease(string(raw)); rec != nil && haveRevision && rec.commit == revision {
		return rec
	}
	return nil
}

// writeInstalledRelease records the release whose binary is at BinPath.
func writeInstalledRelease(p Paths, tag Tag, commit string) error {
	sum, err := fileSHA256(p.BinPath())
	if err != nil {
		return err
	}
	line := fmt.Sprintf("%s %s %s\n", tag, strings.ToLower(commit), sum)
	return writeFileAtomic(p.ReleaseFile(), []byte(line), 0o644, int(trustedUID), int(trustedUID))
}

// releaseBinaryMatches reports whether the installed binary is, byte for
// byte, the one the record names.
func releaseBinaryMatches(p Paths, rec *installedRelease) bool {
	if rec == nil {
		return false
	}
	got, err := fileSHA256(p.BinPath())
	return err == nil && got == rec.sha256
}

// systemFilesMatch reports whether the operator CLI and installed unit/config
// files outside AppDir match the recorded release and embedded templates, so a
// missing or corrupted /usr/local/bin/explorer or unit file triggers a repair.
func systemFilesMatch(p Paths, rec *installedRelease) bool {
	if rec == nil {
		return false
	}
	if cliSum, err := fileSHA256(p.CLITarget); err != nil || cliSum != rec.sha256 {
		return false
	}
	for _, f := range []struct {
		path string
		want []byte
	}{
		{p.UnitPath(), deploy.ServiceUnit},
		{p.TmpfilesPath(), deploy.TmpfilesConf},
		{p.MotdTarget, deploy.Motd},
	} {
		got, err := os.ReadFile(f.path) //nolint:gosec // G304: fixed system path derived from Paths.
		if err != nil || !bytes.Equal(got, f.want) {
			return false
		}
	}
	return true
}

// pinnedCommit is the commit target must be, when that is already known: the
// operator's EXPLORER_RELEASE_COMMIT, or the installed commit when the
// installed tag is reinstalled (a published tag never moves).
func pinnedCommit(target Tag, cur *installedRelease) string {
	if c := strings.TrimSpace(os.Getenv("EXPLORER_RELEASE_COMMIT")); c != "" {
		return c
	}
	if cur != nil && cur.tag == target {
		return cur.commit
	}
	return ""
}

// chooseRelease resolves the release to install and confirms it. install is
// false when the box is already on it and healthy.
func chooseRelease(ctx context.Context, u *ui, p Paths, o updateOpts, cur *installedRelease, stdin io.Reader) (target Tag, install bool, err error) {
	staged := strings.TrimSpace(os.Getenv("EXPLORER_RELEASE_STAGING"))
	switch {
	case o.tag != "":
		target, err = ParseTag(o.tag)
	case o.rebuild && cur == nil:
		err = errors.New("no signed release is recorded as installed, so there is nothing to reinstall — run: explorer update")
	case o.rebuild:
		target = cur.tag
	case staged != "":
		target, err = stagedReleaseTag(staged)
	default:
		if target, err = NewDownloader().LatestTag(ctx); err != nil {
			err = fmt.Errorf("resolve latest release tag: %w", err)
		}
	}
	if err != nil {
		return Tag{}, false, err
	}

	switch {
	case cur == nil:
		u.warnf("the installed version is not a recorded signed release, so whether %s is newer cannot be checked", target)
	case target.Compare(cur.tag) < 0 && !o.allowDowngrade:
		return Tag{}, false, downgradeError(target, cur.tag)
	case target == cur.tag:
		if !o.rebuild && layoutCheck(p) == nil && revisionMatches(p, cur.commit) && releaseBinaryMatches(p, cur) && systemFilesMatch(p, cur) {
			u.okf("already on %s (%s); installed layout is healthy", target, short(cur.commit))
			return target, false, nil
		}
		if !o.rebuild {
			u.warnf("%s is installed, but its binary or layout is not as released; reinstalling it", target)
		}
		return target, true, nil
	}

	from := "an unrecorded version"
	if cur != nil {
		from = cur.tag.String()
		older, newer := cur.tag, target
		if target.Compare(cur.tag) < 0 {
			older, newer = target, cur.tag
		}
		u.infof("changes: https://github.com/%s/compare/%s...%s", ReleaseRepository, older, newer)
	}
	if !o.yes {
		fmt.Fprintf(u.out, "? Install release %s (now: %s)? (y/N) ", u.bold(target.String()), from)
		if !confirmed(readLine(stdin)) {
			return Tag{}, false, errors.New("cancelled")
		}
	}
	return target, true, nil
}

func downgradeError(target, current Tag) error {
	return fmt.Errorf("%w: %s is older than the installed %s (pass --allow-downgrade to roll back on purpose)", ErrDowngrade, target, current)
}

var newReleaseVerifier = func(ctx context.Context, dl *Downloader, p Paths, arch string) (Verifier, error) {
	cosignBin, err := EnsureCosign(ctx, dl, p.CosignCacheDir(), arch)
	if err != nil {
		return nil, err
	}
	return &Cosign{Bin: cosignBin, Policy: ExplorerPolicy()}, nil
}

// stageSignedRelease puts targetTag's verified binary at dstBinary and returns
// the commit its signed release.json names. commit, when not empty, is the
// only commit accepted.
func stageSignedRelease(ctx context.Context, p Paths, targetTag Tag, commit, currentTag string, allowDowngrade bool, stagingDir, dstBinary string) (string, error) {
	dl := NewDownloader()
	arch := HostArch()
	verifier, err := newReleaseVerifier(ctx, dl, p, arch)
	if err != nil {
		return "", err
	}
	// fromDir re-verifies a release already on disk and copies its binary out.
	fromDir := func(dir string) (*Fetched, error) {
		rel, err := LoadVerifiedRelease(ctx, verifier, dir, targetTag, arch, commit)
		if err != nil {
			return nil, err
		}
		defer rel.BinaryFile.Close()
		if err := copyFromFD(rel.BinaryFile, dstBinary, rel.BinarySHA256); err != nil {
			return nil, err
		}
		return rel, os.Chmod(dstBinary, 0o755) //nolint:gosec // G302: staged binary is executed for __apply-update.
	}
	if preStaged := strings.TrimSpace(os.Getenv("EXPLORER_RELEASE_STAGING")); preStaged != "" {
		if cur, ok := ParseVersion(currentTag); ok && !allowDowngrade && targetTag.Compare(cur) < 0 {
			return "", downgradeError(targetTag, cur)
		}
		rel, err := fromDir(preStaged)
		if err != nil {
			return "", err
		}
		CacheReleaseBundle(p.ReleaseCacheDir(), targetTag, currentTag, preStaged, arch, rel.BinarySHA256)
		return rel.Manifest.Commit, nil
	}

	relDir := filepath.Join(stagingDir, "release")
	rel, err := FetchRelease(ctx, dl, verifier, FetchOptions{
		Tag:            targetTag,
		Arch:           arch,
		Dir:            relDir,
		Current:        currentTag,
		AllowDowngrade: allowDowngrade,
		Commit:         commit,
	})
	if errors.Is(err, ErrReleaseAssetsNotFound) {
		if cached, cerr := fromDir(filepath.Join(p.ReleaseCacheDir(), targetTag.String())); cerr == nil {
			return cached.Manifest.Commit, nil
		}
	}
	if err != nil {
		return "", err
	}
	CacheReleaseBundle(p.ReleaseCacheDir(), targetTag, currentTag, relDir, arch, rel.BinarySHA256)
	return rel.Manifest.Commit, os.Rename(rel.Binary, dstBinary)
}

func short(sha string) string {
	if len(sha) > 12 {
		return sha[:12]
	}
	return sha
}

// ensureAuthPubkey reads the dotenv files as inert data (never sourced or
// executed) and offers to record the auth service's public key when it is
// missing.
func ensureAuthPubkey(u *ui, p Paths, stdin io.Reader) error {
	found := ""
	for _, f := range []string{p.SharedEnvFile(), p.EnvFile()} {
		present, err := requireSingleRegular(f)
		if err != nil {
			return err
		}
		if !present {
			continue
		}
		text, _, err := dotenv.ReadRegular(f)
		if err != nil {
			return err
		}
		if v := dotenv.EffectiveValues(text, nil, []string{"AUTH_SIGNING_PUBKEY"})["AUTH_SIGNING_PUBKEY"]; v != "" {
			found = v
		}
	}
	if found != "" {
		return nil
	}
	u.warnf("AUTH_SIGNING_PUBKEY is unset; authentication cannot work until it is set")
	f, ok := stdin.(*os.File)
	if !ok || !term.IsTerminal(int(f.Fd())) {
		return nil
	}
	fmt.Fprint(u.out, "? Paste the auth service public key now (blank to skip): ")
	key := readLine(stdin)
	if key == "" {
		return nil
	}
	acct, err := lookupAccount(p.AppUser)
	if err != nil {
		return err
	}
	text, _, _ := dotenv.ReadRegular(p.EnvFile())
	if text != "" && !strings.HasSuffix(text, "\n") {
		text += "\n"
	}
	text += "AUTH_SIGNING_PUBKEY=" + dotenv.Quote(key) + "\n"
	if err := writeFileAtomic(p.EnvFile(), []byte(text), 0o600, acct.uid, acct.gid); err != nil {
		return err
	}
	u.okf("AUTH_SIGNING_PUBKEY written to %s", p.EnvFile())
	return nil
}

// systemTarget is a privileged file the swap replaces and a rollback must
// restore (or remove, when it did not exist before).
type systemTarget struct {
	path   string
	backup string
	mode   fs.FileMode
	absent bool
}

// runApply is phase two, run by the staged binary: snapshot, swap, restart,
// health-check, and roll everything back on any failure.
func runApply(ctx context.Context, u *ui, r Runner, p Paths) error {
	return applyUpdate(ctx, u, r, p, applyInput{
		binary: os.Getenv("EXPLORER_UPDATE_BINARY"),
		before: os.Getenv("EXPLORER_UPDATE_BEFORE"),
		after:  os.Getenv("EXPLORER_UPDATE_AFTER"),
		tag:    os.Getenv("EXPLORER_UPDATE_RELEASE"),
		locked: os.Getenv("EXPLORER_UPDATE_LOCKED") == "1",
	})
}

type applyInput struct {
	binary, before, after string
	// tag is the release being installed. Empty when an updater from before
	// the binary-only standard drives the update: it knows the tag but does
	// not pass it, and records it in legacyReleaseReceipt itself.
	tag    string
	locked bool
}

func applyUpdate(ctx context.Context, u *ui, r Runner, p Paths, in applyInput) (err error) {
	if os.Geteuid() != 0 {
		return errors.New("run as root: sudo explorer update")
	}
	if in.binary == "" {
		self, serr := os.Executable()
		if serr != nil {
			return serr
		}
		in.binary = self
	}
	if !validRevision(in.after) {
		return fmt.Errorf("invalid target revision %q", in.after)
	}
	if !in.locked {
		lock, lerr := acquireLock(p.LockFile)
		if lerr != nil {
			return lerr
		}
		defer lock.Close()
	}
	acct, err := lookupAccount(p.AppUser)
	if err != nil {
		return err
	}
	if fi, lerr := os.Lstat(p.AppDir); lerr != nil || !fi.IsDir() || fi.Mode()&fs.ModeSymlink != 0 {
		return fmt.Errorf("%s is not a real directory", p.AppDir)
	}
	if err := checkAppDirForMoves(p); err != nil {
		return err
	}
	if err := RequireTrustedPath(filepath.Dir(p.AppDir)); err != nil {
		return err
	}
	// This is the new version judging the configuration it is about to be
	// started with, before the running service is stopped: a setting the
	// new version refuses leaves the old one serving.
	if !configAccepted(u, p, "nothing was changed; the running version is still serving") {
		return errors.New("update stopped: the configuration would be refused by the new version")
	}

	previous := readInstalledRelease(p)
	backup, err := newStaging(p, ".explorer-backup.")
	if err != nil {
		return err
	}
	targets, err := snapshotSystem(p, backup)
	if err != nil {
		_ = os.RemoveAll(backup)
		return err
	}
	timerWasEnabled := r.Run(ctx, Cmd{Name: "systemctl", Args: []string{"is-enabled", "--quiet", "explorer-attachment-cleanup.timer"}, Timeout: 30 * time.Second}).Code == 0 &&
		exists(p.legacyUnits()[0])
	// Everything Explorer does not own goes to PreservedDir first (and comes
	// back on a rollback): the swap below touches only the binary and its
	// two markers, and nothing else in the app directory is deleted.
	preserved, err := preserveAndReport(u, p)
	if err != nil {
		_ = os.RemoveAll(backup)
		return err
	}

	u.stepf("3/4  Swapping in + restarting")
	r.Run(ctx, Cmd{Name: "systemctl", Args: []string{"stop", p.Service}, Timeout: 2 * time.Minute})
	appBackup := filepath.Join(backup, "app")
	swap, err := moveOwnedFiles(p, appBackup)
	defer func() {
		if err == nil {
			_ = os.RemoveAll(backup)
			return
		}
		u.warnf("update failed — restoring the previous install")
		if rerr := restoreInstall(ctx, r, p, appBackup, swap, preserved, targets, timerWasEnabled); rerr != nil {
			u.warnf("automatic rollback was incomplete (%v); preserved root-only backup: %s", rerr, backup)
			return
		}
		u.warnf("previous install restored")
		_ = os.RemoveAll(backup)
	}()
	if err != nil {
		return err
	}
	if err = installApp(p, acct, in.binary, in.after, in.tag); err != nil {
		return err
	}
	if err = installSystemFiles(ctx, u, r, p, in.binary); err != nil {
		return err
	}
	if res := r.Run(ctx, Cmd{Name: "systemctl", Args: []string{"start", p.Service}, Timeout: 2 * time.Minute}); res.Code != 0 {
		err = fmt.Errorf("systemctl start %s failed: %s", p.Service, strings.TrimSpace(res.Stderr))
		return err
	}
	u.okf("service restarted")

	u.stepf("4/4  Health check")
	if !healthy(ctx, p.HealthURL, p.HealthAttempts) {
		err = fmt.Errorf("explorer did not answer %s within %d seconds", p.HealthURL, p.HealthAttempts)
		return err
	}
	if err = layoutCheck(p); err != nil {
		err = fmt.Errorf("updated layout failed its ownership check: %w", err)
		return err
	}
	u.okf("explorer %s → 200", p.HealthURL)

	u.sayf("")
	u.sayf("%s", u.paint("\033[0;32m", "═══════════════════════════════════════════════"))
	u.sayf("%s", u.bold(fmt.Sprintf(" ✓ Updated %s → %s", releaseName(previous.tagString(), in.before), releaseName(in.tag, in.after))))
	u.sayf("%s", u.paint("\033[0;32m", "═══════════════════════════════════════════════"))
	u.sayf("")
	u.sayf("  Logs:      %s", u.dim("explorer logs"))
	if previous != nil && previous.commit != in.after {
		u.sayf("  Roll back: %s", u.dim(fmt.Sprintf("sudo explorer update --tag %s --allow-downgrade", previous.tag)))
	}
	return nil
}

// releaseName is how a version is shown: its tag, or its commit when no tag
// is known.
func releaseName(tag, commit string) string {
	switch {
	case tag != "":
		return tag
	case commit != "":
		return short(commit)
	}
	return "(unknown)"
}

func systemTargets(p Paths) []string {
	return append([]string{p.UnitPath(), p.TmpfilesPath(), p.CLITarget, p.MotdTarget}, p.legacyUnits()...)
}

// snapshotSystem copies every privileged target into the backup.
func snapshotSystem(p Paths, backup string) ([]systemTarget, error) {
	dir := filepath.Join(backup, "system")
	if err := os.Mkdir(dir, 0o700); err != nil {
		return nil, err
	}
	var out []systemTarget
	for i, path := range systemTargets(p) {
		t := systemTarget{path: path, backup: filepath.Join(dir, fmt.Sprint(i))}
		fi, err := os.Lstat(path)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			t.absent = true
		case err != nil:
			return nil, err
		case !fi.Mode().IsRegular():
			return nil, fmt.Errorf("%s is not a regular file", path)
		default:
			t.mode = fi.Mode().Perm()
			if err := copyFileAtomic(path, t.backup, 0o600, -1, -1); err != nil {
				return nil, err
			}
		}
		out = append(out, t)
	}
	return out, nil
}

// ownedSwap records, for a rollback, which of the installer's own files
// existed before the update and which of them were moved into the backup.
type ownedSwap struct {
	binExisted     bool
	existed, moved map[string]bool
}

// moveOwnedFiles moves the installer's own files (the binary, the
// revision marker and the release record) into dst, a rename on the same filesystem. Nothing else
// in the app directory is touched.
func moveOwnedFiles(p Paths, dst string) (*ownedSwap, error) {
	s := &ownedSwap{existed: map[string]bool{}, moved: map[string]bool{}}
	if _, err := os.Lstat(filepath.Join(p.AppDir, appBinDir)); err == nil {
		s.binExisted = true
	}
	for _, rel := range appOwnedFiles {
		if fi, err := os.Lstat(filepath.Join(p.AppDir, rel)); err == nil && fi.Mode().IsRegular() {
			s.existed[rel] = true
		}
	}
	if err := os.MkdirAll(filepath.Join(dst, appBinDir), 0o700); err != nil {
		return s, err
	}
	for _, rel := range appOwnedFiles {
		if !s.existed[rel] {
			continue
		}
		if err := os.Rename(filepath.Join(p.AppDir, rel), filepath.Join(dst, rel)); err != nil {
			return s, err
		}
		s.moved[rel] = true
	}
	return s, nil
}

// restoreOwnedFiles undoes moveOwnedFiles: a moved file comes back from the
// backup, a file this update created goes, and an original that was never
// moved stays as it is.
func restoreOwnedFiles(p Paths, appBackup string, s *ownedSwap) []error {
	if s == nil {
		return nil
	}
	var errs []error
	for _, rel := range appOwnedFiles {
		cur := filepath.Join(p.AppDir, rel)
		switch {
		case s.moved[rel]:
			if err := os.Remove(cur); err != nil && !errors.Is(err, fs.ErrNotExist) {
				errs = append(errs, err)
				continue
			}
			if err := os.MkdirAll(filepath.Dir(cur), 0o755); err != nil { //nolint:gosec // G301: the app tree is public and root-owned.
				errs = append(errs, err)
				continue
			}
			if err := os.Rename(filepath.Join(appBackup, rel), cur); err != nil {
				errs = append(errs, err)
			}
		case !s.existed[rel]:
			if err := os.Remove(cur); err != nil && !errors.Is(err, fs.ErrNotExist) {
				errs = append(errs, err)
			}
		}
	}
	if !s.binExisted {
		_ = os.Remove(filepath.Join(p.AppDir, appBinDir)) // only when empty
	}
	return errs
}

// restoreInstall puts back the previous app tree (the installer's files and
// everything this run moved aside) and privileged files, and restarts the
// old service.
func restoreInstall(ctx context.Context, r Runner, p Paths, appBackup string, swap *ownedSwap, preserved *preservedSet,
	targets []systemTarget, timerWasEnabled bool) error {
	r.Run(ctx, Cmd{Name: "systemctl", Args: []string{"stop", p.Service}, Timeout: 2 * time.Minute})
	errs := restoreOwnedFiles(p, appBackup, swap)
	if err := preserved.restore(p); err != nil {
		errs = append(errs, err)
	}
	for _, t := range targets {
		if t.absent {
			if err := os.Remove(t.path); err != nil && !errors.Is(err, fs.ErrNotExist) {
				errs = append(errs, err)
			}
			continue
		}
		if err := copyFileAtomic(t.backup, t.path, t.mode, int(trustedUID), int(trustedUID)); err != nil {
			errs = append(errs, err)
		}
	}
	if r.Run(ctx, Cmd{Name: "systemctl", Args: []string{"daemon-reload"}, Timeout: time.Minute}).Code != 0 {
		errs = append(errs, errors.New("systemctl daemon-reload failed"))
	}
	if timerWasEnabled {
		r.Run(ctx, Cmd{Name: "systemctl", Args: []string{"enable", "--now", "explorer-attachment-cleanup.timer"}, Timeout: time.Minute})
	}
	if r.Run(ctx, Cmd{Name: "systemctl", Args: []string{"start", p.Service}, Timeout: 2 * time.Minute}).Code != 0 {
		errs = append(errs, errors.New("systemctl start failed"))
	}
	return errors.Join(errs...)
}
