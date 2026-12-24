// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 ElcanoTek, Inc.

package ops

import (
	"bytes"
	"context"
	"crypto/sha256"
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/ElcanoTek/explorer/deploy"
)

type fakeVerifier struct {
	failOn string
	calls  []string
}

func (v *fakeVerifier) VerifyBlob(_ context.Context, path, bundle string) error {
	base := filepath.Base(path)
	v.calls = append(v.calls, base)
	raw, err := os.ReadFile(bundle)
	if err != nil {
		return err
	}
	if string(raw) != "sig:"+base {
		return fmt.Errorf("bad signature bundle for %s", base)
	}
	if v.failOn == base {
		return fmt.Errorf("signature verification failed for %s", base)
	}
	return nil
}

// minimalELF constructs a minimal 64-bit little-endian ELF header for machine.
func minimalELF(machine elf.Machine) []byte {
	buf := make([]byte, 64)
	copy(buf[0:4], []byte{0x7f, 'E', 'L', 'F'})
	buf[4] = byte(elf.ELFCLASS64)
	buf[5] = byte(elf.ELFDATA2LSB)
	buf[6] = byte(elf.EV_CURRENT)
	binary.LittleEndian.PutUint16(buf[16:18], uint16(elf.ET_EXEC))
	binary.LittleEndian.PutUint16(buf[18:20], uint16(machine))
	binary.LittleEndian.PutUint32(buf[20:24], uint32(elf.EV_CURRENT))
	binary.LittleEndian.PutUint16(buf[52:54], 64)
	return buf
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

type releaseFixture struct {
	tag    Tag
	commit string
	files  map[string][]byte
}

func newReleaseFixture(t *testing.T, tagStr, commit string) *releaseFixture {
	t.Helper()
	tag, err := ParseTag(tagStr)
	if err != nil {
		t.Fatal(err)
	}
	amd64Bin := minimalELF(elf.EM_X86_64)
	arm64Bin := minimalELF(elf.EM_AARCH64)
	man := Manifest{
		Schema:  1,
		Tag:     tag.String(),
		Version: tag.Version(),
		Commit:  commit,
		BuiltAt: "2026-11-07T00:00:00Z",
		Binaries: map[string]ManifestBinary{
			"linux/amd64": {Name: "explorer-linux-amd64", SHA256: sha256Hex(amd64Bin)},
			"linux/arm64": {Name: "explorer-linux-arm64", SHA256: sha256Hex(arm64Bin)},
		},
	}
	manBytes, err := json.MarshalIndent(man, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	sums := fmt.Sprintf("%s  explorer-linux-amd64\n%s  explorer-linux-arm64\n%s  release.json\n",
		sha256Hex(amd64Bin), sha256Hex(arm64Bin), sha256Hex(manBytes))
	files := map[string][]byte{
		"explorer-linux-amd64":               amd64Bin,
		"explorer-linux-amd64.sigstore.json": []byte("sig:explorer-linux-amd64"),
		"explorer-linux-arm64":               arm64Bin,
		"explorer-linux-arm64.sigstore.json": []byte("sig:explorer-linux-arm64"),
		"release.json":                       manBytes,
		"SHA256SUMS":                         []byte(sums),
		"SHA256SUMS.sigstore.json":           []byte("sig:SHA256SUMS"),
	}
	return &releaseFixture{tag: tag, commit: commit, files: files}
}

func (fx *releaseFixture) server(t *testing.T) *httptest.Server {
	t.Helper()
	prefix := "/" + fx.tag.String() + "/"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/latest" {
			_ = json.NewEncoder(w).Encode(map[string]string{"tag_name": fx.tag.String()})
			return
		}
		if !strings.HasPrefix(r.URL.Path, prefix) {
			http.NotFound(w, r)
			return
		}
		name := strings.TrimPrefix(r.URL.Path, prefix)
		data, ok := fx.files[name]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(data)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func privateTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "explorer-release-test.")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func TestParseTagAndCompare(t *testing.T) {
	t1, err := ParseTag("v2026.11.07.1")
	if err != nil || t1.String() != "v2026.11.07.1" || t1.Version() != "2026.11.07.1" {
		t.Fatalf("t1 = %+v, err = %v", t1, err)
	}
	t2, err := ParseTag("v2026.11.07.2")
	if err != nil {
		t.Fatal(err)
	}
	t3, err := ParseTag("v2026.11.08.1")
	if err != nil {
		t.Fatal(err)
	}
	t1Copy := Tag{Year: 2026, Month: 11, Day: 7, N: 1}
	if t1.Compare(t2) >= 0 || t2.Compare(t1) <= 0 || t2.Compare(t3) >= 0 || t1.Compare(t1Copy) != 0 {
		t.Fatal("Tag.Compare ordering wrong")
	}
	for _, bad := range []string{"", "2026.11.07.1", "v2026.11.07.0", "v2026.11.7.1", "v2026.11.07.01", "v2026.11.07.1-rc1"} {
		if _, err := ParseTag(bad); err == nil {
			t.Errorf("ParseTag(%q) succeeded", bad)
		}
	}
	if v, ok := ParseVersion("2026.11.07.3+gabcdef0"); !ok || v.String() != "v2026.11.07.3" {
		t.Fatalf("ParseVersion = %+v, %v", v, ok)
	}
}

func TestParseSums(t *testing.T) {
	sumA := strings.Repeat("a", 64)
	sumB := strings.Repeat("B", 64)
	sums, err := ParseSums([]byte(sumA + "  explorer-linux-amd64\r\n" + sumB + " *release.json\n"))
	if err != nil {
		t.Fatal(err)
	}
	if sums["explorer-linux-amd64"] != sumA || sums["release.json"] != strings.ToLower(sumB) {
		t.Fatalf("sums = %v", sums)
	}
	for _, bad := range []string{
		"",
		"not-a-sum-line\n",
		strings.Repeat("z", 64) + "  explorer-linux-amd64\n",
		sumA + "  ../escape\n",
		sumA + "  sub/file\n",
		sumA + "  dup\n" + sumA + "  dup\n",
	} {
		if _, err := ParseSums([]byte(bad)); err == nil {
			t.Errorf("ParseSums(%q) succeeded", bad)
		}
	}
}

func TestCosignLockSyncedAndVerified(t *testing.T) {
	rootLock, err := os.ReadFile(filepath.Join("..", "..", "cosign.lock"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(rootLock, cosignLockFile) {
		t.Fatal("cosign.lock at repo root and internal/ops/cosign.lock differ")
	}
	pin := PinnedCosign()
	if pin.Version != "v3.1.4" || len(pin.SHA256["linux/amd64"]) != 64 || len(pin.SHA256["linux/arm64"]) != 64 {
		t.Fatalf("unexpected pin: %+v", pin)
	}

	fakeCosign := []byte("#!/bin/sh\nexit 0\n")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(fakeCosign)
	}))
	defer srv.Close()
	t.Setenv("EXPLORER_COSIGN_URL", srv.URL)
	t.Setenv("EXPLORER_COSIGN_BIN", "")

	cacheDir := filepath.Join(privateTempDir(t), "cosign")
	if _, err := EnsureCosign(context.Background(), NewDownloader(), cacheDir, "amd64"); err == nil || !strings.Contains(err.Error(), "cosign.lock pins") {
		t.Fatalf("wrong cosign digest accepted: %v", err)
	}
}

func TestCosignVerifyBlobArgv(t *testing.T) {
	dir := privateTempDir(t)
	argsFile := filepath.Join(dir, "args")
	fakeBin := filepath.Join(dir, "cosign")
	script := "#!/bin/sh\nprintf '%s\\n' \"$@\" > " + argsFile + "\n"
	if err := os.WriteFile(fakeBin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	blob := filepath.Join(dir, "SHA256SUMS")
	bundle := blob + BundleSuffix
	if err := os.WriteFile(blob, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bundle, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := &Cosign{Bin: fakeBin, Policy: Policy{Identity: SignerIdentity, Issuer: OIDCIssuer, TrustedRoot: "/tmp/root.json"}}
	if err := c.VerifyBlob(context.Background(), blob, bundle); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Join([]string{
		"verify-blob",
		"--bundle", bundle,
		"--certificate-identity", SignerIdentity,
		"--certificate-oidc-issuer", OIDCIssuer,
		"--trusted-root", "/tmp/root.json",
		blob,
	}, "\n") + "\n"
	if string(got) != want {
		t.Fatalf("argv:\n%s\nwant:\n%s", got, want)
	}
}

func TestFetchReleaseAndLoadVerifiedRelease(t *testing.T) {
	const commit = "0123456789abcdef0123456789abcdef01234567"
	fx := newReleaseFixture(t, "v2026.11.07.2", commit)
	srv := fx.server(t)
	dl := NewDownloader()

	for _, arch := range []string{"amd64", "arm64"} {
		dir := filepath.Join(privateTempDir(t), arch)
		v := &fakeVerifier{}
		rel, err := FetchRelease(context.Background(), dl, v, FetchOptions{
			Tag:     fx.tag,
			Arch:    arch,
			Dir:     dir,
			BaseURL: srv.URL,
			Current: "v2026.11.07.1",
			Commit:  commit,
		})
		if err != nil {
			t.Fatalf("%s: %v", arch, err)
		}
		if rel.Manifest.Commit != commit || len(v.calls) != 2 {
			t.Fatalf("%s: rel=%+v calls=%v", arch, rel, v.calls)
		}
		fi, err := os.Stat(rel.Binary)
		if err != nil || fi.Mode().Perm() != 0o755 {
			t.Fatalf("%s binary mode: %v %v", arch, fi, err)
		}

		// LoadVerifiedRelease re-verifies the staged directory.
		v2 := &fakeVerifier{}
		loaded, err := LoadVerifiedRelease(context.Background(), v2, dir, fx.tag, arch, commit)
		if err != nil {
			t.Fatalf("%s LoadVerifiedRelease: %v", arch, err)
		}
		_ = loaded.BinaryFile.Close()
		if len(v2.calls) != 2 {
			t.Fatalf("%s LoadVerifiedRelease calls = %v", arch, v2.calls)
		}
	}

	// LatestTag resolves from /latest.
	t.Setenv("EXPLORER_RELEASE_LATEST_URL", srv.URL+"/latest")
	if got, err := dl.LatestTag(context.Background()); err != nil || got != fx.tag {
		t.Fatalf("LatestTag = %v, %v", got, err)
	}
}

func TestFetchReleaseRejectsTamperingAndDowngrades(t *testing.T) {
	const commit = "0123456789abcdef0123456789abcdef01234567"

	runCase := func(t *testing.T, mutate func(*releaseFixture, *fakeVerifier, *FetchOptions)) error {
		t.Helper()
		fx := newReleaseFixture(t, "v2026.11.07.2", commit)
		v := &fakeVerifier{}
		opts := FetchOptions{
			Tag:     fx.tag,
			Arch:    "amd64",
			Dir:     filepath.Join(privateTempDir(t), "stage"),
			Current: "v2026.11.07.1",
			Commit:  commit,
		}
		mutate(fx, v, &opts)
		srv := fx.server(t)
		opts.BaseURL = srv.URL
		_, err := FetchRelease(context.Background(), NewDownloader(), v, opts)
		return err
	}

	// 1. Tampered binary (SHA-256 mismatch).
	if err := runCase(t, func(fx *releaseFixture, _ *fakeVerifier, _ *FetchOptions) {
		fx.files["explorer-linux-amd64"] = append([]byte{}, fx.files["explorer-linux-amd64"]...)
		fx.files["explorer-linux-amd64"][63] ^= 0xff
	}); err == nil || !strings.Contains(err.Error(), "has SHA-256") {
		t.Fatalf("tampered binary: %v", err)
	}

	// 2. Missing SHA256SUMS signature bundle.
	if err := runCase(t, func(fx *releaseFixture, _ *fakeVerifier, _ *FetchOptions) {
		delete(fx.files, "SHA256SUMS.sigstore.json")
	}); err == nil || !strings.Contains(err.Error(), "no signature for SHA256SUMS") {
		t.Fatalf("missing sums sig: %v", err)
	}

	// 3. Missing binary signature bundle.
	if err := runCase(t, func(fx *releaseFixture, _ *fakeVerifier, _ *FetchOptions) {
		delete(fx.files, "explorer-linux-amd64.sigstore.json")
	}); err == nil || !strings.Contains(err.Error(), "no signature for explorer-linux-amd64") {
		t.Fatalf("missing binary sig: %v", err)
	}

	// 4. Bad signature on binary.
	if err := runCase(t, func(_ *releaseFixture, v *fakeVerifier, _ *FetchOptions) {
		v.failOn = "explorer-linux-amd64"
	}); err == nil || !strings.Contains(err.Error(), "signature verification failed") {
		t.Fatalf("bad binary sig: %v", err)
	}

	// 5. Wrong ELF architecture (arm64 binary served as amd64).
	if err := runCase(t, func(fx *releaseFixture, _ *fakeVerifier, _ *FetchOptions) {
		arm := minimalELF(elf.EM_AARCH64)
		fx.files["explorer-linux-amd64"] = arm
		fx.files["SHA256SUMS"] = []byte(fmt.Sprintf("%s  explorer-linux-amd64\n%s  release.json\n",
			sha256Hex(arm), sha256Hex(fx.files["release.json"])))
	}); err == nil || !strings.Contains(err.Error(), "built for") {
		t.Fatalf("wrong ELF arch: %v", err)
	}

	// 6. Replay attack: release.json names a different tag.
	if err := runCase(t, func(fx *releaseFixture, _ *fakeVerifier, _ *FetchOptions) {
		replayed := bytes.ReplaceAll(fx.files["release.json"], []byte("v2026.11.07.2"), []byte("v2026.11.07.1"))
		fx.files["release.json"] = replayed
		fx.files["SHA256SUMS"] = []byte(fmt.Sprintf("%s  explorer-linux-amd64\n%s  release.json\n",
			sha256Hex(fx.files["explorer-linux-amd64"]), sha256Hex(replayed)))
	}); err == nil || !strings.Contains(err.Error(), "refusing a release served under another tag") {
		t.Fatalf("replayed tag: %v", err)
	}

	// 7. Moved-tag attack: release.json commit != local tag commit.
	if err := runCase(t, func(_ *releaseFixture, _ *fakeVerifier, o *FetchOptions) {
		o.Commit = "ffffffffffffffffffffffffffffffffffffffff"
	}); err == nil || !strings.Contains(err.Error(), "refusing a release whose tag was moved") {
		t.Fatalf("moved tag: %v", err)
	}

	// 8. release.json disagrees with the signed sums about this binary, or
	// does not list one for this architecture.
	resign := func(fx *releaseFixture, from, to string) {
		man := bytes.ReplaceAll(fx.files["release.json"], []byte(from), []byte(to))
		fx.files["release.json"] = man
		fx.files["SHA256SUMS"] = []byte(fmt.Sprintf("%s  explorer-linux-amd64\n%s  release.json\n",
			sha256Hex(fx.files["explorer-linux-amd64"]), sha256Hex(man)))
	}
	if err := runCase(t, func(fx *releaseFixture, _ *fakeVerifier, _ *FetchOptions) {
		resign(fx, sha256Hex(fx.files["explorer-linux-amd64"]), strings.Repeat("0", 64))
	}); err == nil || !strings.Contains(err.Error(), "linux/amd64 sha256") {
		t.Fatalf("manifest digest mismatch: %v", err)
	}
	if err := runCase(t, func(fx *releaseFixture, _ *fakeVerifier, _ *FetchOptions) {
		resign(fx, "linux/amd64", "linux/riscv64")
	}); err == nil || !strings.Contains(err.Error(), "does not list a linux/amd64 binary") {
		t.Fatalf("manifest without this arch: %v", err)
	}

	// 9. Downgrade refused without AllowDowngrade, allowed with AllowDowngrade.
	if err := runCase(t, func(_ *releaseFixture, _ *fakeVerifier, o *FetchOptions) {
		o.Current = "v2026.11.08.1"
	}); !errors.Is(err, ErrDowngrade) {
		t.Fatalf("downgrade not refused: %v", err)
	}
	if err := runCase(t, func(_ *releaseFixture, _ *fakeVerifier, o *FetchOptions) {
		o.Current = "v2026.11.08.1"
		o.AllowDowngrade = true
	}); err != nil {
		t.Fatalf("AllowDowngrade failed: %v", err)
	}
}

func TestParseUpdateArgsReleaseFlags(t *testing.T) {
	for _, name := range []string{"EXPLORER_FROM_SOURCE", "EXPLORER_UPDATE_FROM_SOURCE", "EXPLORER_RELEASE_TAG", "EXPLORER_UPDATE_TAG", "EXPLORER_UPDATE_ALLOW_DOWNGRADE"} {
		t.Setenv(name, "")
	}
	o, err := parseUpdateArgs([]string{"--tag", "v2026.11.07.1", "--allow-downgrade"}, false)
	if err != nil || o.tag != "v2026.11.07.1" || !o.allowDowngrade {
		t.Fatalf("o=%+v err=%v", o, err)
	}
	// What scripts/update.sh of an older checkout passes to the release.
	o, err = parseUpdateArgs([]string{"--no-pull", "--tag=v2026.11.07.2", "--artifact"}, false)
	if err != nil || o.tag != "v2026.11.07.2" {
		t.Fatalf("o=%+v err=%v", o, err)
	}
	if _, err := parseUpdateArgs([]string{"--tag"}, false); err == nil {
		t.Fatal("missing --tag value accepted")
	}
	if b, err := parseBootstrapArgs([]string{"--source", "/opt/explorer-src", "--tag", "v2026.11.07.1"}); err != nil || b.tag != "v2026.11.07.1" {
		t.Fatalf("b=%+v err=%v", b, err)
	}
}

// Asking for an on-box build is refused, by flag and by environment, never
// silently answered with something else.
func TestSourceBuildsAreRefused(t *testing.T) {
	t.Setenv("EXPLORER_FROM_SOURCE", "")
	t.Setenv("EXPLORER_UPDATE_FROM_SOURCE", "")
	refused := func(what string, err error) {
		t.Helper()
		var ue usageError
		if !errors.As(err, &ue) || !strings.Contains(err.Error(), "never builds on the box") {
			t.Errorf("%s: %v", what, err)
		}
	}
	_, err := parseUpdateArgs([]string{"--from-source"}, false)
	refused("update --from-source", err)
	_, err = parseBootstrapArgs([]string{"--from-source"})
	refused("bootstrap --from-source", err)
	for _, name := range []string{"EXPLORER_FROM_SOURCE", "EXPLORER_UPDATE_FROM_SOURCE"} {
		t.Setenv(name, "1")
		_, err = parseUpdateArgs(nil, true)
		refused(name+" rebuild", err)
		_, err = parseBootstrapArgs(nil)
		refused(name+" bootstrap", err)
		t.Setenv(name, "")
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// A token is optional, goes only to GitHub's API, and a bad one does not
// break a read that needs none.
func TestLatestTagTokenHandling(t *testing.T) {
	t.Setenv("EXPLORER_RELEASE_LATEST_URL", "")
	t.Setenv("GITHUB_TOKEN", "")
	t.Setenv("GH_TOKEN", "")
	var seen []string
	answer := func(string) int { return http.StatusOK }
	d := &Downloader{Client: &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		auth := r.Header.Get("Authorization")
		seen = append(seen, r.URL.Host+" "+auth)
		return &http.Response{StatusCode: answer(auth), Header: http.Header{}, Request: r,
			Body: io.NopCloser(strings.NewReader(`{"tag_name":"v2026.12.24.1"}`))}, nil
	})}}
	check := func(what string, want ...string) {
		t.Helper()
		seen = nil
		tag, err := d.LatestTag(context.Background())
		if err != nil || tag.String() != "v2026.12.24.1" || !slices.Equal(seen, want) {
			t.Fatalf("%s: tag=%v err=%v requests=%q", what, tag, err, seen)
		}
	}
	check("no token", "api.github.com ")
	t.Setenv("GH_TOKEN", "t0k")
	check("GH_TOKEN", "api.github.com Bearer t0k")
	answer = func(auth string) int {
		if auth != "" {
			return http.StatusUnauthorized
		}
		return http.StatusOK
	}
	check("rejected token", "api.github.com Bearer t0k", "api.github.com ")
	for _, other := range []string{"http://api.github.com/x", "https://api.github.com.example/x", "https://mirror.example/latest"} {
		if tok := githubToken(other); tok != "" {
			t.Errorf("token offered to %s", other)
		}
	}
	answer = func(string) int { return http.StatusForbidden }
	if _, err := d.LatestTag(context.Background()); err == nil || !strings.Contains(err.Error(), "GITHUB_TOKEN") {
		t.Fatalf("rate limit: %v", err)
	}
}

// updateFixture is an app directory with v2026.11.07.1 recorded, and a server
// publishing v2026.11.07.2 as the latest release.
type updateFixture struct {
	p   Paths
	fx  *releaseFixture
	srv *httptest.Server
}

func newUpdateFixture(t *testing.T) *updateFixture {
	t.Helper()
	asTestUser(t)
	base := privateTempDir(t)
	curUser, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	p := Paths{
		AppDir:      filepath.Join(base, "app"),
		AppUser:     curUser.Username,
		CacheDir:    filepath.Join(base, "cache"),
		CLITarget:   filepath.Join(base, "bin", "explorer"),
		SystemdDir:  filepath.Join(base, "systemd"),
		TmpfilesDir: filepath.Join(base, "tmpfiles"),
		MotdTarget:  filepath.Join(base, "motd"),
		Service:     "explorer.service",
	}
	for _, dir := range []string{p.AppDir, filepath.Dir(p.BinPath()), filepath.Dir(p.CLITarget), p.SystemdDir, p.TmpfilesDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeFile(t, p.BinPath(), "installed binary", 0o755)
	writeFile(t, p.CLITarget, "installed binary", 0o755)
	writeFile(t, p.UnitPath(), string(deploy.ServiceUnit), 0o644)
	writeFile(t, p.TmpfilesPath(), string(deploy.TmpfilesConf), 0o644)
	writeFile(t, p.MotdTarget, string(deploy.Motd), 0o644)
	writeFile(t, p.RevisionFile(), revOld+"\n", 0o644)
	if err := writeInstalledRelease(p, mustTag(t, "v2026.11.07.1"), revOld); err != nil {
		t.Fatal(err)
	}
	fx := newReleaseFixture(t, "v2026.11.07.2", revNew)
	srv := fx.server(t)
	stubReleases(t, srv.URL)
	return &updateFixture{p: p, fx: fx, srv: srv}
}

// stubReleases points the updater at a fake release server and verifier.
func stubReleases(t *testing.T, serverURL string) {
	t.Helper()
	t.Setenv("EXPLORER_RELEASE_BASE_URL", serverURL)
	t.Setenv("EXPLORER_RELEASE_LATEST_URL", serverURL+"/latest")
	for _, name := range []string{"EXPLORER_RELEASE_STAGING", "EXPLORER_RELEASE_COMMIT", "EXPLORER_RELEASE_TAG", "EXPLORER_UPDATE_TAG",
		"EXPLORER_COSIGN_CACHE", "EXPLORER_FROM_SOURCE", "EXPLORER_UPDATE_FROM_SOURCE", "EXPLORER_UPDATE_ALLOW_DOWNGRADE"} {
		t.Setenv(name, "")
	}
	orig := newReleaseVerifier
	t.Cleanup(func() { newReleaseVerifier = orig })
	newReleaseVerifier = func(context.Context, *Downloader, Paths, string) (Verifier, error) {
		return &fakeVerifier{}, nil
	}
}

func (f *updateFixture) choose(o updateOpts, answer string) (Tag, bool, string, error) {
	u, buf := testUI()
	tag, install, err := chooseRelease(context.Background(), u, f.p, o, readInstalledRelease(f.p), strings.NewReader(answer))
	return tag, install, buf.String(), err
}

func TestChooseRelease(t *testing.T) {
	f := newUpdateFixture(t)

	tag, install, out, err := f.choose(updateOpts{}, "y\n")
	if err != nil || !install || tag != f.fx.tag || !strings.Contains(out, "compare/v2026.11.07.1...v2026.11.07.2") {
		t.Fatalf("latest: %v %v %v\n%s", tag, install, err, out)
	}
	if _, _, _, err := f.choose(updateOpts{}, ""); err == nil || err.Error() != "cancelled" {
		t.Fatalf("no answer: %v", err)
	}
	// A server (or operator) naming an older release is refused.
	older := updateOpts{yes: true, tag: "v2026.11.06.9"}
	if _, _, _, err := f.choose(older, ""); !errors.Is(err, ErrDowngrade) {
		t.Fatalf("downgrade: %v", err)
	}
	older.allowDowngrade = true
	if tag, install, _, err := f.choose(older, ""); err != nil || !install || tag.String() != "v2026.11.06.9" {
		t.Fatalf("allowed downgrade: %v %v %v", tag, install, err)
	}
	// Rebuild stays on the installed release however new the latest is.
	if tag, install, _, err := f.choose(updateOpts{yes: true, rebuild: true}, ""); err != nil || !install || tag.String() != "v2026.11.07.1" {
		t.Fatalf("rebuild: %v %v %v", tag, install, err)
	}
	// The installed tag with a missing/corrupted CLI or unit triggers a repair reinstall.
	_ = os.Remove(f.p.CLITarget)
	if _, install, out, err := f.choose(updateOpts{yes: true, tag: "v2026.11.07.1"}, ""); err != nil || !install || !strings.Contains(out, "reinstalling") {
		t.Fatalf("missing CLI: %v %v\n%s", install, err, out)
	}
	writeFile(t, f.p.CLITarget, "installed binary", 0o755)
	// The installed tag with a changed binary is reinstalled, not skipped.
	writeFile(t, f.p.BinPath(), "tampered", 0o755)
	if _, install, out, err := f.choose(updateOpts{yes: true, tag: "v2026.11.07.1"}, ""); err != nil || !install || !strings.Contains(out, "reinstalling") {
		t.Fatalf("tampered: %v %v\n%s", install, err, out)
	}

	// Without a record: rebuild has nothing to go by, update warns and goes on.
	_ = os.Remove(f.p.ReleaseFile())
	if _, _, _, err := f.choose(updateOpts{yes: true, rebuild: true}, ""); err == nil || !strings.Contains(err.Error(), "run: explorer update") {
		t.Fatalf("rebuild without a record: %v", err)
	}
	if tag, install, out, err := f.choose(updateOpts{yes: true}, ""); err != nil || !install || tag != f.fx.tag || !strings.Contains(out, "cannot be checked") {
		t.Fatalf("update without a record: %v %v %v\n%s", tag, install, err, out)
	}
}

func TestInstalledReleaseRecord(t *testing.T) {
	f := newUpdateFixture(t)
	rec := readInstalledRelease(f.p)
	if rec == nil || rec.tagString() != "v2026.11.07.1" || rec.commit != revOld || !releaseBinaryMatches(f.p, rec) || !systemFilesMatch(f.p, rec) {
		t.Fatalf("record: %+v", rec)
	}
	if pinnedCommit(rec.tag, rec) != revOld || pinnedCommit(f.fx.tag, rec) != "" {
		t.Fatal("only a reinstall of the installed tag is pinned to its commit")
	}
	// A missing or corrupted operator CLI or stale unit fails systemFilesMatch
	// so same-tag update / install.sh --update repairs it instead of skipping.
	_ = os.Remove(f.p.CLITarget)
	if systemFilesMatch(f.p, rec) {
		t.Fatal("missing CLI still matched systemFilesMatch")
	}
	writeFile(t, f.p.CLITarget, "tampered", 0o755)
	if systemFilesMatch(f.p, rec) {
		t.Fatal("corrupted CLI still matched systemFilesMatch")
	}
	writeFile(t, f.p.CLITarget, "installed binary", 0o755)
	writeFile(t, f.p.UnitPath(), "stale unit\n", 0o644)
	if systemFilesMatch(f.p, rec) {
		t.Fatal("stale systemd unit still matched systemFilesMatch")
	}
	writeFile(t, f.p.UnitPath(), string(deploy.ServiceUnit), 0o644)
	if !systemFilesMatch(f.p, rec) {
		t.Fatal("restored system files should match")
	}
	writeFile(t, f.p.BinPath(), "tampered", 0o755)
	if releaseBinaryMatches(f.p, rec) {
		t.Fatal("a changed binary still matches")
	}
	// Something else was installed since: the record is stale.
	writeFile(t, f.p.RevisionFile(), revNew+"\n", 0o644)
	if rec := readInstalledRelease(f.p); rec != nil {
		t.Fatalf("stale record believed: %+v", rec)
	}
	// The receipt of an updater from before the binary-only standard counts
	// when it names the installed commit.
	if err := EnsurePrivateDir(f.p.CosignCacheDir()); err != nil {
		t.Fatal(err)
	}
	writeFile(t, f.p.legacyReleaseReceipt(), "v2026.11.07.2 "+revNew+" "+strings.Repeat("a", 64)+"\n", 0o600)
	if rec := readInstalledRelease(f.p); rec.tagString() != "v2026.11.07.2" {
		t.Fatalf("legacy receipt: %+v", rec)
	}
	writeFile(t, f.p.RevisionFile(), revOld+"\n", 0o644)
	if rec := readInstalledRelease(f.p); rec.tagString() != "v2026.11.07.1" {
		t.Fatalf("a stale legacy receipt won: %+v", rec)
	}
}

func TestStageSignedRelease(t *testing.T) {
	f := newUpdateFixture(t)
	ctx := context.Background()
	stage := func(commit string) (string, string, error) {
		dir := privateTempDir(t)
		dst := filepath.Join(dir, "explorer")
		got, err := stageSignedRelease(ctx, f.p, f.fx.tag, commit, "v2026.11.07.1", false, dir, dst)
		return got, dst, err
	}
	// The commit comes from the signed release.json: no git, no checkout.
	got, dst, err := stage("")
	if err != nil || got != revNew {
		t.Fatalf("commit %q, %v", got, err)
	}
	if fi, err := os.Stat(dst); err != nil || fi.Mode().Perm() != 0o755 {
		t.Fatalf("staged binary: %v %v", fi, err)
	}
	if _, _, err := stage(revOld); err == nil || !strings.Contains(err.Error(), "refusing a release whose tag was moved") {
		t.Fatalf("moved tag: %v", err)
	}

	// Once cached, the release stays installable after GitHub prunes it.
	t.Setenv("EXPLORER_RELEASE_BASE_URL", f.srv.URL+"/pruned")
	if got, _, err := stage(""); err != nil || got != revNew {
		t.Fatalf("from the cache: %q %v", got, err)
	}

	// install.sh hands over a release it staged; its claimed tag is only
	// used once the signature confirms it.
	dir := filepath.Join(f.p.ReleaseCacheDir(), f.fx.tag.String())
	t.Setenv("EXPLORER_RELEASE_STAGING", dir)
	if tag, _, _, err := f.choose(updateOpts{yes: true}, ""); err != nil || tag != f.fx.tag {
		t.Fatalf("staged tag: %v %v", tag, err)
	}
	if got, _, err := stage(""); err != nil || got != revNew {
		t.Fatalf("pre-staged: %q %v", got, err)
	}
	u, _ := testUI()
	out := filepath.Join(privateTempDir(t), "explorer")
	if commit, tag, err := stageBootstrapBinary(ctx, u, f.p, bootstrapOpts{}, filepath.Dir(out), out); err != nil || commit != revNew || tag != f.fx.tag {
		t.Fatalf("bootstrap: %s %v %v", commit, tag, err)
	}
	// Re-running the installer must not silently go back a release.
	if err := writeInstalledRelease(f.p, mustTag(t, "v2026.11.07.3"), revOld); err != nil {
		t.Fatal(err)
	}
	if _, _, err := stageBootstrapBinary(ctx, u, f.p, bootstrapOpts{}, filepath.Dir(out), out+"2"); !errors.Is(err, ErrDowngrade) {
		t.Fatalf("bootstrap to an older latest: %v", err)
	}
	writeFile(t, filepath.Join(dir, ManifestFile), strings.ReplaceAll(string(f.fx.files[ManifestFile]), "2026.11.07.2", "2026.11.07.9"), 0o600)
	if _, _, err := stage(""); err == nil {
		t.Fatal("a tampered staging directory was accepted")
	}
}

// install.sh has no lock file beside it and carries the pins itself, and
// brings neither a checkout nor a toolchain to the box.
func TestInstallScriptPinsAndStaysBinaryOnly(t *testing.T) {
	root := filepath.Join("..", "..")
	script := readFile(t, filepath.Join(root, "install.sh"))
	pin := PinnedCosign()
	for _, want := range []string{
		`COSIGN_VERSION="` + pin.Version + `"`,
		`COSIGN_SHA256_AMD64="` + pin.SHA256["linux/amd64"] + `"`,
		`COSIGN_SHA256_ARM64="` + pin.SHA256["linux/arm64"] + `"`,
		`REPO="` + ReleaseRepository + `"`,
		`IDENTITY="` + strings.Replace(SignerIdentity, ReleaseRepository, "${REPO}", 1) + `"`,
		`ISSUER="` + OIDCIssuer + `"`,
	} {
		if !strings.Contains(script, want) {
			t.Errorf("install.sh lacks %s", want)
		}
	}
	for _, name := range []string{"install.sh", "scripts/bootstrap.sh", "scripts/update.sh"} {
		for i, line := range strings.Split(readFile(t, filepath.Join(root, name)), "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "#") {
				continue
			}
			if m := regexp.MustCompile(`\bgit (clone|fetch|-C|checkout)\b|golang|\bgo build\b|explorer-src`).FindString(line); m != "" {
				t.Errorf("%s:%d uses %q", name, i+1, m)
			}
		}
	}
}

// The shell half of the verification, with a stub cosign that accepts a
// bundle saying "sig:<file>" for exactly the release identity.
func TestInstallScriptVerifiesARelease(t *testing.T) {
	script := readFile(t, filepath.Join("..", "..", "install.sh"))
	lib, ok := strings.CutSuffix(strings.TrimSpace(script), `main "$@"`)
	if !ok {
		t.Fatal("install.sh does not end by calling main")
	}
	dir := privateTempDir(t)
	libFile := filepath.Join(dir, "lib.sh")
	writeFile(t, libFile, lib, 0o600)
	cosign := filepath.Join(dir, "cosign")
	writeFile(t, cosign, `#!/bin/bash
[[ $1 == verify-blob && $2 == --bundle && $4 == --certificate-identity && $5 == "`+SignerIdentity+`" \
  && $6 == --certificate-oidc-issuer && $7 == "`+OIDCIssuer+`" && $3 == "$8.sigstore.json" && $(<"$3") == "sig:${8##*/}" ]]
`, 0o755)
	run := func(expr string, args ...string) (string, error) {
		out, err := exec.Command("bash", append([]string{"-c", `source "$1"; shift; ` + expr, "test", libFile}, args...)...).CombinedOutput()
		return string(out), err
	}
	for name, tc := range map[string]struct {
		mutate func(map[string][]byte)
		tag    string
		want   string // "" = accepted
	}{
		"good":              {tag: "v2026.11.07.2"},
		"tampered binary":   {tag: "v2026.11.07.2", want: "does not match the signed SHA256SUMS", mutate: func(f map[string][]byte) { f["explorer-linux-amd64"] = []byte("x") }},
		"tampered json":     {tag: "v2026.11.07.2", want: "release.json does not match", mutate: func(f map[string][]byte) { f["release.json"] = []byte("{}") }},
		"unsigned sums":     {tag: "v2026.11.07.2", want: "FAILED for SHA256SUMS", mutate: func(f map[string][]byte) { f["SHA256SUMS.sigstore.json"] = nil }},
		"unsigned binary":   {tag: "v2026.11.07.2", want: "FAILED for explorer-linux-amd64", mutate: func(f map[string][]byte) { f["explorer-linux-amd64.sigstore.json"] = nil }},
		"another tag":       {tag: "v2026.11.07.3", want: "served under another tag"},
		"binary not listed": {tag: "v2026.11.07.2", want: "explorer-linux-amd64 does not match", mutate: func(f map[string][]byte) { f["SHA256SUMS"] = []byte("") }},
	} {
		fx := newReleaseFixture(t, "v2026.11.07.2", revNew)
		if tc.mutate != nil {
			tc.mutate(fx.files)
		}
		rel := privateTempDir(t)
		for file, data := range fx.files {
			writeFile(t, filepath.Join(rel, file), string(data), 0o600)
		}
		out, err := run(`verify_release "$@"`, cosign, rel, tc.tag, "amd64")
		if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(out, tc.want)) {
			t.Errorf("%s: %v\n%s", name, err, out)
		}
	}

	// A cosign other than the pinned one never runs.
	t.Setenv("EXPLORER_COSIGN_BIN", cosign)
	if out, err := run(`ensure_cosign "$@"`, filepath.Join(dir, "cache"), "amd64"); err == nil || !strings.Contains(out, "not the pinned build") {
		t.Errorf("unpinned cosign: %v\n%s", err, out)
	}
	fx := newReleaseFixture(t, "v2026.11.07.2", revNew)
	t.Setenv("EXPLORER_RELEASE_LATEST_URL", fx.server(t).URL+"/latest")
	if out, err := run(`latest_tag`); err != nil || out != "v2026.11.07.2" {
		t.Errorf("latest_tag: %v %q", err, out)
	}
	for _, args := range [][]string{{"--from-source"}, {"--bogus"}, {"--tag"}} {
		var ee *exec.ExitError
		if _, err := run(`main "$@"`, args...); !errors.As(err, &ee) || ee.ExitCode() != 2 {
			t.Errorf("install.sh %v: %v, want exit 2", args, err)
		}
	}
}

func TestVersionAndReleaseScriptsContract(t *testing.T) {
	scriptsDir := filepath.Join("..", "..", "scripts")
	out, err := exec.Command("bash", filepath.Join(scriptsDir, "version.sh"), "filter").CombinedOutput()
	if err != nil {
		t.Fatalf("version.sh filter: %v %s", err, out)
	}
	cmd := exec.Command("bash", filepath.Join(scriptsDir, "version.sh"), "filter")
	cmd.Stdin = strings.NewReader("v2026.11.07.1\nv1.2.3\nv2026.11.07.0\nv2026.11.07.12\n")
	filtered, err := cmd.CombinedOutput()
	if err != nil || string(filtered) != "v2026.11.07.1\nv2026.11.07.12\n" {
		t.Fatalf("filtered = %q, err = %v", filtered, err)
	}

	// release-push-rejection.sh classifies contention, workflow-permission, and other.
	dir := t.TempDir()
	for name, tc := range map[string]struct{ log, want string }{
		"contention":          {"! [rejected] v2026.11.07.1 -> v2026.11.07.1 (already exists)\n", "contention"},
		"workflow-permission": {"! [remote rejected] (refusing to allow a GitHub App to create or update workflow `.github/workflows/ci.yml` without `workflows` permission)\n", "workflow-permission"},
		"other":               {"remote: error: GH006: Protected branch update failed\n", "other"},
	} {
		logFile := filepath.Join(dir, name+".log")
		writeFile(t, logFile, tc.log, 0o644)
		got, err := exec.Command("bash", filepath.Join(scriptsDir, "release-push-rejection.sh"), logFile).CombinedOutput()
		if err != nil || strings.TrimSpace(string(got)) != tc.want {
			t.Fatalf("%s: got %q, err %v (want %q)", name, got, err, tc.want)
		}
	}

	// retry-transient.sh retries transient failures and stops on permanent ones.
	counter := filepath.Join(dir, "count")
	flaky := filepath.Join(dir, "flaky.sh")
	writeFile(t, flaky, "#!/bin/sh\nc=$(cat "+counter+" 2>/dev/null || echo 0)\nc=$((c+1))\necho $c > "+counter+"\nif [ $c -lt 2 ]; then echo 'HTTP 503 Service Unavailable' >&2; exit 1; fi\n", 0o755)
	retryCmd := exec.Command("bash", filepath.Join(scriptsDir, "retry-transient.sh"), flaky)
	retryCmd.Env = append(os.Environ(), "RETRY_BASE_DELAY=0", "RETRY_ATTEMPTS=3")
	if out, err := retryCmd.CombinedOutput(); err != nil {
		t.Fatalf("retry-transient.sh failed: %v\n%s", err, out)
	}
	perm := filepath.Join(dir, "perm.sh")
	writeFile(t, perm, "#!/bin/sh\necho 'HTTP 403 Forbidden' >&2\nexit 1\n", 0o755)
	permCmd := exec.Command("bash", filepath.Join(scriptsDir, "retry-transient.sh"), perm)
	permCmd.Env = append(os.Environ(), "RETRY_BASE_DELAY=0", "RETRY_ATTEMPTS=3")
	if out, err := permCmd.CombinedOutput(); err == nil || !strings.Contains(string(out), "retrying cannot fix") {
		t.Fatalf("expected permanent error not to retry: %v\n%s", err, out)
	}

	// .github/workflows/release.yml pins SignerIdentity and cosign.lock.
	wf, err := os.ReadFile(filepath.Join("..", "..", ".github", "workflows", "release.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		SignerIdentity,
		OIDCIssuer,
		"github.com/ElcanoTek/explorer/internal/version.revision=",
		"scripts/retry-transient.sh",
		"scripts/release-push-rejection.sh",
		"scripts/release-newer-published.sh",
	} {
		if !bytes.Contains(wf, []byte(want)) {
			t.Errorf("release.yml missing %q", want)
		}
	}
}
