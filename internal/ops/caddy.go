// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 ElcanoTek, Inc.

package ops

import (
	"bufio"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/ElcanoTek/explorer/deploy"
)

// CaddyMarker is the first line of every Explorer site block. It is a
// compatibility identifier: bootstrap must recognise (and clean up) copies
// written by older releases, so it never changes.
const CaddyMarker = "# Caddy site block for Explorer, imported by /etc/caddy/Caddyfile via"

var reImport = regexp.MustCompile(`^\s*import\s+(.+)$`)

// caddyIsOurs reports whether path is a regular file (not a link) whose
// first line is the marker.
func caddyIsOurs(path string) bool {
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() {
		return false
	}
	f, err := os.Open(path) //nolint:gosec // G304: a path the installer chose, not request input.
	if err != nil {
		return false
	}
	defer f.Close()
	line, _ := bufio.NewReader(f).ReadString('\n')
	return strings.TrimRight(line, "\n") == CaddyMarker
}

// caddyImports lists the import patterns of a Caddyfile, quoted or bare.
func caddyImports(caddyfile string) []string {
	raw, err := os.ReadFile(caddyfile) //nolint:gosec // G304: a path the installer chose, not request input.
	if err != nil {
		return nil
	}
	var out []string
	for _, line := range strings.Split(string(raw), "\n") {
		m := reImport.FindStringSubmatch(strings.TrimRight(line, "\r"))
		if m == nil {
			continue
		}
		rest := strings.TrimSpace(m[1])
		var pattern string
		if rest != "" && (rest[0] == '"' || rest[0] == '\'') {
			q := rest[0]
			end := strings.IndexByte(rest[1:], q)
			if end < 0 {
				continue
			}
			pattern = rest[1 : 1+end]
			tail := strings.TrimSpace(rest[2+end:])
			if tail != "" && !strings.HasPrefix(tail, "#") {
				continue
			}
		} else {
			pattern = strings.Fields(rest + " ")[0]
		}
		if pattern != "" {
			out = append(out, pattern)
		}
	}
	return out
}

// realpathM resolves symlinks in the existing part of path and keeps the
// rest literally (realpath -m).
func realpathM(path string) string {
	path = filepath.Clean(path)
	var tail []string
	p := path
	for {
		if r, err := filepath.EvalSymlinks(p); err == nil {
			return filepath.Join(append([]string{r}, tail...)...)
		}
		parent := filepath.Dir(p)
		if parent == p {
			return path
		}
		tail = append([]string{filepath.Base(p)}, tail...)
		p = parent
	}
}

// caddyCandidate synthesises the Explorer file name an import glob in a
// concrete directory would load: '*' becomes "explorer" ('*' alone gives
// explorer.caddy), '?' becomes 'x'.
func caddyCandidate(caddyfile, pattern string) (string, bool) {
	dir, glob := filepath.Dir(pattern), filepath.Base(pattern)
	if strings.ContainsAny(dir, "*?[") || !strings.ContainsAny(glob, "*?[") {
		return "", false
	}
	if !strings.HasPrefix(dir, "/") {
		dir = filepath.Join(filepath.Dir(caddyfile), dir)
	}
	dir = realpathM(dir)
	name := strings.ReplaceAll(strings.ReplaceAll(glob, "*", "explorer"), "?", "x")
	if glob == "*" {
		name = "explorer.caddy"
	}
	if ok, err := filepath.Match(glob, name); err != nil || !ok {
		return "", false
	}
	return filepath.Join(dir, name), true
}

type caddyPlan struct {
	target     string
	addImport  bool
	candidates []string
}

// planCaddySite picks where the Explorer site block goes: an existing
// marker-owned copy the Caddyfile already loads, else a free name under an
// imported glob, else conf.d/explorer.caddy plus a new import line. An
// occupied, unmarked file is never chosen.
func planCaddySite(caddyfile string) (caddyPlan, error) {
	var plan caddyPlan
	for _, pattern := range caddyImports(caddyfile) {
		if c, ok := caddyCandidate(caddyfile, pattern); ok {
			plan.candidates = append(plan.candidates, c)
		}
	}
	for _, c := range plan.candidates {
		if caddyIsOurs(c) {
			plan.target = c
			return plan, nil
		}
	}
	for _, c := range plan.candidates {
		if !exists(c) {
			plan.target = c
			return plan, nil
		}
	}
	plan.target = realpathM(filepath.Join(filepath.Dir(caddyfile), "conf.d", "explorer.caddy"))
	plan.addImport = true
	if exists(plan.target) && !caddyIsOurs(plan.target) {
		return plan, errors.New("no safe Caddy site path is available: " + plan.target + " exists and is not Explorer's")
	}
	return plan, nil
}

// removeStaleCaddySites deletes marker-owned Explorer site blocks other
// than target from every directory a candidate lives in.
func removeStaleCaddySites(caddyfile string, plan caddyPlan) ([]string, error) {
	dirs := map[string]bool{}
	for _, c := range append(append([]string{}, plan.candidates...),
		filepath.Join(filepath.Dir(caddyfile), "conf.d", "explorer.caddy"),
		filepath.Join(filepath.Dir(caddyfile), "Caddyfile.d", "explorer.caddyfile")) {
		d := filepath.Dir(c)
		if fi, err := os.Lstat(d); err == nil && fi.IsDir() {
			dirs[d] = true
		}
	}
	var removed []string
	for d := range dirs {
		entries, err := os.ReadDir(d)
		if err != nil {
			return removed, err
		}
		for _, e := range entries {
			path := filepath.Join(d, e.Name())
			if path == plan.target || e.Type()&fs.ModeType != 0 {
				continue
			}
			if caddyIsOurs(path) {
				if err := os.Remove(path); err != nil {
					return removed, err
				}
				removed = append(removed, path)
			}
		}
	}
	return removed, nil
}

// renderCaddySite fills the site template for host; without Let's Encrypt
// it pins `tls internal` inside the site block.
func renderCaddySite(host string, letsEncrypt bool) string {
	site := strings.ReplaceAll(string(deploy.CaddySite), "{{HOSTNAME}}", host)
	if letsEncrypt {
		return site
	}
	var out []string
	for _, line := range strings.Split(site, "\n") {
		out = append(out, line)
		if line == host+" {" {
			out = append(out, "\ttls internal")
		}
	}
	return strings.Join(out, "\n")
}

// adaptedHasSite reports whether `caddy adapt` JSON contains a route that
// matches host and reverse-proxies to upstream: a site that is written but
// never loaded is invisible until someone opens the URL.
func adaptedHasSite(adapted []byte, host, upstream string) bool {
	var doc struct {
		Apps struct {
			HTTP struct {
				Servers map[string]struct {
					Routes []json.RawMessage `json:"routes"`
				} `json:"servers"`
			} `json:"http"`
		} `json:"apps"`
	}
	if json.Unmarshal(adapted, &doc) != nil {
		return false
	}
	for _, srv := range doc.Apps.HTTP.Servers {
		for _, raw := range srv.Routes {
			var route struct {
				Match []struct {
					Host []string `json:"host"`
				} `json:"match"`
			}
			if json.Unmarshal(raw, &route) != nil {
				continue
			}
			hostOK := false
			for _, m := range route.Match {
				for _, h := range m.Host {
					if h == host {
						hostOK = true
					}
				}
			}
			if !hostOK {
				continue
			}
			var tree any
			if json.Unmarshal(raw, &tree) == nil && proxiesTo(tree, upstream) {
				return true
			}
		}
	}
	return false
}

// proxiesTo walks any JSON value for a reverse_proxy handler dialling upstream.
func proxiesTo(v any, upstream string) bool {
	switch t := v.(type) {
	case map[string]any:
		if t["handler"] == "reverse_proxy" {
			if ups, ok := t["upstreams"].([]any); ok {
				for _, up := range ups {
					if m, ok := up.(map[string]any); ok && m["dial"] == upstream {
						return true
					}
				}
			}
		}
		for _, child := range t {
			if proxiesTo(child, upstream) {
				return true
			}
		}
	case []any:
		for _, child := range t {
			if proxiesTo(child, upstream) {
				return true
			}
		}
	}
	return false
}

// caddyAccessLogRedaction reads a site file and reports whether it writes an
// access log (a `log` directive directly inside a site block) and, if so,
// whether every such log cuts the query string out of the logged URI.
// Explorer's query strings carry search terms, senders, subjects, S3 keys,
// attachment names and signed download tickets, so an access log may keep
// the path only. A filter on request>uri counts when it removes the field
// (delete), or when it is a regexp rewrite that caddyURIRegexpDropsQuery has
// run and seen remove the whole query. A rewrite of one parameter
// (`ticket=[^&]*`) does not count, and neither does the per-parameter
// `query` filter: both cover only what they name.
func caddyAccessLogRedaction(text string) (logs, redacted bool) {
	redacted = true
	depth, logDepth, found := 0, -1, false
	for _, line := range strings.Split(text, "\n") {
		code := caddyCode(line)
		if code == "" {
			continue
		}
		fields := strings.Fields(code)
		opens := strings.HasSuffix(code, "{")
		switch {
		case logDepth < 0 && depth == 1 && fields[0] == "log":
			logs = true
			if !opens {
				redacted = false // a bare `log`: Caddy's default format, whole URI
				continue
			}
			logDepth, found = depth, false
		case logDepth >= 0 && len(fields) >= 2 && fields[0] == "request>uri":
			args := caddyArgs(code)
			if fields[1] == "delete" && len(args) == 2 {
				found = true
			}
			if fields[1] == "regexp" && (len(args) == 3 || len(args) == 4) {
				found = found || caddyURIRegexpDropsQuery(args[2], strings.Join(args[3:], ""))
			}
		}
		if opens {
			depth++
		}
		if fields[0] == "}" {
			depth--
			if logDepth >= 0 && depth == logDepth {
				redacted, logDepth = redacted && found, -1
			}
		}
	}
	if logDepth >= 0 {
		redacted = false // unterminated block: do not vouch for it
	}
	return logs, logs && redacted
}

// caddyArgs splits one Caddyfile line into its tokens the way Caddy's lexer
// does for the cases a filter rule uses: bare words, "double quoted" (a
// backslash escapes only a quote) and `backquoted` (verbatim).
func caddyArgs(code string) []string {
	var args []string
	for i := 0; i < len(code); {
		switch c := code[i]; c {
		case ' ', '\t':
			i++
		case '"', '`':
			var b strings.Builder
			j := i + 1
			for ; j < len(code) && code[j] != c; j++ {
				if c == '"' && code[j] == '\\' && j+1 < len(code) && code[j+1] == '"' {
					j++
				}
				b.WriteByte(code[j])
			}
			args = append(args, b.String())
			i = j + 1
		default:
			j := i
			for j < len(code) && code[j] != ' ' && code[j] != '\t' {
				j++
			}
			args = append(args, code[i:j])
			i = j
		}
	}
	return args
}

// caddyURIRegexpDropsQuery runs a `request>uri regexp <pattern>
// <replacement>` rule the way Caddy does (Go's regexp.ReplaceAllString) over
// probe URIs and reports whether nothing of any query survives it. The rule
// is judged by what it does, not by how it is spelled: `[?].*`, `\?.*$` and
// `^([^?]*)\?.*` → `$1` all pass, while a rule that rewrites one parameter,
// keeps the first one, or leaves the keys in place does not. A pattern that
// does not compile is no redaction at all.
func caddyURIRegexpDropsQuery(pattern, replacement string) bool {
	re, err := regexp.Compile(pattern)
	if err != nil {
		return false
	}
	// Each path is logged with several different queries. A rule that drops
	// the query maps all of them to one output per path, and that output
	// holds none of the probe words (parameter names and values alike).
	queries := []string{
		"zqsender=zqalice%40zqclient.example&zqsubject=zqinvoice+zqtotals&zqrun=1",
		"zqs3key=zqemails%2Fzq2026%2Fzqobject&zqfilename=zqreport.pdf",
		"zqticket=zqtkt_0123456789abcdef",
		"zqa=1?zqb=2&&zqc=%3Fzqd&zqe",
		"zqkeywords=zqone,zqtwo&zqdatefrom=2026-06-01&zqsearchjob=zq0123abcd#zqfrag",
		"zqonly",
		"=zqvalue",
	}
	for _, path := range []string{"/", "/email", "/attachment", "/outbox", "/api/v1/download", "/auth/callback", "/a/b.c"} {
		first := ""
		for i, q := range queries {
			out := re.ReplaceAllString(path+"?"+q, replacement)
			if strings.Contains(out, "zq") || !strings.HasPrefix(out, path) {
				return false
			}
			if i == 0 {
				first = out
			} else if out != first {
				return false
			}
		}
	}
	return true
}

// caddySiteHost finds the installed Explorer site block the way bootstrap
// would place it, and returns its path and hostname ("" when none).
func caddySiteHost(caddyfile string) (string, string) {
	plan, err := planCaddySite(caddyfile)
	if err != nil || plan.addImport || !caddyIsOurs(plan.target) {
		return "", ""
	}
	raw, err := os.ReadFile(plan.target)
	if err != nil {
		return "", ""
	}
	for _, line := range strings.Split(string(raw), "\n") {
		s := strings.TrimSpace(line)
		if s != "" && !strings.HasPrefix(s, "#") && !strings.HasPrefix(s, "import") &&
			!strings.HasPrefix(s, "}") && strings.HasSuffix(s, "{") {
			return plan.target, strings.TrimSpace(strings.TrimRight(strings.TrimSpace(strings.TrimSuffix(s, "{")), "{"))
		}
	}
	return "", ""
}

// caddyServersOption limits every Caddy server to HTTP/1.1 and HTTP/2. Caddy
// otherwise advertises HTTP/3 (Alt-Svc h3) on UDP 443, which bootstrap's
// firewall (the firewalld https service: TCP 443) never opens, so every
// browser tries QUIC, times out and falls back on each fresh visit.
const caddyServersOption = "\tservers {\n\t\tprotocols h1 h2\n\t}"

// caddyCode strips a Caddyfile line's comment (a '#' at the start or after
// whitespace) and surrounding space.
func caddyCode(line string) string {
	for i := 0; i < len(line); i++ {
		if line[i] == '#' && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t') {
			line = line[:i]
			break
		}
	}
	return strings.TrimSpace(line)
}

// caddyGlobalBlock finds the global options block: the first code line is a
// bare '{', closed by the matching '}' (brace depth). It returns the line
// indexes of both, or ok=false when the file has no (terminated) block.
func caddyGlobalBlock(lines []string) (open, end int, ok bool) {
	open = -1
	depth := 0
	for i, line := range lines {
		code := caddyCode(line)
		if open < 0 {
			if code == "" {
				continue
			}
			if code != "{" {
				return 0, 0, false
			}
			open = i
		}
		depth += strings.Count(code, "{") - strings.Count(code, "}")
		if depth == 0 {
			return open, i, true
		}
	}
	return 0, 0, false
}

// caddyServerProtocols reads the `protocols` of the global block's `servers`
// options. A `servers` option applies to the listener address it names, or
// to every server when it names none, so all is the protocols of an unscoped
// block (empty when none sets them) and h3 is whether any block, scoped or
// not, lists h3. servers is whether there is any `servers` option at all.
func caddyServerProtocols(lines []string) (servers bool, all string, h3 bool) {
	open, end, ok := caddyGlobalBlock(lines)
	if !ok {
		return false, "", false
	}
	depth, inServers, scoped := 1, false, false
	for _, line := range lines[open+1 : end] {
		code := caddyCode(line)
		f := strings.Fields(code)
		if depth == 1 && len(f) > 0 {
			inServers = f[0] == "servers"
			scoped = inServers && len(f) > 1 && f[1] != "{"
			servers = servers || inServers
		}
		if inServers && depth == 2 && len(f) > 0 && f[0] == "protocols" {
			if slices.Contains(f[1:], "h3") {
				h3 = true
			}
			if !scoped {
				all = strings.Join(f[1:], " ")
			}
		}
		depth += strings.Count(code, "{") - strings.Count(code, "}")
	}
	return servers, all, h3
}

// caddyServesHTTP3 reports whether the Caddyfile leaves HTTP/3 on for some
// server: unless a `servers` option with no listener address limits the
// protocols of every server, the HTTPS listener keeps Caddy's default
// (h1 h2 h3), and any `servers` block that lists h3 turns it on there.
func caddyServesHTTP3(text string) bool {
	_, all, h3 := caddyServerProtocols(strings.Split(text, "\n"))
	return h3 || all == ""
}

// caddyImportedGlobal returns the file a Caddyfile without a global block of
// its own takes one from: Caddy expands imports in place before parsing, so
// when the first directive is `import <pattern>` and the first imported file
// with any directives opens with a bare `{`, that block is the file set's
// global options. Relative patterns resolve against dir (the main
// Caddyfile's directory). "" when there is no such import.
func caddyImportedGlobal(dir, text string) string {
	lines := strings.Split(text, "\n")
	if _, _, ok := caddyGlobalBlock(lines); ok {
		return ""
	}
	for _, line := range lines {
		f := strings.Fields(caddyCode(line))
		if len(f) == 0 {
			continue
		}
		if f[0] != "import" || len(f) < 2 {
			return ""
		}
		pattern := strings.Trim(f[1], `"'`)
		if !filepath.IsAbs(pattern) {
			pattern = filepath.Join(dir, pattern)
		}
		matches, err := filepath.Glob(pattern)
		if err != nil {
			return ""
		}
		for _, m := range matches {
			raw, err := os.ReadFile(m) //nolint:gosec // G304: a path the root-owned Caddyfile imports.
			if err != nil {
				continue
			}
			for _, l := range strings.Split(string(raw), "\n") {
				if code := caddyCode(l); code != "" {
					if code == "{" {
						return m
					}
					return ""
				}
			}
		}
		return ""
	}
	return ""
}

// ensureCaddyGlobals returns the main Caddyfile with one global options
// block holding `email <email>` (when given and no email is set anywhere
// yet) and the HTTP/1.1 + HTTP/2 servers option. It merges into an existing
// global block (Caddy rejects a second one) and is idempotent. A block that
// already sets protocols is left alone; one with a `servers` option but no
// protocols, or only listener-scoped ones, is not guessed at, and warn says
// so. dir is the main Caddyfile's directory: when the global block comes
// from a file the Caddyfile imports first, nothing is changed (a second
// block would make the set invalid) and warn names that file.
func ensureCaddyGlobals(dir, text, email string) (out, warn string) {
	if imported := caddyImportedGlobal(dir, text); imported != "" {
		return text, "the Caddy global options block comes from " + imported + "; add `servers { protocols h1 h2 }` (and the ACME email) there by hand"
	}
	addEmail := email != "" && !hasCaddyEmail(text)
	lines := strings.Split(text, "\n")
	open, end, ok := caddyGlobalBlock(lines)
	if !ok {
		var block []string
		block = append(block, "{")
		if addEmail {
			block = append(block, "\temail "+email)
		}
		block = append(block, caddyServersOption, "}", "")
		at := 0
		for at < len(lines) && caddyCode(lines[at]) == "" {
			at++
		}
		if at == len(lines) { // nothing but comments: put the block at the end
			if head := strings.TrimRight(text, "\n"); head != "" {
				return head + "\n\n" + strings.Join(block, "\n"), ""
			}
			return strings.Join(block, "\n"), ""
		}
		return strings.Join(append(append(append([]string{}, lines[:at]...), block...), lines[at:]...), "\n"), ""
	}
	var insert []string
	servers, all, _ := caddyServerProtocols(lines)
	switch {
	case all != "":
	case servers:
		warn = "the Caddy global options block has a servers option that does not set protocols for every server; add `protocols h1 h2` to it by hand"
	default:
		insert = append(insert, caddyServersOption)
	}
	result := append([]string{}, lines[:open+1]...)
	if addEmail {
		result = append(result, "\temail "+email)
	}
	result = append(result, lines[open+1:end]...)
	result = append(result, insert...)
	result = append(result, lines[end:]...)
	return strings.Join(result, "\n"), warn
}
