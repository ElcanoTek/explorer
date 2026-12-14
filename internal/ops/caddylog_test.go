// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 ElcanoTek, Inc.

package ops

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// logBlock returns the lines of the site's `log { ... }` block, comments
// stripped.
func logBlock(t *testing.T, site string) []string {
	t.Helper()
	var out []string
	depth, in := 0, false
	for _, line := range strings.Split(site, "\n") {
		code := caddyCode(line)
		if code == "" {
			continue
		}
		if !in && depth == 1 && code == "log {" {
			in = true
		}
		if in {
			out = append(out, code)
		}
		if strings.HasSuffix(code, "{") {
			depth++
		}
		if code == "}" {
			depth--
			if in && depth == 1 {
				return out
			}
		}
	}
	t.Fatalf("no terminated log block in:\n%s", site)
	return nil
}

// The Caddyfile bootstrap renders must not write query strings to the
// access log: Explorer's carry search terms, senders, subjects, S3 keys,
// attachment names and signed download tickets.
func TestRenderedCaddyfileRedactsQueryStrings(t *testing.T) {
	for name, letsEncrypt := range map[string]bool{"lets encrypt": true, "tls internal": false} {
		site := renderCaddySite("explorer.example", letsEncrypt)
		if logs, redacted := caddyAccessLogRedaction(site); !logs || !redacted {
			t.Fatalf("%s: logs=%v redacted=%v\n%s", name, logs, redacted, site)
		}
		block := logBlock(t, site)
		joined := "\n" + strings.Join(block, "\n") + "\n"
		// The filter must wrap the output format, not replace or follow it:
		// a plain `format console` beside it would log the raw request.
		for _, want := range []string{"\nformat filter {\n", "\nwrap console\n", "\nfields {\n", "\noutput stdout\n"} {
			if !strings.Contains(joined, want) {
				t.Errorf("%s: log block lacks %q:\n%s", name, strings.TrimSpace(want), joined)
			}
		}
		if strings.Contains(joined, "\nformat console\n") || strings.Contains(joined, "\nformat json\n") {
			t.Errorf("%s: an unfiltered format is configured:\n%s", name, joined)
		}
		// Headers that repeat the URL or carry a credential are dropped.
		for _, field := range []string{"request>headers>Referer", "request>headers>Cookie", "request>headers>Authorization",
			"resp_headers>Location", "resp_headers>Set-Cookie"} {
			if !strings.Contains(joined, "\n"+field+" delete\n") {
				t.Errorf("%s: %s is not deleted from the access log", name, field)
			}
		}
	}
}

// The rule Caddy applies to request>uri, run here with the same regexp
// engine (Caddy's filter is Go's regexp.ReplaceAllString): nothing after
// the "?" survives, whatever the parameters are called.
func TestCaddyURIFilterRemovesEveryQueryString(t *testing.T) {
	var pattern, replacement string
	for _, line := range logBlock(t, renderCaddySite("explorer.example", true)) {
		if f := strings.Fields(line); len(f) == 4 && f[0] == "request>uri" && f[1] == "regexp" {
			pattern, replacement = strings.Trim(f[2], `"`), strings.Trim(f[3], `"`)
		}
	}
	if pattern == "" {
		t.Fatal("no `request>uri regexp <pattern> <replacement>` line in the rendered log block")
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		t.Fatalf("pattern %q: %v", pattern, err)
	}
	secrets := []string{"reports@vendor.example", "Quarterly", "invoice", "emails%2F2026", "secret.pdf", "tkt_", "abc123", "2026-06-01"}
	for uri, want := range map[string]string{
		"/?run_search=1&mode=exact&sender=reports@vendor.example&subject=Quarterly+numbers": "/" + replacement,
		"/?mode=fuzzy&keywords=invoice,abc123&date_from=2026-06-01&search_job=abc123":       "/" + replacement,
		"/email?s3_key=emails%2F2026%2F06%2F01%2Fabc123":                                    "/email" + replacement,
		"/attachment?s3_key=emails%2F2026%2Fabc123&filename=secret.pdf":                     "/attachment" + replacement,
		"/outbox?mode=exact&recipient=reports@vendor.example":                               "/outbox" + replacement,
		"/api/v1/download?ticket=tkt_abc123":                                                "/api/v1/download" + replacement,
		"/auth/callback?code=abc123&state=abc123":                                           "/auth/callback" + replacement,
		"/?a=1?b=invoice&c=?abc123":                                                         "/" + replacement,
		"/static/v-0123456789ab/styles.css":                                                 "/static/v-0123456789ab/styles.css",
		"/health":                                                                           "/health",
		"/":                                                                                 "/",
	} {
		got := re.ReplaceAllString(uri, replacement)
		if got != want {
			t.Errorf("%q → %q, want %q", uri, got, want)
		}
		for _, s := range secrets {
			if strings.Contains(got, s) {
				t.Errorf("%q → %q still holds %q", uri, got, s)
			}
		}
	}
}

func TestCaddyAccessLogRedactionJudgesSiteFiles(t *testing.T) {
	site := func(log string) string {
		return CaddyMarker + "\nexplorer.example {\n\treverse_proxy 127.0.0.1:8080\n" + log + "}\n"
	}
	for name, tc := range map[string]struct {
		text           string
		logs, redacted bool
	}{
		"no access log":    {site(""), false, false},
		"bare log":         {site("\tlog\n"), true, false},
		"console format":   {site("\tlog {\n\t\toutput stdout\n\t\tformat console\n\t}\n"), true, false},
		"json format":      {site("\tlog {\n\t\tformat json\n\t}\n"), true, false},
		"uri deleted":      {site("\tlog {\n\t\tformat filter {\n\t\t\twrap json\n\t\t\tfields {\n\t\t\t\trequest>uri delete\n\t\t\t}\n\t\t}\n\t}\n"), true, true},
		"uri rewritten":    {site("\tlog {\n\t\tformat filter {\n\t\t\trequest>uri regexp \"[?].*\" \"\"\n\t\t}\n\t}\n"), true, true},
		"named keys only":  {site("\tlog {\n\t\tformat filter {\n\t\t\trequest>uri query {\n\t\t\t\tdelete sender\n\t\t\t}\n\t\t}\n\t}\n"), true, false},
		"commented out":    {site("\tlog {\n\t\tformat filter {\n\t\t\t# request>uri delete\n\t\t\twrap console\n\t\t}\n\t}\n"), true, false},
		"other field only": {site("\tlog {\n\t\tformat filter {\n\t\t\trequest>headers>Cookie delete\n\t\t}\n\t}\n"), true, false},
		"one of two sites unredacted": {site("\tlog {\n\t\tformat filter {\n\t\t\trequest>uri delete\n\t\t}\n\t}\n") +
			"other.example {\n\tlog {\n\t\tformat console\n\t}\n}\n", true, false},
		"filter outside the log block": {site("\theader {\n\t\trequest>uri delete\n\t}\n\tlog {\n\t\tformat console\n\t}\n"), true, false},
		"unterminated":                 {CaddyMarker + "\nexplorer.example {\n\tlog {\n\t\trequest>uri delete\n", true, false},
		"the template before this":     {site("\tlog {\n\t\toutput stdout\n\t\tformat console\n\t}\n"), true, false},
	} {
		logs, redacted := caddyAccessLogRedaction(tc.text)
		if logs != tc.logs || redacted != tc.redacted {
			t.Errorf("%s: logs=%v redacted=%v, want %v %v", name, logs, redacted, tc.logs, tc.redacted)
		}
	}
}

// A box installed before the redaction keeps its old site file until it is
// refreshed; doctor says so.
func TestDoctorWarnsWhenTheInstalledCaddySiteLogsQueryStrings(t *testing.T) {
	fx := newDoctorFixture(t, healthyDotenv())
	fx.f.tools["caddy"] = true
	caddyDir := filepath.Dir(fx.d.p.Caddyfile)
	if err := os.MkdirAll(filepath.Join(caddyDir, "conf.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, fx.d.p.Caddyfile, "import conf.d/*.caddy\n", 0o644)
	target := filepath.Join(caddyDir, "conf.d", "explorer.caddy")

	old := CaddyMarker + "\nexplorer.example {\n\treverse_proxy 127.0.0.1:8080\n\tlog {\n\t\toutput stdout\n\t\tformat console\n\t}\n}\n"
	writeFile(t, target, old, 0o644)
	c := fx.run(t)["caddy-log-redaction"]
	if c.Status != "warn" || !strings.Contains(c.Detail, target) || !strings.Contains(c.Detail, "explorer tls reload") {
		t.Fatalf("old site file: %+v", c)
	}

	writeFile(t, target, renderCaddySite("explorer.example", true), 0o644)
	if c := fx.run(t)["caddy-log-redaction"]; c.Status != "ok" {
		t.Fatalf("rendered site file: %+v", c)
	}

	// A site with no access log has nothing to redact, so nothing to report.
	writeFile(t, target, CaddyMarker+"\nexplorer.example {\n\treverse_proxy 127.0.0.1:8080\n}\n", 0o644)
	if _, present := fx.run(t)["caddy-log-redaction"]; present {
		t.Fatal("caddy-log-redaction reported for a site without an access log")
	}
}

// A `request>uri regexp` rule is judged by what it does to a URI, not by
// being there: one that rewrites a single parameter still logs the search
// terms and S3 keys, and must not earn "the access log drops query strings".
func TestCaddyURIRegexpMustRemoveTheWholeQuery(t *testing.T) {
	for name, tc := range map[string]struct {
		pattern, replacement string
		drops                bool
	}{
		"the template's rule":      {"[?].*", "?redacted", true},
		"escaped, empty":           {`\?.*`, "", true},
		"anchored":                 {`\?.*$`, "", true},
		"capture the path":         {`^([^?]*)\?.*$`, "${1}", true},
		"whole URI replaced":       {`^(/[^?]*).*$`, "$1", true},
		"one parameter":            {"ticket=[^&]*", "ticket=redacted", false},
		"one parameter, removed":   {"[?&]s3_key=[^&]*", "", false},
		"values only":              {"=[^&]*", "=x", false},
		"first parameter kept":     {"&.*", "", false},
		"only when it has sender":  {`\?.*sender.*`, "", false},
		"query kept in a group":    {`\?(.*)`, "?[$1]", false},
		"non-greedy to first amp":  {`\?.*?&`, "?", false},
		"fragment only":            {"#.*", "", false},
		"matches nothing":          {"zzz", "", false},
		"does not compile":         {"[?.*", "", false},
		"empty pattern":            {"", "", false},
		"path rewritten too":       {"^.*$", "redacted", false},
		"lowercase letters masked": {"[a-z]", "x", false},
	} {
		if got := caddyURIRegexpDropsQuery(tc.pattern, tc.replacement); got != tc.drops {
			t.Errorf("%s: %q → %q: drops=%v, want %v", name, tc.pattern, tc.replacement, got, tc.drops)
		}
	}

	site := func(rule string) string {
		return CaddyMarker + "\nexplorer.example {\n\tlog {\n\t\tformat filter {\n\t\t\twrap console\n\t\t\tfields {\n\t\t\t\t" +
			rule + "\n\t\t\t}\n\t\t}\n\t}\n}\n"
	}
	for name, tc := range map[string]struct {
		rule     string
		redacted bool
	}{
		"one parameter":        {`request>uri regexp "ticket=[^&]*" "ticket=redacted"`, false},
		"values only":          {`request>uri regexp "=[^&]*" "=x"`, false},
		"no pattern":           {`request>uri regexp`, false},
		"bad pattern":          {`request>uri regexp "[?.*" ""`, false},
		"too many arguments":   {`request>uri regexp "[?].*" "" extra`, false},
		"delete with a tail":   {`request>uri delete please`, false},
		"quoted":               {`request>uri regexp "[?].*" "?redacted"`, true},
		"backquoted":           {"request>uri regexp `\\?.*` `?redacted`", true},
		"bare, no replacement": {`request>uri regexp [?].*`, true},
		"quoted, with a space": {`request>uri regexp "[?].*" "? redacted"`, true},
		"delete":               {`request>uri delete`, true},
		"partial, then whole":  {"request>uri regexp \"ticket=[^&]*\" \"\"\n\t\t\t\trequest>uri regexp \"[?].*\" \"\"", true},
	} {
		if _, redacted := caddyAccessLogRedaction(site(tc.rule)); redacted != tc.redacted {
			t.Errorf("%s: redacted=%v, want %v", name, redacted, tc.redacted)
		}
	}

	// Doctor on a customised site with a one-parameter rewrite: a warning,
	// not "Caddy's access log drops query strings".
	fx := newDoctorFixture(t, healthyDotenv())
	fx.f.tools["caddy"] = true
	caddyDir := filepath.Dir(fx.d.p.Caddyfile)
	if err := os.MkdirAll(filepath.Join(caddyDir, "conf.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, fx.d.p.Caddyfile, "import conf.d/*.caddy\n", 0o644)
	writeFile(t, filepath.Join(caddyDir, "conf.d", "explorer.caddy"),
		strings.Replace(site(`request>uri regexp "ticket=[^&]*" "ticket=redacted"`), "\tlog {", "\treverse_proxy 127.0.0.1:8080\n\tlog {", 1), 0o644)
	if c := fx.run(t)["caddy-log-redaction"]; c.Status != "warn" || !strings.Contains(c.Detail, "rewrites only part of it") {
		t.Fatalf("partial rewrite: %+v", c)
	}
}
