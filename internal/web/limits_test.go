// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 ElcanoTek, Inc.

package web

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/ElcanoTek/explorer/internal/limit"
)

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if ok() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func jobParam(t *testing.T, resp response) string {
	t.Helper()
	loc, err := url.Parse(resp.Header.Get("Location"))
	if resp.StatusCode != http.StatusSeeOther || err != nil || loc.Query().Get("search_job") == "" {
		t.Fatalf("expected a redirect to a search job, got %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	return loc.Query().Get("search_job")
}

// More searches than the per-user or the global limit allows are refused
// with 429: no job, no goroutine and no S3 call is created for them. The
// same search asked for twice is one job. A slot comes back when a search
// is cancelled.
func TestSearchConcurrencyIsBounded(t *testing.T) {
	e := newEnv(t, map[string]string{
		"EXPLORER_MAX_SEARCHES_PER_USER": "2", "EXPLORER_MAX_CONCURRENT_SEARCHES": "3",
	})
	gate := make(chan struct{})
	e.store.listGate = gate
	t.Cleanup(func() { close(gate) })
	signIn := func(email string) {
		e.setCookie("elcano_auth", mintElcano(e.priv, email, time.Now().Add(time.Hour)))
	}
	search := func(sender string) response { return e.search("run_search=1&mode=exact&sender=" + sender) }

	signIn("alice@example.com")
	first := search("a")
	jobA := jobParam(t, first)
	jobParam(t, search("b"))
	waitFor(t, "two running scans", func() bool { return e.store.listCount() == 2 })

	// The same search again is the same job, not a third scan.
	if again := jobParam(t, search("a")); again != jobA {
		t.Fatalf("duplicate search started a new job: %s vs %s", again, jobA)
	}

	refused := search("c")
	if refused.StatusCode != http.StatusTooManyRequests || refused.Header.Get("Retry-After") == "" ||
		!strings.Contains(refused.body, "You already have the maximum number of searches running") {
		t.Fatalf("third search for one user: %d\n%s", refused.StatusCode, refused.body)
	}
	if cc := refused.Header.Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Errorf("429 Cache-Control %q", cc)
	}

	// Another person still has the one remaining global slot; a third does not.
	signIn("bob@example.com")
	jobParam(t, search("d"))
	waitFor(t, "three running scans", func() bool { return e.store.listCount() == 3 })
	signIn("carol@example.com")
	busy := search("e")
	if busy.StatusCode != http.StatusTooManyRequests ||
		!strings.Contains(busy.body, "Explorer is running as many searches as it allows right now") {
		t.Fatalf("search over the global limit: %d\n%s", busy.StatusCode, busy.body)
	}

	if n := e.store.listCount(); n != 3 {
		t.Fatalf("refused searches reached S3: %d listings, want 3", n)
	}
	if n := e.srv.searches.Active(); n != 3 {
		t.Fatalf("active searches = %d, want 3", n)
	}

	// Cancelling a running search ends its scan and frees its slot.
	signIn("alice@example.com")
	cancel := e.search(strings.TrimPrefix(first.Header.Get("Location"), "/?") + "&cancel_search=1")
	if cancel.StatusCode != http.StatusSeeOther {
		t.Fatalf("cancel: %d", cancel.StatusCode)
	}
	waitFor(t, "the cancelled search to release its slot", func() bool { return e.srv.searches.Active() == 2 })
	jobParam(t, search("c"))
}

// A job that times out, fails or is cancelled always gives its slot back.
func TestSearchSlotIsReleasedHoweverTheJobEnds(t *testing.T) {
	searches := limit.New(1)
	jobs := newJobStore(time.Now, searches, 1)
	for name, run := range map[string]func(ctx context.Context) ([]archiveRow, int, error){
		"done":    func(context.Context) ([]archiveRow, int, error) { return nil, 0, nil },
		"error":   func(context.Context) ([]archiveRow, int, error) { return nil, 0, errors.New("boom") },
		"timeout": func(ctx context.Context) ([]archiveRow, int, error) { <-ctx.Done(); return nil, 0, ctx.Err() },
	} {
		if _, err := jobs.start("sig-"+name, "owner", "user:a", 20*time.Millisecond, run); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		waitFor(t, name+" to release its slot", func() bool { return searches.Active() == 0 })
	}
	// While one runs, the next is refused without running its function.
	block := make(chan struct{})
	defer close(block)
	if _, err := jobs.start("sig-1", "owner", "user:a", time.Hour, func(context.Context) ([]archiveRow, int, error) {
		<-block
		return nil, 0, nil
	}); err != nil {
		t.Fatal(err)
	}
	ran := false
	_, err := jobs.start("sig-2", "owner", "user:a", time.Hour, func(context.Context) ([]archiveRow, int, error) {
		ran = true
		return nil, 0, nil
	})
	if !errors.Is(err, limit.ErrCallerBusy) || ran {
		t.Fatalf("over the limit: err %v, ran %v", err, ran)
	}
	if _, err := jobs.start("sig-3", "owner-2", "user:b", time.Hour, nil); !errors.Is(err, limit.ErrServerBusy) {
		t.Fatalf("over the global limit: %v", err)
	}
}

func TestOutboxSearchSharesTheLimit(t *testing.T) {
	e := elcanoEnv(t)
	for i := 0; i < e.srv.settings.MaxConcurrentSearches; i++ {
		if _, err := e.srv.searches.Acquire("user:someone-else", 1000); err != nil {
			t.Fatal(err)
		}
	}
	resp := e.get("/outbox?mode=exact&run_search=1&subject=report")
	if resp.StatusCode != http.StatusTooManyRequests || resp.Header.Get("Retry-After") == "" ||
		!strings.Contains(resp.body, "as many searches as it allows") {
		t.Fatalf("outbox search at the limit: %d\n%s", resp.StatusCode, resp.body)
	}
	// The one-day view is a single listing and is not a search.
	if view := e.get("/outbox"); view.StatusCode != http.StatusOK {
		t.Fatalf("outbox view at the limit: %d", view.StatusCode)
	}
}

func TestOversizedMessagesAndAttachmentsAre413(t *testing.T) {
	e := newEnv(t, map[string]string{"EMAIL_MAX_ATTACHMENT_BYTES": "16"})
	e.setCookie("elcano_auth", mintElcano(e.priv, "alice@example.com", time.Now().Add(time.Hour)))
	huge, at := todayKey("huge")
	e.store.put(huge, sampleMessage, at)
	e.store.tooLarge = map[string]bool{huge: true}
	withFiles, _ := todayKey("files")
	e.store.put(withFiles, "From: a@vendor.example\r\nTo: b@example.com\r\nSubject: Report\r\nMIME-Version: 1.0\r\n"+
		"Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nBody\r\n"+
		"--b\r\nContent-Type: text/csv\r\nContent-Disposition: attachment; filename=\"small.csv\"\r\n\r\na,b\r\n"+
		"--b\r\nContent-Type: text/csv\r\nContent-Disposition: attachment; filename=\"big.csv\"\r\n\r\n"+
		strings.Repeat("0123456789", 10)+"\r\n--b--\r\n", at)

	for name, tc := range map[string]struct{ path, want string }{
		"message":               {"/email?s3_key=" + url.QueryEscape(huge), "Message too large"},
		"attachment of message": {"/attachment?s3_key=" + url.QueryEscape(huge) + "&filename=x.csv", "Message too large"},
		"attachment":            {"/attachment?s3_key=" + url.QueryEscape(withFiles) + "&filename=big.csv", "Attachment too large"},
	} {
		resp := e.get(tc.path)
		if resp.StatusCode != http.StatusRequestEntityTooLarge || !strings.Contains(resp.body, tc.want) {
			t.Errorf("%s: status %d, want 413 with %q", name, resp.StatusCode, tc.want)
		}
		if strings.Contains(resp.body, "0123456789") || strings.Contains(resp.body, "emails/") {
			t.Errorf("%s: the 413 page leaks content", name)
		}
		if cc := resp.Header.Get("Cache-Control"); !strings.Contains(cc, "no-store") {
			t.Errorf("%s: Cache-Control %q", name, cc)
		}
	}
	if ok := e.get("/attachment?s3_key=" + url.QueryEscape(withFiles) + "&filename=small.csv"); ok.StatusCode != http.StatusOK {
		t.Errorf("attachment under the limit: %d", ok.StatusCode)
	}
}

func TestSearchInputBounds(t *testing.T) {
	e := elcanoEnv(t)
	manyWindows := ""
	for i := 0; i < maxDateWindows+1; i++ {
		manyWindows += "&date_from=2026-06-01&date_to=2026-06-01"
	}
	keywords := strings.TrimSuffix(strings.Repeat("k,", maxKeywords+1), ",")
	for name, tc := range map[string]struct{ query, want string }{
		"sender":    {"mode=exact&sender=" + strings.Repeat("a", maxFilterChars+1), "Sender filter is too long"},
		"recipient": {"mode=exact&recipient=" + strings.Repeat("a", maxFilterChars+1), "Recipient filter is too long"},
		"subject":   {"mode=exact&subject=" + strings.Repeat("a", maxFilterChars+1), "Subject filter is too long"},
		"keyword length": {"mode=fuzzy&search_subject=on&keywords=" + strings.Repeat("a", maxKeywordChars+1),
			"Keywords are too long"},
		"keyword count": {"mode=fuzzy&search_subject=on&keywords=" + keywords, "Too many keywords (21)"},
		"date windows":  {"mode=exact&sender=a" + manyWindows, "Too many date ranges (32)"},
	} {
		resp := e.get("/?run_search=1&" + tc.query)
		if resp.StatusCode != http.StatusOK || !strings.Contains(resp.body, tc.want) {
			t.Errorf("%s: status %d, want the page to say %q", name, resp.StatusCode, tc.want)
		}
	}
	if n := e.srv.searches.Active(); n != 0 || e.store.listCount() != 0 {
		t.Fatalf("a refused search ran: active %d, listings %d", n, e.store.listCount())
	}
	// At the bound is fine.
	if ok := e.search("run_search=1&mode=exact&sender=" + strings.Repeat("a", maxFilterChars)); ok.StatusCode != http.StatusSeeOther {
		t.Errorf("filter at the bound: %d", ok.StatusCode)
	}
	for _, path := range []string{"/", "/outbox"} {
		long := e.get(path + "?run_search=1&mode=exact&x=" + strings.Repeat("a", maxSearchQueryBytes))
		if long.StatusCode != http.StatusRequestURITooLong {
			t.Errorf("%s with an over-long query: %d", path, long.StatusCode)
		}
	}
	// The search form's POST body has the same bound, and must be a form.
	if big := e.search("run_search=1&mode=exact&x=" + strings.Repeat("a", maxSearchQueryBytes)); big.StatusCode != http.StatusRequestEntityTooLarge {
		t.Errorf("search form over the bound: %d", big.StatusCode)
	}
	if notForm := e.do(http.MethodPost, "/", nil); notForm.StatusCode != http.StatusUnsupportedMediaType {
		t.Errorf("POST without a form body: %d", notForm.StatusCode)
	}
	if resp := e.get("/outbox?mode=exact&run_search=1&sent_by=" + strings.Repeat("a", maxFilterChars+1)); !strings.Contains(resp.body, "Sent by filter is too long") {
		t.Errorf("outbox sent_by bound not enforced")
	}
}

// Two searches are one job only when they would return the same thing. The
// archive matches filters as lower-cased substrings and keeps their spaces,
// so " invoice" and "invoice" are different searches and must not share a
// job; case alone does not make a search different.
func TestOnlyIdenticalSearchesShareAJob(t *testing.T) {
	sig := func(sender, recipient, subject, keywords string) string {
		return searchSignature("exact", []dateWindow{{"2026-06-01", "2026-06-01"}}, 100, sender, recipient, subject, keywords,
			false, true, true, false)
	}
	base := sig("", "", "Invoice", "")
	if sig("", "", "invoice", "") != base {
		t.Error("case changed the signature, but the search ignores case")
	}
	for name, other := range map[string]string{
		"leading space":       sig("", "", " Invoice", ""),
		"trailing space":      sig("", "", "Invoice ", ""),
		"sender, not subject": sig("Invoice", "", "", ""),
		"separator in value":  sig("", "", "Invoice::", ""),
		"keywords":            sig("", "", "Invoice", "x"),
	} {
		if other == base {
			t.Errorf("%s: shares a signature with subject \"Invoice\"", name)
		}
	}
	if sig("a::b", "", "", "") == sig("a", "b", "", "") {
		t.Error("a value holding the separator passes for two values")
	}

	// End to end: while "Invoice" is running, " Invoice" gets its own job.
	e := elcanoEnv(t)
	gate := make(chan struct{})
	e.store.listGate = gate
	t.Cleanup(func() { close(gate) })
	first := jobParam(t, e.search("run_search=1&mode=exact&subject=Invoice"))
	if same := jobParam(t, e.search("run_search=1&mode=exact&subject=invoice")); same != first {
		t.Errorf("the same search in another case started a second job")
	}
	if spaced := jobParam(t, e.search("run_search=1&mode=exact&subject=%20Invoice")); spaced == first {
		t.Fatal("a search for \" Invoice\" was given the running job for \"Invoice\"")
	}
	if n := e.srv.searches.Active(); n != 2 {
		t.Fatalf("active searches = %d, want 2", n)
	}
}
