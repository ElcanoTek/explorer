// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 ElcanoTek, Inc.

package web

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ElcanoTek/explorer/internal/archive"
)

var csrfFieldRE = regexp.MustCompile(`name="csrf_token" value="([^"]+)"`)

// csrfToken is the token the signed-in browser's inbox page carries.
func (e *testEnv) csrfToken() string {
	e.t.Helper()
	m := csrfFieldRE.FindStringSubmatch(e.get("/?mode=exact").body)
	if m == nil {
		e.t.Fatal("the inbox page carries no CSRF token")
	}
	return m[1]
}

// postRaw posts a raw form body with extra headers, as a browser submitting
// a form would.
func (e *testEnv) postRaw(path, body string, headers map[string]string) response {
	e.t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, e.ts.URL+path, strings.NewReader(body))
	if err != nil {
		e.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := e.browser.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return response{resp, string(b)}
}

// search submits the search form: a same-origin POST carrying the page's
// CSRF token. query is the form's fields, URL-encoded.
func (e *testEnv) search(query string) response {
	e.t.Helper()
	return e.postRaw("/", query+"&csrf_token="+url.QueryEscape(e.csrfToken()),
		map[string]string{"Origin": e.ts.URL, "Sec-Fetch-Site": "same-origin"})
}

// A search link (a GET) never starts a background search: a cross-site
// page could otherwise make a signed-in browser start expensive S3 body
// scans just by navigating to it. The link shows the form filled in, and
// nothing touches S3 until the person submits it.
func TestASearchLinkDoesNotStartASearch(t *testing.T) {
	e := elcanoEnv(t)
	resp := e.get("/?run_search=1&mode=fuzzy&search_body=on&search_subject=on&keywords=invoice")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET search link: status %d (a redirect means a job started)", resp.StatusCode)
	}
	if e.store.listCount() != 0 || e.srv.searches.Active() != 0 {
		t.Fatalf("a GET started a search: %d listings, %d active", e.store.listCount(), e.srv.searches.Active())
	}
	if !strings.Contains(resp.body, `value="invoice"`) || !strings.Contains(resp.body, "This search has not run yet") {
		t.Fatal("the link's search is not shown ready to run")
	}
}

// Starting a search is a POST that must come from Explorer's own page: the
// CSRF token is required, and a cross-site Origin or Sec-Fetch-Site is
// refused even with it.
func TestStartingASearchNeedsASameOriginPostWithCSRF(t *testing.T) {
	e := elcanoEnv(t)
	key, at := todayKey("msg1")
	e.store.put(key, sampleMessage, at)
	token := e.csrfToken()
	form := "run_search=1&mode=exact&sender=vendor"
	for name, c := range map[string]struct {
		body    string
		headers map[string]string
	}{
		"no token":         {form, nil},
		"wrong token":      {form + "&csrf_token=0000", nil},
		"foreign origin":   {form + "&csrf_token=" + token, map[string]string{"Origin": "https://evil.example"}},
		"sibling origin":   {form + "&csrf_token=" + token, map[string]string{"Origin": "https://evil." + strings.TrimPrefix(e.ts.URL, "https://")}},
		"null origin":      {form + "&csrf_token=" + token, map[string]string{"Origin": "null"}},
		"cross-site fetch": {form + "&csrf_token=" + token, map[string]string{"Sec-Fetch-Site": "cross-site"}},
		"same-site fetch":  {form + "&csrf_token=" + token, map[string]string{"Sec-Fetch-Site": "same-site"}},
	} {
		if resp := e.postRaw("/", c.body, c.headers); resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s: status %d, want 403", name, resp.StatusCode)
		}
	}
	if e.store.listCount() != 0 {
		t.Fatalf("a refused POST touched S3 (%d listings)", e.store.listCount())
	}

	start := e.search(form)
	loc := start.Header.Get("Location")
	if start.StatusCode != http.StatusSeeOther || !strings.Contains(loc, "search_job=") {
		t.Fatalf("expected a redirect to the job, got %d %q", start.StatusCode, loc)
	}
	if strings.Contains(loc, "csrf_token") {
		t.Fatalf("the CSRF token leaked into the results URL: %q", loc)
	}
	// Polling and viewing the results stay plain GETs.
	var page response
	waitFor(t, "the search to finish", func() bool {
		page = e.get(loc)
		return !strings.Contains(page.body, "Search in progress")
	})
	if !strings.Contains(page.body, "Matches (1)") {
		t.Fatalf("job result missing:\n%s", page.body)
	}
}

// Cancelling is a POST with the token too; a GET carrying cancel_search=1
// (a link) leaves the search running.
func TestCancellingASearchNeedsAPostWithCSRF(t *testing.T) {
	e := elcanoEnv(t)
	gate := make(chan struct{})
	e.store.listGate = gate
	t.Cleanup(func() { close(gate) })
	loc := e.search("run_search=1&mode=exact&sender=vendor").Header.Get("Location")
	id := jobParam(t, response{&http.Response{StatusCode: http.StatusSeeOther, Header: http.Header{"Location": {loc}}}, ""})
	running := e.get(loc)
	if !strings.Contains(running.body, "Cancel search") || !strings.Contains(running.body, `method="post"`) {
		t.Fatal("the running page has no POST cancel form")
	}

	status := func() jobStatus {
		e.srv.jobs.mu.Lock()
		defer e.srv.jobs.mu.Unlock()
		return e.srv.jobs.jobs[id].Status
	}
	e.get(loc + "&cancel_search=1")
	if got := status(); got != jobRunning {
		t.Fatalf("a GET cancelled the search (status %s)", got)
	}
	cancelForm := strings.TrimPrefix(loc, "/?") + "&cancel_search=1"
	if resp := e.postRaw("/", cancelForm, nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cancel without CSRF: %d", resp.StatusCode)
	}
	resp := e.search(cancelForm)
	if resp.StatusCode != http.StatusSeeOther || strings.Contains(resp.Header.Get("Location"), "cancel_search") {
		t.Fatalf("cancel: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	waitFor(t, "the cancel", func() bool { return status() == jobCancelled })
}

// Elcano-mode sign-out is a POST that must come from Explorer's own page,
// as in central mode: a cross-site form cannot sign the person out.
func TestElcanoLogoutRequiresSameOriginAndCSRF(t *testing.T) {
	e := elcanoEnv(t)
	token := e.csrfToken()
	if resp := e.post("/logout", nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("logout without CSRF: %d", resp.StatusCode)
	}
	if resp := e.postRaw("/logout", "csrf_token="+token, map[string]string{"Origin": "https://evil.example"}); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-origin logout: %d", resp.StatusCode)
	}
	resp := e.postRaw("/logout", "csrf_token="+token, map[string]string{"Origin": e.ts.URL, "Sec-Fetch-Site": "same-origin"})
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "https://auth.example.com/logout" {
		t.Fatalf("status %d location %q", resp.StatusCode, resp.Header.Get("Location"))
	}
}

// The Outbox page's sign-out form carries the token in Elcano mode too.
func TestOutboxSignOutFormCarriesTheToken(t *testing.T) {
	e := elcanoEnv(t)
	page := e.get("/outbox")
	m := csrfFieldRE.FindStringSubmatch(page.body)
	if m == nil {
		t.Fatalf("the Outbox sign-out form has no CSRF token (status %d)", page.StatusCode)
	}
	if resp := e.postRaw("/logout", "csrf_token="+m[1], nil); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("logout with the Outbox page's token: %d", resp.StatusCode)
	}
}

// The job store is bounded: past its cap, starting a search evicts the
// oldest finished job, never a running one.
func TestJobStoreEvictsTheOldestFinishedJobPastItsCap(t *testing.T) {
	clock := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	now := func() time.Time { return clock }
	e := elcanoEnv(t)
	s := newJobStore(now, e.srv.searches, 1000)
	done := func(context.Context) ([]archive.Row, int, error) { return nil, 0, nil }
	hold := make(chan struct{})
	t.Cleanup(func() { close(hold) })
	running, err := s.start("running", "o", "c", time.Hour, func(ctx context.Context) ([]archive.Row, int, error) {
		select {
		case <-hold:
		case <-ctx.Done():
		}
		return nil, 0, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for i := 1; i < maxRetainedJobs; i++ {
		clock = clock.Add(time.Second)
		id, err := s.start(fmt.Sprint("sig", i), "o", "c", time.Hour, done)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
		waitFor(t, "a job to finish", func() bool {
			s.mu.Lock()
			defer s.mu.Unlock()
			return s.jobs[id].Status == jobDone
		})
	}
	clock = clock.Add(time.Second)
	if _, err := s.start("one more", "o", "c", time.Hour, done); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.jobs) > maxRetainedJobs {
		t.Fatalf("%d jobs retained, cap is %d", len(s.jobs), maxRetainedJobs)
	}
	if _, ok := s.jobs[ids[0]]; ok {
		t.Fatal("the oldest finished job was kept past the cap")
	}
	if _, ok := s.jobs[ids[1]]; !ok {
		t.Fatal("a newer finished job was evicted before the oldest")
	}
	if _, ok := s.jobs[running]; !ok {
		t.Fatal("a running job was evicted")
	}
}

// View cursors are bounded the same way: past the cap the oldest goes.
func TestCursorStoreIsBounded(t *testing.T) {
	clock := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	s := newJobStore(func() time.Time { return clock }, nil, 1)
	first := s.stashCursor(&archive.CursorState{}, "sig", "o")
	for i := 0; i < maxRetainedCursors; i++ {
		clock = clock.Add(time.Millisecond)
		s.stashCursor(&archive.CursorState{}, "sig", "o")
	}
	if len(s.cursors) > maxRetainedCursors {
		t.Fatalf("%d cursors retained, cap is %d", len(s.cursors), maxRetainedCursors)
	}
	if s.loadCursor(first, "sig", "o") != nil {
		t.Fatal("the oldest cursor was kept past the cap")
	}
}

// A result row's open URL keeps the S3 key as one query value whatever it
// holds: html/template encodes it because the attribute is a URL attribute
// (its name contains "url"). Pinned so a rename cannot drop the encoding.
func TestResultRowOpenURLEncodesTheKey(t *testing.T) {
	e := elcanoEnv(t)
	now := time.Now().UTC()
	key := "emails/" + now.Format("2006/01/02") + "/a&b=c+d #e"
	e.store.put(key, sampleMessage, now)
	page := e.get("/?run_search=1&mode=view")
	want := `data-open-url="/email?s3_key=` + strings.NewReplacer("/", "%2f", "&", "%26", "=", "%3d", "+", "%2b", " ", "%20", "#", "%23").Replace(key) + `"`
	if !strings.Contains(page.body, want) {
		t.Fatalf("row URL not encoded; want %s in:\n%s", want, page.body)
	}
}
