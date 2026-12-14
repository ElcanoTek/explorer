// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 ElcanoTek, Inc.

package api

import (
	"context"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ElcanoTek/explorer/internal/apitoken"
	"github.com/ElcanoTek/explorer/internal/archive"
)

const reportLink = "https://reports.vendor.example/dl?id=1&amp;sig=abc"

func reportEmail() []byte {
	return []byte("Authentication-Results: " + passAuth + "\r\nFrom: <reports@vendor.example>\r\nTo: inbox@example.com\r\n" +
		"Subject: Daily report\r\nDate: Mon, 01 Jun 2026 10:00:00 +0000\r\nMIME-Version: 1.0\r\n" +
		"Content-Type: multipart/mixed; boundary=XX\r\n\r\n--XX\r\nContent-Type: text/html\r\n\r\n" +
		`<a href="` + reportLink + `">Download</a> <a href="https://live.vendor.example/export?format=csv">live</a>` + "\r\n" +
		"--XX\r\nContent-Type: text/csv\r\nContent-Disposition: attachment; filename=\"summary.csv\"\r\n\r\nx,y\r\n--XX--\r\n")
}

func (h *harness) withReport() (email, cachedKey string) {
	email = "emails/2026/06/01/msg1"
	cachedKey = "emails/attachments/by-url/" + archive.URLHash(reportLink) + "/report.csv"
	h.put(email, reportEmail())
	h.put("emails/attachments/manifests/2026/06/01/msg1.json", []byte(`{"email_key":"`+email+`","processed_at":"2026-06-01T12:05:00+00:00",`+
		`"links_found":2,"download_candidates":2,"archived":1,"links":[{"url":"`+reportLink+`","status":"archived","archive_key":"`+cachedKey+
		`","filename":"report.csv","size":11}]}`))
	h.put(cachedKey, []byte("cached,data"))
	return email, cachedKey
}

func (h *harness) fetch(url string) (int, string, http.Header) {
	h.t.Helper()
	req := httptest.NewRequest(http.MethodGet, url, nil)
	rec := httptest.NewRecorder()
	h.api.Routes().ServeHTTP(rec, req)
	body, _ := io.ReadAll(rec.Body)
	return rec.Code, string(body), rec.Header()
}

func TestGetEmailShowsLinksWithTheirCacheState(t *testing.T) {
	h := newHarness(t, nil)
	email, _ := h.withReport()
	status, body := h.post("get_email", map[string]any{"s3_key": email}, h.raw)
	if status != http.StatusOK || body["sender_authenticated"] != true || body["attachment_count"].(float64) != 1 {
		t.Fatalf("%d %v", status, body)
	}
	links := body["download_links"].([]any)
	first, second := links[0].(map[string]any), links[1].(map[string]any)
	if first["url"] != reportLink || first["cache"].(map[string]any)["cached"] != true ||
		second["cache"].(map[string]any)["status"] != "not_in_manifest" {
		t.Fatalf("links %v", links)
	}
	if body["link_cache"].(map[string]any)["status"] != "present" {
		t.Fatalf("link_cache %v", body["link_cache"])
	}
	status, body = h.post("list_archived_attachments", map[string]any{"s3_key": email}, h.raw)
	if status != http.StatusOK || body["status"] != "success" || body["email_key"] != email {
		t.Fatalf("manifest %d %v", status, body)
	}
	for _, key := range []string{"emails/attachments/by-url/x/report.csv", "../etc/passwd", "other/2026/06/01/x"} {
		if status, _ := h.post("get_email", map[string]any{"s3_key": key}, h.raw); status != http.StatusNotFound {
			t.Errorf("%s: %d", key, status)
		}
	}
	if status, body := h.post("get_email", map[string]any{"s3_key": "emails/2026/06/01/missing"}, h.raw); status != http.StatusNotFound {
		t.Fatalf("missing email: %d %v", status, body)
	}
}

func TestDownloadLinksServeTheCachedCopyAndAttachments(t *testing.T) {
	h := newHarness(t, nil)
	email, _ := h.withReport()

	status, body := h.post("get_download_link", map[string]any{"s3_key": email, "url": reportLink}, h.raw)
	if status != http.StatusOK || body["source"] != "cached" || body["filename"] != "report.csv" {
		t.Fatalf("%d %v", status, body)
	}
	url := body["download_url"].(string)
	if !strings.HasPrefix(url, "https://example.com/api/v1/download?ticket=") {
		t.Fatalf("url %s", url)
	}
	code, data, hdr := h.fetch(strings.TrimPrefix(url, "https://example.com"))
	if code != http.StatusOK || data != "cached,data" || hdr.Get("Content-Type") != "application/octet-stream" ||
		!strings.Contains(hdr.Get("Content-Disposition"), "report.csv") || !strings.Contains(hdr.Get("Content-Security-Policy"), "sandbox") {
		t.Fatalf("download %d %q %v", code, data, hdr)
	}

	status, body = h.post("get_download_link", map[string]any{"s3_key": email, "filename": "summary.csv"}, h.raw)
	if status != http.StatusOK || body["source"] != "attachment" {
		t.Fatalf("%d %v", status, body)
	}
	code, data, _ = h.fetch(strings.TrimPrefix(body["download_url"].(string), "https://example.com"))
	if code != http.StatusOK || data != "x,y" {
		t.Fatalf("attachment %d %q", code, data)
	}

	// Passing a download_links filename (not a MIME attachment) also serves
	// the cached copy without needing to transcribe a long presigned URL.
	status, body = h.post("get_download_link", map[string]any{"s3_key": email, "filename": "report.csv"}, h.raw)
	if status != http.StatusOK || body["source"] != "cached" || body["filename"] != "report.csv" {
		t.Fatalf("cached by filename: %d %v", status, body)
	}
	code, data, _ = h.fetch(strings.TrimPrefix(body["download_url"].(string), "https://example.com"))
	if code != http.StatusOK || data != "cached,data" {
		t.Fatalf("cached by filename download: %d %q", code, data)
	}

	// A slightly mangled query string on a unique download link still resolves
	// to this email's cached copy.
	status, body = h.post("get_download_link", map[string]any{"s3_key": email, "url": reportLink + "&mangled=1"}, h.raw)
	if status != http.StatusOK || body["source"] != "cached" || body["filename"] != "report.csv" {
		t.Fatalf("cached by host+path fallback: %d %v", status, body)
	}

	status, body = h.post("get_download_link", map[string]any{"s3_key": email, "url": "https://live.vendor.example/export?format=csv"}, h.raw)
	if status != http.StatusOK || body["source"] != "live" || body["download_url"] != "https://live.vendor.example/export?format=csv" {
		t.Fatalf("live %d %v", status, body)
	}
	for _, args := range []map[string]any{
		{"s3_key": email},
		{"s3_key": email, "url": reportLink, "filename": "summary.csv"},
	} {
		if status, _ := h.post("get_download_link", args, h.raw); status != http.StatusBadRequest {
			t.Errorf("%v: %d", args, status)
		}
	}
	for _, args := range []map[string]any{
		{"s3_key": email, "url": "https://evil.example/x.csv"},
		{"s3_key": email, "filename": "nope.csv"},
	} {
		if status, _ := h.post("get_download_link", args, h.raw); status != http.StatusNotFound {
			t.Errorf("%v: %d", args, status)
		}
	}
}

func TestTicketsAreBoundToTheirTokenAndScope(t *testing.T) {
	h := newHarness(t, nil)
	email, _ := h.withReport()
	_, body := h.post("get_download_link", map[string]any{"s3_key": email, "url": reportLink}, h.raw)
	path := strings.TrimPrefix(body["download_url"].(string), "https://example.com")
	if code, _, _ := h.fetch(path + "x"); code != http.StatusUnauthorized {
		t.Fatalf("tampered ticket: %d", code)
	}
	if code, _, _ := h.fetch("/api/v1/download"); code != http.StatusUnauthorized {
		t.Fatalf("no ticket: %d", code)
	}
	if ok, err := h.tokens.Revoke(context.Background(), 1); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if code, _, _ := h.fetch(path); code != http.StatusUnauthorized {
		t.Fatalf("revoked token's ticket: %d", code)
	}

	// A search-only token cannot read messages or mint links.
	_, raw, err := h.tokens.Create(context.Background(), "search-only", []string{apitoken.ScopeSearch})
	if err != nil {
		t.Fatal(err)
	}
	if status, _ := h.post("get_email", map[string]any{"s3_key": email}, raw); status != http.StatusNotFound {
		t.Fatalf("search-only get_email: %d", status)
	}
	if status, _ := h.post("search_emails", map[string]any{"date_from": "2026-06-01", "date_to": "2026-06-01"}, raw); status != http.StatusOK {
		t.Fatalf("search-only search: %d", status)
	}
}

func TestASearchOnlyTokenNeverSeesMessageContent(t *testing.T) {
	h := newHarness(t, nil)
	h.withReport()
	_, searchOnly, err := h.tokens.Create(context.Background(), "search", []string{apitoken.ScopeSearch})
	if err != nil {
		t.Fatal(err)
	}
	args := map[string]any{"date_from": "2026-06-01", "date_to": "2026-06-01", "has_payload": true}
	status, body := h.post("search_emails", args, searchOnly)
	emails, _ := body["emails"].([]any)
	if status != http.StatusOK || len(emails) != 1 {
		t.Fatalf("%d %v", status, body)
	}
	if e := emails[0].(map[string]any); e["download_links"] != nil || e["has_download_links"] != true {
		t.Fatalf("search-only result carries links: %v", e)
	}
	_, body = h.post("search_emails", args, h.raw)
	if body["emails"].([]any)[0].(map[string]any)["download_links"] == nil {
		t.Fatal("a read token must see the links")
	}
	args["include_body_preview"] = true
	if status, _ := h.post("search_emails", args, searchOnly); status != http.StatusForbidden {
		t.Fatalf("body preview without email:read: %d", status)
	}
	status, body = h.post("find_latest_report", map[string]any{"on_or_before": "2026-06-01", "sender_contains": "vendor.example"}, searchOnly)
	if status != http.StatusOK || strings.Contains(strings.Join(fmtAll(body), " "), "sig=abc") {
		t.Fatalf("find_latest_report leaked a link: %d %v", status, body)
	}
}

func fmtAll(v any) []string {
	switch x := v.(type) {
	case map[string]any:
		var out []string
		for _, e := range x {
			out = append(out, fmtAll(e)...)
		}
		return out
	case []any:
		out := make([]string, 0, len(x))
		for _, e := range x {
			out = append(out, fmtAll(e)...)
		}
		return out
	case string:
		return []string{x}
	}
	return nil
}

func TestUnicodeFiltersAreMeaningful(t *testing.T) {
	if !hasAlnum("例子.公司") || hasAlnum("@.-") {
		t.Fatal("hasAlnum must accept Unicode letters only")
	}
}

func TestReversedDateBoundsKeepWholeDays(t *testing.T) {
	from, to, err := orderedBounds("2026-06-04", "2026-06-01")
	if err != nil || !from.Equal(time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)) ||
		!to.Equal(time.Date(2026, 6, 4, 23, 59, 59, 999999000, time.UTC)) {
		t.Fatalf("%v %v %v", from, to, err)
	}
}

func TestWideFuzzySearchesWarn(t *testing.T) {
	h := newHarness(t, nil)
	status, body := h.post("search_emails_fuzzy", map[string]any{"keywords": []string{"pacing"}, "date_from": "2026-05-25", "date_to": "2026-06-01"}, h.raw)
	if status != http.StatusOK || !strings.Contains(strings.Join(codes(body), ","), "date_window_auto_chunked") {
		t.Fatalf("%d %v", status, body)
	}
}

// gcsReportLink is a vendor's daily report link as it appears in the HTML
// (&amp; as written): a Google Cloud Storage V2 signed URL valid 7 days.
func gcsReportLink(expires time.Time) string {
	return fmt.Sprintf("https://storage.googleapis.com/bucket.example/daily/Full_Data_Report.csv.gz"+
		"?GoogleAccessId=svc%%40proj.iam.example&amp;Expires=%d&amp;Signature=abc%%2Fdef%%3D", expires.Unix())
}

func linkEmail(links ...string) []byte {
	body := ""
	for _, l := range links {
		body += `<a href="` + l + `">Download report</a> `
	}
	return []byte("Authentication-Results: " + passAuth + "\r\nFrom: <reports@vendor.example>\r\nTo: inbox@example.com\r\n" +
		"Subject: Daily report\r\nDate: Mon, 25 May 2026 10:00:00 +0000\r\nMIME-Version: 1.0\r\n" +
		"Content-Type: text/html\r\n\r\n" + body + "\r\n")
}

// A client's agent fetched a never-archived report link 26 times: Explorer
// handed back the raw signed URL, the store answered ExpiredToken, and the
// agent tried again. A link whose own signature says it has expired is now
// refused with a stable code that says not to retry and where to go instead.
func TestAnExpiredUnarchivedLinkIsRefusedNotHandedBack(t *testing.T) {
	h := newHarness(t, nil)
	expired := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC) // the harness clock is 2026-06-03 15:00
	link := gcsReportLink(expired)
	email := "emails/2026/05/25/expired"
	h.put(email, linkEmail(link))
	for _, args := range []map[string]any{
		{"s3_key": email, "url": link},
		{"s3_key": email, "url": html.UnescapeString(link)},
		{"s3_key": email, "filename": "Full_Data_Report.csv.gz"},
	} {
		status, body := h.post("get_download_link", args, h.raw)
		msg, _ := body["error"].(string)
		if status != http.StatusGone || body["code"] != "link_expired_not_archived" || body["download_url"] != nil ||
			body["retryable"] != nil || body["expired_at"] != "2026-06-01T10:00:00Z" {
			t.Fatalf("%v: %d %v", args, status, body)
		}
		for _, want := range []string{"expired on 2026-06-01 10:00 UTC", "never archived", "Do not retry",
			"reporting API", "export", "shared/reports/"} {
			if !strings.Contains(msg, want) {
				t.Errorf("%v: message lacks %q: %s", args, want, msg)
			}
		}
	}
}

func TestALiveSignedLinkCarriesItsExpiry(t *testing.T) {
	h := newHarness(t, nil)
	link := gcsReportLink(time.Date(2026, 6, 8, 10, 0, 0, 0, time.UTC))
	email := "emails/2026/06/01/fresh"
	h.put(email, linkEmail(link))
	status, body := h.post("get_download_link", map[string]any{"s3_key": email, "url": link}, h.raw)
	if status != http.StatusOK || body["source"] != "live" || body["download_url"] != html.UnescapeString(link) ||
		body["link_expires_at"] != "2026-06-08T10:00:00Z" {
		t.Fatalf("%d %v", status, body)
	}
}

func TestAnExpiredLinkStillServesItsArchivedCopy(t *testing.T) {
	h := newHarness(t, nil)
	link := gcsReportLink(time.Date(2026, 5, 20, 0, 0, 0, 0, time.UTC))
	email := "emails/2026/05/14/archived"
	cachedKey := "emails/attachments/by-url/" + archive.URLHash(link) + "/Full_Data_Report.csv.gz"
	h.put(email, linkEmail(link))
	h.put(cachedKey, []byte("gz"))
	for _, args := range []map[string]any{
		{"s3_key": email, "url": link},
		{"s3_key": email, "filename": "Full_Data_Report.csv.gz"},
	} {
		status, body := h.post("get_download_link", args, h.raw)
		if status != http.StatusOK || body["source"] != "cached" || body["cached"] != true {
			t.Fatalf("%v: %d %v", args, status, body)
		}
	}
}

// A filename the email does not have names the ones it does, so the caller
// recovers in one call instead of guessing again.
func TestAMissingFilenameListsTheEmailsFiles(t *testing.T) {
	h := newHarness(t, nil)
	email, _ := h.withReport()
	status, body := h.post("get_download_link", map[string]any{"s3_key": email, "filename": "Full_Data_Report.csv.gz"}, h.raw)
	msg, _ := body["error"].(string)
	names, _ := body["available_filenames"].([]any)
	if status != http.StatusNotFound || body["code"] != "not_found" ||
		!strings.Contains(msg, `"summary.csv"`) || !strings.Contains(msg, `"report.csv"`) {
		t.Fatalf("%d %v", status, body)
	}
	got := map[string]bool{}
	for _, n := range names {
		got[n.(string)] = true
	}
	if !got["summary.csv"] || !got["report.csv"] {
		t.Fatalf("available_filenames %v", names)
	}
	// Every listed name is accepted.
	for n := range got {
		if status, body := h.post("get_download_link", map[string]any{"s3_key": email, "filename": n}, h.raw); status != http.StatusOK {
			t.Errorf("listed %q refused: %d %v", n, status, body)
		}
	}

	bare := "emails/2026/06/01/bare"
	h.put(bare, mailFrom("reports@vendor.example", passAuth, "Weekly pacing", "no files here"))
	status, body = h.post("get_download_link", map[string]any{"s3_key": bare, "filename": "x.csv"}, h.raw)
	msg, _ = body["error"].(string)
	if status != http.StatusNotFound || !strings.Contains(msg, "no attachments and no download links") ||
		len(body["available_filenames"].([]any)) != 0 {
		t.Fatalf("bare: %d %v", status, body)
	}
}
