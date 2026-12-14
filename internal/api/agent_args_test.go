// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 ElcanoTek, Inc.

package api

import (
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
)

// Calls a client deployment's agent made (2026-10) that were refused for an
// argument spelling, each costing a model round trip: a free-text query in
// place of keywords, limit in place of max_results, output_dir (the
// download_url tool's own argument) on get_download_link, and a date window
// too wide with no hint of the date_from that would fit.

func TestFuzzyQueryIsItsWordsAsKeywords(t *testing.T) {
	h := newHarness(t, nil)
	h.put("emails/2026/06/01/a", mailFrom("reports@vendor.example", passAuth, "Weekly pacing", "x"))
	status, body := h.post("search_emails_fuzzy", map[string]any{
		"query": "pacing, vendor.example", "match_all": true, "date_from": "2026-06-01", "date_to": "2026-06-01",
	}, h.raw)
	if status != http.StatusOK || body["matches_found"].(float64) != 1 {
		t.Fatalf("%d %v", status, body)
	}
}

func TestFuzzyLimitIsMaxResults(t *testing.T) {
	h := newHarness(t, nil)
	h.put("emails/2026/06/01/a", mailFrom("reports@vendor.example", passAuth, "Weekly pacing", "x"))
	h.put("emails/2026/06/01/b", mailFrom("reports@vendor.example", passAuth, "Daily pacing", "x"))
	status, body := h.post("search_emails_fuzzy", map[string]any{
		"keywords": []string{"pacing"}, "limit": 1, "date_from": "2026-06-01", "date_to": "2026-06-01",
	}, h.raw)
	if status != http.StatusOK || len(body["emails"].([]any)) != 1 {
		t.Fatalf("%d %v", status, body)
	}
	// A client that sends unset fields as null: max_results null is absent, so limit still applies.
	status, body = h.post("search_emails_fuzzy", map[string]any{
		"keywords": []string{"pacing"}, "max_results": nil, "limit": 1, "date_from": "2026-06-01", "date_to": "2026-06-01",
	}, h.raw)
	if status != http.StatusOK || len(body["emails"].([]any)) != 1 {
		t.Fatalf("null max_results: %d %v", status, body)
	}
}

func TestFuzzyWithNeitherKeywordsNorQueryIsRefused(t *testing.T) {
	h := newHarness(t, nil)
	status, body := h.post("search_emails_fuzzy", map[string]any{"query": " , ", "date_from": "2026-06-01"}, h.raw)
	if status != http.StatusBadRequest || !strings.Contains(body["error"].(string), "query") {
		t.Fatalf("%d %v", status, body)
	}
}

// A client's agent asked for a 75-day quarter and made about 40 refused
// searches. A too-wide window is still refused (the day caps bound one
// call's S3 work), but the refusal lists every sub-range to run, and each one
// is accepted.
func TestATooWideWindowListsTheSearchesThatCoverIt(t *testing.T) {
	h := newHarness(t, nil)
	type call struct {
		op      string
		args    map[string]any
		maxDays int
		want    []string // "from..to", newest first
		total   int
		ssp     bool
	}
	calls := []call{
		{op: "search_emails", args: map[string]any{"date_from": "2026-07-01", "date_to": "2026-09-13"}, maxDays: 62,
			want: []string{"2026-07-14..2026-09-13", "2026-07-01..2026-07-13"}, total: 2, ssp: true},
		// Either way round: Explorer orders the bounds.
		{op: "search_emails", args: map[string]any{"date_from": "2026-09-13", "date_to": "2026-07-01"}, maxDays: 62,
			want: []string{"2026-07-14..2026-09-13", "2026-07-01..2026-07-13"}, total: 2, ssp: true},
		{op: "search_emails_fuzzy", args: map[string]any{"keywords": []string{"pacing"}, "search_fields": []string{"body"},
			"date_from": "2026-05-01", "date_to": "2026-06-01"}, maxDays: 14,
			want: []string{"2026-05-19..2026-06-01", "2026-05-05..2026-05-18", "2026-05-01..2026-05-04"}, total: 3, ssp: true},
		{op: "search_outbox", args: map[string]any{"date_from": "2026-07-01", "date_to": "2026-09-13"}, maxDays: 62,
			want: []string{"2026-07-14..2026-09-13", "2026-07-01..2026-07-13"}, total: 2},
		// Far too wide: the newest 12 are listed, with the total.
		{op: "search_emails", args: map[string]any{"date_from": "2020-01-01", "date_to": "2026-06-01"}, maxDays: 62,
			total: 38, ssp: true},
	}
	for _, c := range calls {
		status, body := h.post(c.op, c.args, h.raw)
		msg, _ := body["error"].(string)
		if status != http.StatusBadRequest || body["code"] != "date_window_too_wide" || body["max_days"] != float64(c.maxDays) ||
			body["sub_range_count"] != float64(c.total) {
			t.Fatalf("%s %v: %d %v", c.op, c.args, status, body)
		}
		if strings.Contains(msg, "reporting API") != c.ssp {
			t.Errorf("%s: reporting API hint %v: %s", c.op, c.ssp, msg)
		}
		ranges := body["sub_ranges"].([]any)
		if len(ranges) != min(c.total, maxListedSubRanges) {
			t.Fatalf("%s: %d sub_ranges listed: %v", c.op, len(ranges), ranges)
		}
		var got []string
		for i, r := range ranges {
			m := r.(map[string]any)
			got = append(got, m["date_from"].(string)+".."+m["date_to"].(string))
			if !strings.Contains(msg, got[i]) {
				t.Errorf("%s: message lacks %s: %s", c.op, got[i], msg)
			}
			args := maps.Clone(c.args)
			args["date_from"], args["date_to"] = m["date_from"], m["date_to"]
			if status, body := h.post(c.op, args, h.raw); status != http.StatusOK {
				t.Fatalf("%s: listed sub-range %s refused: %d %v", c.op, got[i], status, body)
			}
		}
		if c.want != nil && !slices.Equal(got, c.want) {
			t.Errorf("%s %v: sub_ranges %v, want %v", c.op, c.args, got, c.want)
		}
		if c.total > maxListedSubRanges && (got[0] != "2026-04-01..2026-06-01" || !strings.Contains(msg, "the 12 newest")) {
			t.Errorf("truncated listing: %v %s", got, msg)
		}
	}
}

func TestDownloadLinkIgnoresOutputDir(t *testing.T) {
	h := newHarness(t, nil)
	email, _ := h.withReport()
	status, body := h.post("get_download_link", map[string]any{
		"s3_key": email, "url": reportLink, "output_dir": "/var/lib/fleet/workspace/x",
	}, h.raw)
	if status != http.StatusOK || body["source"] != "cached" {
		t.Fatalf("%d %v", status, body)
	}
}
