// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 ElcanoTek, Inc.

package archive

import (
	"context"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ElcanoTek/explorer/internal/config"
)

// dated is a minimal message that all three UI searches in receivedByKey
// match, with the given Date header line ("" for none).
func dated(date string) []byte {
	msg := "From: Reporting <reporting@ssp.example>\r\nTo: ops@agency.example\r\nSubject: Hello report\r\n"
	if date != "" {
		msg += "Date: " + date + "\r\n"
	}
	return []byte(msg + "\r\nbody\r\n")
}

// receivedByKey runs the day view (paged), Search and Fuzzy Search over
// ranges, fails unless they give every key the same received time, and
// returns that time by key with the order Search listed the keys in.
func receivedByKey(t *testing.T, in *Inbox, ranges []DateRange) (map[string]string, []string) {
	t.Helper()
	ctx := context.Background()
	exact, _, err := in.Search(ctx, ranges, ExactQuery{Sender: "reporting"}, 100)
	if err != nil {
		t.Fatal(err)
	}
	fuzzy, _, err := in.SearchFuzzy(ctx, ranges, []string{"hello"}, FuzzyFields{Subject: true}, false, 100)
	if err != nil {
		t.Fatal(err)
	}
	var view []Row
	var cursor *CursorState
	for {
		// A page smaller than the listing, so rows also come from the
		// cursor's pending objects.
		rows, next, _, err := in.ViewPage(ctx, ranges, 2, cursor)
		if err != nil {
			t.Fatal(err)
		}
		view = append(view, rows...)
		if cursor = next; cursor == nil {
			break
		}
	}
	byKey := func(rows []Row) map[string]string {
		m := map[string]string{}
		for _, r := range rows {
			m[r.S3Key] = r.ReceivedAt
		}
		return m
	}
	want := byKey(exact)
	viewed := byKey(view)
	for k := range viewed {
		// The day view lists every object; the searches only what matches.
		if _, ok := want[k]; !ok {
			delete(viewed, k)
		}
	}
	if got := byKey(fuzzy); !reflect.DeepEqual(got, want) {
		t.Fatalf("fuzzy search disagrees with search:\n got %v\nwant %v", got, want)
	}
	if got := viewed; !reflect.DeepEqual(got, want) {
		t.Fatalf("day view disagrees with search:\n got %v\nwant %v", got, want)
	}
	// Fuzzy rows all score the same here, so both sort by received time.
	order := make([]string, len(exact))
	for i, r := range exact {
		order[i] = r.S3Key
		if fuzzy[i].S3Key != r.S3Key {
			t.Fatalf("fuzzy order differs from search at %d: %q vs %q", i, fuzzy[i].S3Key, r.S3Key)
		}
	}
	return want, order
}

// Issue #6: a migrated object's key day, Date header and LastModified all
// differ. The row must never show the copy time: it shows the Date header
// when the partition day backs it up, and the partition day otherwise, the
// same in the day view, Search and Fuzzy Search.
func TestMigratedMailShowsItsOwnDateNotTheCopyTime(t *testing.T) {
	const p = "emails/2024/03/10/"
	old := time.Date(2024, 3, 10, 0, 0, 0, 0, time.UTC)
	copied := time.Date(2026, 5, 5, 9, 30, 0, 0, time.UTC)
	fake := newFake(map[string][]byte{
		p + "morning":      dated("Sun, 10 Mar 2024 08:15:00 +0000"),
		p + "other-zone":   dated("Sat, 09 Mar 2024 22:30:00 -0500 (EST)"), // 03:30 UTC on the 10th
		p + "day-before":   dated("Sat, 09 Mar 2024 18:00:00 +0000"),       // queued overnight: within a day
		p + "years-off":    dated("Tue, 01 Jan 2019 00:00:00 +0000"),
		p + "copy-date":    dated("Tue, 05 May 2026 09:30:00 +0000"), // agrees with LastModified, not the key
		p + "unparseable":  dated("sometime last spring"),
		p + "no-date":      dated(""),
		p + "empty-object": nil,
	})
	for k := range fake.objects {
		fake.setModified(k, copied)
	}
	in := New(fake, settings())

	// Search and Fuzzy Search need a From and a Subject to match, so the
	// empty object is checked through the day view below.
	got, order := receivedByKey(t, in, []DateRange{{Start: old, End: old}})
	want := map[string]string{
		p + "morning":     "2024-03-10T08:15:00+00:00",
		p + "other-zone":  "2024-03-10T03:30:00+00:00",
		p + "day-before":  "2024-03-09T18:00:00+00:00",
		p + "years-off":   "2024-03-10",
		p + "copy-date":   "2024-03-10",
		p + "unparseable": "2024-03-10",
		p + "no-date":     "2024-03-10",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("received times:\n got %v\nwant %v", got, want)
	}
	for k, v := range got {
		if strings.HasPrefix(v, "2026") {
			t.Errorf("%s shows the copy time %s", k, v)
		}
	}
	// Newest first; a row with only its day sorts as the start of that day.
	if !reflect.DeepEqual(order[:2], []string{p + "morning", p + "other-zone"}) || order[len(order)-1] != p+"day-before" {
		t.Errorf("order = %v", order)
	}

	rows, _, _, err := in.ViewPage(context.Background(), []DateRange{{Start: old, End: old}}, 50, nil)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range rows {
		if r.S3Key == p+"empty-object" {
			found = true
			if r.ReceivedAt != "2024-03-10" {
				t.Errorf("empty object: %q", r.ReceivedAt)
			}
		}
	}
	if !found {
		t.Error("empty object missing from the day view")
	}
}

// Mail that was never migrated follows the same rule, so one day's rows are
// timed one way: the Date header, not LastModified.
func TestPartitionedMailIsTimedByItsDateHeader(t *testing.T) {
	fake := newFake(map[string][]byte{
		"emails/2026/06/01/a": dated("Mon, 01 Jun 2026 07:00:00 +0200"),
	})
	in := New(fake, settings()) // LastModified is 12:00 UTC that day
	got, _ := receivedByKey(t, in, oneDay)
	if got["emails/2026/06/01/a"] != "2026-06-01T05:00:00+00:00" {
		t.Fatalf("got %v", got)
	}
}

// Where the key gives no day, LastModified both places the object and is
// the time shown: the Date header cannot be checked against anything.
func TestUndatedKeysShowLastModified(t *testing.T) {
	modified := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	const header = "Sun, 10 Mar 2024 08:15:00 +0000"
	for name, tc := range map[string]struct {
		env    map[string]string
		key    string
		ranges []DateRange
	}{
		"flat archive":   {map[string]string{"EMAIL_S3_DATE_PREFIX_FORMAT": ""}, "emails/flat", oneDay},
		"monthly prefix": {map[string]string{"EMAIL_S3_DATE_PREFIX_FORMAT": "emails/%Y/%m/"}, "emails/2026/06/monthly", oneDay},
		"range too wide": {
			map[string]string{"EMAIL_S3_MAX_DATE_PREFIX_DAYS": "2"}, "emails/2024/03/10/wide",
			[]DateRange{{Start: day.AddDate(0, 0, -5), End: day}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			env := map[string]string{"EMAIL_S3_BUCKET": "test-bucket"}
			for k, v := range tc.env {
				env[k] = v
			}
			s, err := config.FromEnv(env)
			if err != nil {
				t.Fatal(err)
			}
			fake := newFake(map[string][]byte{tc.key: dated(header)})
			fake.setModified(tc.key, modified)
			got, _ := receivedByKey(t, New(fake, s), tc.ranges)
			if want := map[string]string{tc.key: "2026-06-01T12:00:00+00:00"}; !reflect.DeepEqual(got, want) {
				t.Fatalf("got %v, want %v", got, want)
			}
		})
	}
}

func TestReceivedAt(t *testing.T) {
	partition := time.Date(2024, 3, 10, 0, 0, 0, 0, time.UTC)
	obj := Object{Key: "k", LastModified: time.Date(2026, 5, 5, 9, 30, 0, 123456000, time.UTC)}
	for _, tc := range []struct {
		name, header string
		day          time.Time
		want         string
	}{
		{"header on the day", "Sun, 10 Mar 2024 08:15:00 +0000", partition, "2024-03-10T08:15:00+00:00"},
		{"no weekday, zone name", "10 Mar 2024 08:15:00 GMT", partition, "2024-03-10T08:15:00+00:00"},
		{"surrounding space", "  Sun, 10 Mar 2024 08:15:00 +0000\t", partition, "2024-03-10T08:15:00+00:00"},
		{"earliest believed", "Sat, 09 Mar 2024 00:00:00 +0000", partition, "2024-03-09T00:00:00+00:00"},
		{"just too early", "Fri, 08 Mar 2024 23:59:59 +0000", partition, "2024-03-10"},
		{"latest believed", "Mon, 11 Mar 2024 23:59:59 +0000", partition, "2024-03-11T23:59:59+00:00"},
		{"just too late", "Tue, 12 Mar 2024 00:00:00 +0000", partition, "2024-03-10"},
		{"far future", "Fri, 01 Jan 2100 00:00:00 +0000", partition, "2024-03-10"},
		{"missing", "", partition, "2024-03-10"},
		{"not a date", "<script>alert(1)</script>", partition, "2024-03-10"},
		{"no partition day: LastModified", "Sun, 10 Mar 2024 08:15:00 +0000", time.Time{}, "2026-05-05T09:30:00.123456+00:00"},
		{"no partition day, no header", "", time.Time{}, "2026-05-05T09:30:00.123456+00:00"},
	} {
		if got := receivedAt(obj, tc.day, tc.header); got != tc.want {
			t.Errorf("%s: receivedAt(%q) = %q, want %q", tc.name, tc.header, got, tc.want)
		}
	}
}
