// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 ElcanoTek, Inc.

package archive

import (
	"context"
	"errors"
	"fmt"
	"os"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ElcanoTek/explorer/internal/config"
)

// The testdata/*.eml fixtures were written by Python's email package
// (EmailMessage, as the Python test suite built them), so the Go parser is
// exercised on exactly the MIME the old tests used. All addresses are
// synthetic.

var (
	day      = time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	received = time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
)

type fakeObj struct {
	data     []byte
	modified time.Time
}

// fakeStore is an in-memory Store. List pages by pageSize so continuation
// is exercised; Get mimics S3's InvalidRange for a ranged read of an empty
// object.
type fakeStore struct {
	mu       sync.Mutex
	objects  map[string]fakeObj
	pageSize int
	gets     int
	fullGets int
	failKey  string
}

func newFake(objects map[string][]byte) *fakeStore {
	f := &fakeStore{objects: map[string]fakeObj{}, pageSize: 1000}
	for k, v := range objects {
		f.objects[k] = fakeObj{data: v, modified: received}
	}
	return f
}

func (f *fakeStore) setModified(key string, at time.Time) {
	o := f.objects[key]
	o.modified = at
	f.objects[key] = o
}

func (f *fakeStore) List(ctx context.Context, prefix, token string, maxKeys int32) (ListPage, error) {
	if err := ctx.Err(); err != nil {
		return ListPage{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	var keys []string
	for k := range f.objects {
		if strings.HasPrefix(k, prefix) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	start := 0
	if token != "" {
		fmt.Sscanf(token, "%d", &start)
	}
	size := min(int(maxKeys), f.pageSize)
	end := min(start+size, len(keys))
	page := ListPage{}
	for _, k := range keys[start:end] {
		page.Objects = append(page.Objects, Object{Key: k, LastModified: f.objects[k].modified, Size: int64(len(f.objects[k].data))})
	}
	if end < len(keys) {
		page.NextToken = fmt.Sprint(end)
	}
	return page, nil
}

func (f *fakeStore) Get(ctx context.Context, key string, maxBytes int64) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.gets++
	if key == f.failKey {
		return nil, errors.New("boom")
	}
	obj, ok := f.objects[key]
	if !ok {
		return nil, ErrNoSuchKey
	}
	if maxBytes <= 0 {
		f.fullGets++
		return obj.data, nil
	}
	if len(obj.data) == 0 {
		return nil, ErrInvalidRange
	}
	return obj.data[:min(int64(len(obj.data)), maxBytes)], nil
}

func settings() config.Settings {
	s, err := config.FromEnv(map[string]string{"EMAIL_S3_BUCKET": "test-bucket"})
	if err != nil {
		panic(err)
	}
	return s
}

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

var oneDay = []DateRange{{Start: day, End: day}}

func TestBuildSearchPrefixes(t *testing.T) {
	got := BuildSearchPrefixes("emails/", "emails/%Y/%m/%d/", 62, day, day.AddDate(0, 0, 2))
	want := []string{"emails/2026/06/03/", "emails/2026/06/02/", "emails/2026/06/01/"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v", got)
	}
	if got := BuildSearchPrefixes("emails/", "emails/%Y/%m/%d/", 30, time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), day); !reflect.DeepEqual(got, []string{"emails/"}) {
		t.Fatalf("wide span: %v", got)
	}
	if got := BuildSearchPrefixes("emails/", "", 62, day, day); !reflect.DeepEqual(got, []string{"emails/"}) {
		t.Fatalf("no format: %v", got)
	}
	if got := BuildSearchPrefixes("e/", "e/%Y-%j/%b/%%x/%Q", 5, day, day); got[0] != "e/2026-152/Jun/%x/%Q" {
		t.Fatalf("strftime: %v", got)
	}
}

func TestFetchHeaders(t *testing.T) {
	in := New(newFake(map[string][]byte{
		"emails/2026/06/01/empty": nil,
		"emails/2026/06/01/msg1":  fixture(t, "hello.eml"),
	}), settings())
	h, err := in.fetchHeaders(context.Background(), "emails/2026/06/01/empty")
	if err != nil || h != (headers{}) {
		t.Fatalf("zero-byte: %+v %v", h, err)
	}
	h, err = in.fetchHeaders(context.Background(), "emails/2026/06/01/msg1")
	if err != nil || h.Subject != "Hello world" || !strings.Contains(h.From, "reporting@ssp.example") {
		t.Fatalf("headers: %+v %v", h, err)
	}
}

func TestExactSearchFiltersBySender(t *testing.T) {
	in := New(newFake(map[string][]byte{
		"emails/2026/06/01/a": fixture(t, "alpha.eml"),
		"emails/2026/06/01/b": fixture(t, "beta.eml"),
	}), settings())
	rows, scanned, err := in.Search(context.Background(), oneDay, ExactQuery{Sender: "BETA@two"}, 10)
	if err != nil || scanned != 2 || len(rows) != 1 || rows[0].Subject != "B" {
		t.Fatalf("rows=%+v scanned=%d err=%v", rows, scanned, err)
	}
	if rows[0].ReceivedAt != "2026-06-01T12:00:00+00:00" || rows[0].SizeBytes == 0 {
		t.Fatalf("row = %+v", rows[0])
	}
}

func TestExactSearchStopsAtMaxInListingOrder(t *testing.T) {
	objects := map[string][]byte{}
	for i := 0; i < 40; i++ {
		// Each a minute later than the last, by its Date header: under a day
		// partition that is what a row sorts by (receivedAt).
		objects[fmt.Sprintf("emails/2026/06/01/m%02d", i)] = dated(received.Add(time.Duration(i) * time.Minute).Format(time.RFC1123Z))
	}
	fake := newFake(objects)
	fake.pageSize = 7
	rows, scanned, err := New(fake, settings()).Search(context.Background(), oneDay, ExactQuery{}, 5)
	if err != nil || scanned != 40 || len(rows) != 5 {
		t.Fatalf("len=%d scanned=%d err=%v", len(rows), scanned, err)
	}
	// The first five in listing order, newest first.
	for i, r := range rows {
		if want := fmt.Sprintf("emails/2026/06/01/m%02d", 4-i); r.S3Key != want {
			t.Fatalf("row %d = %s, want %s", i, r.S3Key, want)
		}
	}
	if fake.gets > 5+fetchWorkers {
		t.Fatalf("fetched %d headers for 5 results", fake.gets)
	}
}

func TestListingFiltersPrefixesAndDuplicates(t *testing.T) {
	fake := newFake(map[string][]byte{
		"emails/2026/06/01/":     fixture(t, "hello.eml"), // the prefix itself
		"emails/2026/06/01/in":   fixture(t, "hello.eml"),
		"emails/2026/06/01/late": fixture(t, "hello.eml"),
		"emails/2026/06/02/next": fixture(t, "hello.eml"),
	})
	fake.setModified("emails/2026/06/01/late", day.AddDate(0, 0, 3)) // copied later: still that day's mail
	in := New(fake, settings())
	// The same day twice, and again inside a wider range: each key once.
	objs, scanned, err := in.listObjects(context.Background(), []DateRange{oneDay[0], oneDay[0], {Start: day.AddDate(0, 0, -1), End: day}})
	if err != nil || scanned != 2 || objs[0].obj.Key != "emails/2026/06/01/in" || objs[1].obj.Key != "emails/2026/06/01/late" {
		t.Fatalf("objs=%+v scanned=%d err=%v", objs, scanned, err)
	}
}

func rowKeys(rows []Row) []string {
	keys := make([]string, len(rows))
	for i, r := range rows {
		keys[i] = r.S3Key
	}
	sort.Strings(keys)
	return keys
}

// searchAll runs the three UI searches over ranges and fails unless they
// agree; it returns the keys they found.
func searchAll(t *testing.T, in *Inbox, ranges []DateRange) []string {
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
		rows, next, _, err := in.ViewPage(ctx, ranges, 2, cursor)
		if err != nil {
			t.Fatal(err)
		}
		view = append(view, rows...)
		if cursor = next; cursor == nil {
			break
		}
	}
	keys := rowKeys(exact)
	if !reflect.DeepEqual(rowKeys(fuzzy), keys) || !reflect.DeepEqual(rowKeys(view), keys) {
		t.Fatalf("searches disagree: exact %v, fuzzy %v, view %v", keys, rowKeys(fuzzy), rowKeys(view))
	}
	return keys
}

// With no day partitions the UI lists the whole inbox prefix, which holds the
// link archive: its objects are not mail and are never rows (the s3_key
// boundary refuses them, so a row would only lead to a 404).
func TestUISearchesSkipTheLinkArchive(t *testing.T) {
	in := New(newFake(map[string][]byte{
		"emails/a":                                       fixture(t, "hello.eml"),
		"emails/attachments/by-url/x/hello.eml":          fixture(t, "hello.eml"),
		"emails/attachments/manifests/2026/06/01/a.json": fixture(t, "hello.eml"),
	}), agentSettings(t, map[string]string{"EMAIL_S3_DATE_PREFIX_FORMAT": ""}))
	if got := searchAll(t, in, oneDay); !reflect.DeepEqual(got, []string{"emails/a"}) {
		t.Fatalf("rows %v", got)
	}
}

// A migration, a restore or a late copy rewrites LastModified and never the
// key: mail filed under a day partition is that day's mail.
func TestMigratedObjectsBelongToTheirPartitionDay(t *testing.T) {
	old := time.Date(2024, 3, 10, 0, 0, 0, 0, time.UTC)
	copied := time.Date(2026, 5, 5, 9, 30, 0, 0, time.UTC)
	fake := newFake(map[string][]byte{
		"emails/2024/03/10/migrated":  fixture(t, "hello.eml"),
		"emails/2024/03/10/migrated2": fixture(t, "hello.eml"),
		"emails/2024/03/10/migrated3": fixture(t, "hello.eml"),
		"emails/2024/03/11/next-day":  fixture(t, "hello.eml"),
		"emails/2026/05/05/native":    fixture(t, "hello.eml"),
	})
	for k := range fake.objects {
		fake.setModified(k, copied)
	}
	in := New(fake, settings())
	want := []string{"emails/2024/03/10/migrated", "emails/2024/03/10/migrated2", "emails/2024/03/10/migrated3"}
	if got := searchAll(t, in, []DateRange{{Start: old, End: old}}); !reflect.DeepEqual(got, want) {
		t.Fatalf("2024-03-10: %v", got)
	}
	// The copy date finds only what is filed under it.
	if got := searchAll(t, in, []DateRange{{Start: Day(copied), End: Day(copied)}}); !reflect.DeepEqual(got, []string{"emails/2026/05/05/native"}) {
		t.Fatalf("2026-05-05: %v", got)
	}
	// Overlapping ranges list a partition once.
	overlapping := []DateRange{{Start: old, End: old}, {Start: old.AddDate(0, 0, -2), End: old.AddDate(0, 0, 1)}}
	withNext := []string{want[0], want[1], want[2], "emails/2024/03/11/next-day"}
	if got := searchAll(t, in, overlapping); !reflect.DeepEqual(got, withNext) {
		t.Fatalf("overlapping: %v", got)
	}
}

// Where the key cannot say which day an object belongs to, LastModified is
// the documented fallback: a flat archive, a range too wide for per-day
// listings, and a prefix format that several days share.
func TestUndatedKeysArePlacedByLastModified(t *testing.T) {
	inDay, outside := received, received.AddDate(0, 0, 40)
	for name, tc := range map[string]struct {
		env    map[string]string
		ranges []DateRange
		keys   [2]string // modified in the window, modified outside it
	}{
		"flat archive": {
			env:    map[string]string{"EMAIL_S3_DATE_PREFIX_FORMAT": ""},
			ranges: oneDay,
			keys:   [2]string{"emails/a", "emails/b"},
		},
		"range wider than the per-day limit": {
			env:    map[string]string{"EMAIL_S3_MAX_DATE_PREFIX_DAYS": "3"},
			ranges: []DateRange{{Start: day.AddDate(0, 0, -5), End: day}},
			keys:   [2]string{"emails/2026/06/01/a", "emails/2026/06/01/b"},
		},
		"per-day listings turned off": {
			env:    map[string]string{"EMAIL_S3_MAX_DATE_PREFIX_DAYS": "0"},
			ranges: oneDay,
			keys:   [2]string{"emails/2026/06/01/a", "emails/2026/06/01/b"},
		},
		"monthly prefix": {
			env:    map[string]string{"EMAIL_S3_DATE_PREFIX_FORMAT": "emails/%Y/%m/"},
			ranges: oneDay,
			keys:   [2]string{"emails/2026/06/a", "emails/2026/06/b"},
		},
		"repeating prefix": {
			env:    map[string]string{"EMAIL_S3_DATE_PREFIX_FORMAT": "emails/%d/"},
			ranges: oneDay,
			keys:   [2]string{"emails/01/a", "emails/01/b"},
		},
		"day of year without the year": {
			env:    map[string]string{"EMAIL_S3_DATE_PREFIX_FORMAT": "emails/%j/"},
			ranges: oneDay,
			keys:   [2]string{"emails/152/a", "emails/152/b"},
		},
		"month and day without the year": {
			env:    map[string]string{"EMAIL_S3_DATE_PREFIX_FORMAT": "emails/%m/%d/"},
			ranges: oneDay,
			keys:   [2]string{"emails/06/01/a", "emails/06/01/b"},
		},
		"two-digit year": {
			env:    map[string]string{"EMAIL_S3_DATE_PREFIX_FORMAT": "emails/%y/%m/%d/"},
			ranges: oneDay,
			keys:   [2]string{"emails/26/06/01/a", "emails/26/06/01/b"},
		},
		"weekday": {
			env:    map[string]string{"EMAIL_S3_DATE_PREFIX_FORMAT": "emails/%A/"},
			ranges: oneDay,
			keys:   [2]string{"emails/Monday/a", "emails/Monday/b"},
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
			fake := newFake(map[string][]byte{tc.keys[0]: fixture(t, "hello.eml"), tc.keys[1]: fixture(t, "hello.eml")})
			fake.setModified(tc.keys[0], inDay)
			fake.setModified(tc.keys[1], outside)
			if got := searchAll(t, New(fake, s), tc.ranges); !reflect.DeepEqual(got, []string{tc.keys[0]}) {
				t.Fatalf("got %v", got)
			}
		})
	}
}

// A prefix that comes round again is not a date. 2024-03-10 is day 070 of
// a leap year; 2023-03-11 is day 070 too, and no neighbouring day, nor the
// same date a week, a month or a year earlier, formats to 070, so comparing
// samples cannot see the repeat. Only the format can.
func TestRepeatingDayOfYearPrefixIsNotAuthoritative(t *testing.T) {
	searched := time.Date(2024, 3, 10, 0, 0, 0, 0, time.UTC)
	for _, format := range []string{"emails/%j/", "emails/%m/%d/"} {
		s, err := config.FromEnv(map[string]string{"EMAIL_S3_BUCKET": "test-bucket", "EMAIL_S3_DATE_PREFIX_FORMAT": format})
		if err != nil {
			t.Fatal(err)
		}
		prefix := Strftime(format, searched)
		fake := newFake(map[string][]byte{prefix + "this-year": fixture(t, "hello.eml"), prefix + "another-year": fixture(t, "hello.eml")})
		fake.setModified(prefix+"this-year", searched.Add(9*time.Hour))
		fake.setModified(prefix+"another-year", time.Date(2023, 3, 11, 9, 0, 0, 0, time.UTC))
		if got := searchAll(t, New(fake, s), []DateRange{{Start: searched, End: searched}}); !reflect.DeepEqual(got, []string{prefix + "this-year"}) {
			t.Errorf("%s: got %v", format, got)
		}
	}
}

// With the year in it, the day of the year is a date like any other.
func TestYearAndDayOfYearPrefixIsAuthoritative(t *testing.T) {
	s, err := config.FromEnv(map[string]string{"EMAIL_S3_BUCKET": "test-bucket", "EMAIL_S3_DATE_PREFIX_FORMAT": "emails/%Y/%j/"})
	if err != nil {
		t.Fatal(err)
	}
	searched := time.Date(2024, 3, 10, 0, 0, 0, 0, time.UTC)
	fake := newFake(map[string][]byte{"emails/2024/070/migrated": fixture(t, "hello.eml"), "emails/2023/070/other": fixture(t, "hello.eml")})
	fake.setModified("emails/2024/070/migrated", time.Date(2026, 5, 5, 9, 0, 0, 0, time.UTC))
	if got := searchAll(t, New(fake, s), []DateRange{{Start: searched, End: searched}}); !reflect.DeepEqual(got, []string{"emails/2024/070/migrated"}) {
		t.Fatalf("got %v", got)
	}
}

func TestNamesOneDay(t *testing.T) {
	for format, want := range map[string]bool{
		"emails/%Y/%m/%d/": true, "emails/%Y-%m-%d/": true, "%Y%m%d/": true, "emails/%Y/%j/": true,
		"emails/%Y/%b/%e/": true, "emails/%Y/%B/%d/": true, "%d/%m/%Y/": true, "e/%%/%Y/%m/%d/": true,
		"": false, "emails/": false, "emails/%Y/": false, "emails/%Y/%m/": false, "emails/%Y/%d/": false,
		"emails/%j/": false, "emails/%m/%d/": false, "emails/%d/": false, "emails/%A/": false,
		"emails/%y/%m/%d/": false, "emails/%y/%j/": false, "emails/%Y/%u/": false,
		"emails/%%Y/%m/%d/": false, "emails/%Y/%%j/": false, "emails/%Y/%m/%": false,
	} {
		if got := namesOneDay(format); got != want {
			t.Errorf("namesOneDay(%q) = %v, want %v", format, got, want)
		}
	}
}

func TestFuzzySearch(t *testing.T) {
	fake := newFake(map[string][]byte{
		"emails/2026/06/01/a": fixture(t, "northwind.eml"),
		"emails/2026/06/01/b": fixture(t, "unrelated.eml"),
	})
	in := New(fake, settings())
	rows, _, err := in.SearchFuzzy(context.Background(), oneDay, []string{"northwind"}, FuzzyFields{Subject: true}, false, 10)
	if err != nil || len(rows) != 1 || rows[0].Subject != "Northwind daily report" || rows[0].FuzzyScore < 3 {
		t.Fatalf("rows=%+v err=%v", rows, err)
	}
	if fake.fullGets != 0 {
		t.Fatal("subject-only search downloaded bodies")
	}
	rows, _, err = in.SearchFuzzy(context.Background(), oneDay, []string{" NorthWind ", ""}, FuzzyFields{Subject: true, Sender: true, Body: true}, false, 10)
	if err != nil || len(rows) != 2 {
		t.Fatalf("body search rows=%+v err=%v", rows, err)
	}
	// Subject hit: 3 + 1; body-only hit: 1 + 1.
	if rows[0].Subject != "Northwind daily report" || rows[0].FuzzyScore != 4 || rows[1].FuzzyScore != 2 {
		t.Fatalf("scores: %+v", rows)
	}
	if fake.fullGets != 1 {
		t.Fatalf("body downloads = %d, want only the undecided message", fake.fullGets)
	}
	rows, _, _ = in.SearchFuzzy(context.Background(), oneDay, []string{"northwind", "daily"}, FuzzyFields{Subject: true}, true, 10)
	if len(rows) != 1 || rows[0].MatchedTerms != 2 || rows[0].FuzzyScore != 7 {
		t.Fatalf("match all: %+v", rows)
	}
	if rows, n, _ := in.SearchFuzzy(context.Background(), oneDay, []string{" ", ""}, FuzzyFields{Subject: true}, false, 10); rows != nil || n != 0 {
		t.Fatal("blank keywords searched")
	}
}

func TestViewPagePaginates(t *testing.T) {
	objects := map[string][]byte{}
	for i := 0; i < 5; i++ {
		objects[fmt.Sprintf("emails/2026/06/01/m%d", i)] = fixture(t, "hello.eml")
	}
	objects["emails/2026/06/02/other-day"] = fixture(t, "hello.eml")
	in := New(newFake(objects), settings())
	rows, next, scanned, err := in.ViewPage(context.Background(), oneDay, 10, nil)
	if err != nil || len(rows) != 5 || next != nil || scanned != 5 {
		t.Fatalf("rows=%d next=%v scanned=%d err=%v", len(rows), next, scanned, err)
	}
	var keys []string
	var cursor *CursorState
	for page := 0; page < 5; page++ {
		rows, next, _, err := in.ViewPage(context.Background(), oneDay, 2, cursor)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range rows {
			keys = append(keys, r.S3Key)
		}
		if next == nil {
			break
		}
		cursor = next
	}
	if len(keys) != 5 || keys[0] != "emails/2026/06/01/m0" || keys[4] != "emails/2026/06/01/m4" {
		t.Fatalf("paged keys = %v", keys)
	}
}

func TestGetEmailExposesHeadersAndAttachments(t *testing.T) {
	key := "emails/2026/06/01/msg1"
	in := New(newFake(map[string][]byte{key: fixture(t, "cc_attach.eml")}), settings())
	e, err := in.GetEmail(context.Background(), key)
	if err != nil {
		t.Fatal(err)
	}
	if e.Cc != "copy@example.com" || e.ReplyTo != "replies@ssp.example" || e.Bcc != "" || e.Subject != "Daily report" {
		t.Fatalf("headers: %+v", e)
	}
	if len(e.Attachments) != 1 || e.Attachments[0].Filename != "report.pdf" || e.Attachments[0].SizeBytes != 7 {
		t.Fatalf("attachments: %+v", e.Attachments)
	}
	if e.BodyPreviewType != "plain" || !strings.Contains(e.BodyPreview, "plain body") || e.BodyPreviewHTML != "" {
		t.Fatalf("preview: %+v", e)
	}
}

func TestGetEmailRewritesCIDImages(t *testing.T) {
	key := "emails/2026/06/01/msg2"
	in := New(newFake(map[string][]byte{key: fixture(t, "cid.eml")}), settings())
	e, err := in.GetEmail(context.Background(), key)
	if err != nil {
		t.Fatal(err)
	}
	want := `/attachment?s3_key=emails%2F2026%2F06%2F01%2Fmsg2&amp;filename=inline_logo123.png`
	if !strings.Contains(e.BodyPreviewHTML, want) || strings.Contains(e.BodyPreviewHTML, "cid:logo123") || e.BodyPreviewType != "html" {
		t.Fatalf("html = %q", e.BodyPreviewHTML)
	}
	att, err := in.Attachment(context.Background(), key, "inline_logo123.png")
	if err != nil || string(att.Data) != "\x89PNG-fake-bytes" || att.ContentType != "image/png" {
		t.Fatalf("inline download: %+v %v", att, err)
	}
}

func TestGetEmailUnicode(t *testing.T) {
	key := "emails/2026/06/01/u"
	in := New(newFake(map[string][]byte{key: fixture(t, "unicode.eml")}), settings())
	e, err := in.GetEmail(context.Background(), key)
	if err != nil {
		t.Fatal(err)
	}
	if e.Subject != "Café résumé ✓" || e.From != "Zoë <zoe@example.com>" || e.Attachments[0].Filename != "résumé.pdf" {
		t.Fatalf("%q %q %+v", e.Subject, e.From, e.Attachments)
	}
	att, err := in.Attachment(context.Background(), key, "résumé.pdf")
	if err != nil || string(att.Data) != "RES" || att.Name != "résumé.pdf" {
		t.Fatalf("%+v %v", att, err)
	}
}

func TestPlainPreview(t *testing.T) {
	key := "emails/2026/06/01/msg3"
	in := New(newFake(map[string][]byte{key: fixture(t, "plain.eml")}), settings())
	e, err := in.GetEmail(context.Background(), key)
	if err != nil || !strings.Contains(e.BodyPreview, "hello body") || !strings.Contains(e.BodyPreviewLinked, "hello body") {
		t.Fatalf("%+v %v", e, err)
	}
}

func TestAttachmentDownload(t *testing.T) {
	key := "emails/2026/06/01/msg1"
	in := New(newFake(map[string][]byte{
		key:                    fixture(t, "cc_attach.eml"),
		"emails/2026/06/01/tr": fixture(t, "traversal.eml"),
	}), settings())
	att, err := in.Attachment(context.Background(), key, "report.pdf")
	if err != nil || string(att.Data) != "PDFDATA" || att.Name != "report.pdf" {
		t.Fatalf("%+v %v", att, err)
	}
	att, err = in.Attachment(context.Background(), "emails/2026/06/01/tr", "../../evil.txt")
	if err != nil || att.Name != "evil.txt" || string(att.Data) != "X" {
		t.Fatalf("traversal: %+v %v", att, err)
	}
	if _, err := in.Attachment(context.Background(), key, "nope.pdf"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing: %v", err)
	}
	if _, err := in.Attachment(context.Background(), key, ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("empty: %v", err)
	}
}

func TestCancellationAndErrors(t *testing.T) {
	objects := map[string][]byte{}
	for i := 0; i < 30; i++ {
		objects[fmt.Sprintf("emails/2026/06/01/m%02d", i)] = fixture(t, "hello.eml")
	}
	fake := newFake(objects)
	in := New(fake, settings())
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := in.Search(ctx, oneDay, ExactQuery{}, 100); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled search: %v", err)
	}
	fake.failKey = "emails/2026/06/01/m17"
	if _, _, err := in.Search(context.Background(), oneDay, ExactQuery{}, 100); err == nil || err.Error() != "boom" {
		t.Fatalf("store error: %v", err)
	}
}

func TestUnsetBucket(t *testing.T) {
	st, err := NewS3Store(context.Background(), config.Settings{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.List(context.Background(), "x", "", 1); !errors.Is(err, ErrBucketUnset) {
		t.Fatalf("got %v", err)
	}
}

func TestHelpers(t *testing.T) {
	if got := Quote("emails/2026/a b+c~é"); got != "emails%2F2026%2Fa%20b%2Bc~%C3%A9" {
		t.Fatalf("Quote = %q", got)
	}
	if got := inlineFilenameForCID("logo@x.é", "image/jpeg"); got != "inline_logo_x._.jpg" {
		t.Fatalf("inline name = %q", got)
	}
	if got := inlineFilenameForCID("", "application/x-unknown"); got != "inline_inline.bin" {
		t.Fatalf("inline name = %q", got)
	}
	if got := basenameInlineRef(` "<https://x.example/a/Logo%20One.PNG?v=1>" `); got != "logo one.png" {
		t.Fatalf("basename = %q", got)
	}
	if got := normalizeCID(" <<ID@Host>> "); got != "id@host" {
		t.Fatalf("cid = %q", got)
	}
	if got := isoformat(time.Date(2026, 1, 2, 3, 4, 5, 6000, time.FixedZone("x", 3600))); got != "2026-01-02T02:04:05.000006+00:00" {
		t.Fatalf("isoformat = %q", got)
	}
}
