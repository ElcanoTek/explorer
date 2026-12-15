// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 ElcanoTek, Inc.

package web

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/ElcanoTek/explorer/internal/archive"
	"github.com/ElcanoTek/explorer/internal/limit"
)

type rowView struct {
	archive.Row
	SenderLabel          string
	SubjectOrPlaceholder string
	// LikelyAttachment is the list's cheap paperclip heuristic: a message
	// over 100 kB almost always carries one. Header reads never see parts.
	LikelyAttachment bool
}

type inboxPage struct {
	Mode              string
	CSRFToken         string
	OutboxEnabled     bool
	MaxSearchDays     int
	MaxBodySearchDays int
	SelectedDay       string
	DateWindows       []dateWindow
	Sender, Recipient string
	Subject, Keywords string
	MatchAll          bool
	SearchSubject     bool
	SearchSender      bool
	SearchBody        bool
	MaxResults        int

	Error            string
	Searched         bool
	Rows             []rowView
	SearchedWindows  int
	Scanned          int
	PageNumber       int
	NextParams       []kv
	PrevParams       []kv
	IsPaginatedView  bool
	CursorExpired    bool
	SearchInProgress bool
	SearchStatus     string
	SearchCancelled  bool
	CancelReason     string
	PendingSeconds   int
	CompletedSeconds int
	CancelParams     []kv
	// ReadyToRun: a search link (a GET) that has not been run. Only the
	// form's POST starts a search, so the link shows the form filled in.
	ReadyToRun bool
}

// queryPairs is the query string in its original order, which redirects
// preserve (url.Values would sort it).
func queryPairs(raw string) []kv {
	var out []kv
	for _, part := range strings.Split(raw, "&") {
		if part == "" || strings.Contains(part, ";") {
			continue // url.ParseQuery drops these too, so the signature never saw them
		}
		k, v, _ := strings.Cut(part, "=")
		key, err1 := url.QueryUnescape(k)
		val, err2 := url.QueryUnescape(v)
		if err1 != nil || err2 != nil {
			continue
		}
		out = append(out, kv{key, val})
	}
	return out
}

func encodePairs(pairs []kv) string {
	parts := make([]string, len(pairs))
	for i, p := range pairs {
		parts[i] = url.QueryEscape(p.Key) + "=" + url.QueryEscape(p.Value)
	}
	return strings.Join(parts, "&")
}

func withoutKey(pairs []kv, key string) []kv {
	out := pairs[:0:0]
	for _, p := range pairs {
		if p.Key != key {
			out = append(out, p)
		}
	}
	return out
}

func searchSignature(mode string, windows []dateWindow, maxResults int, sender, recipient, subject, keywords string,
	matchAll, searchSubject, searchSender, searchBody bool,
) string {
	ws := make([]string, len(windows))
	for i, w := range windows {
		ws[i] = w.From + ".." + w.To
	}
	flag := func(b bool) string {
		if b {
			return "1"
		}
		return "0"
	}
	// The signature is what makes two requests "the same search" (a job is
	// reused for it), so it keeps exactly what the search acts on. The
	// archive lower-cases the filters and nothing else: surrounding space is
	// part of a substring filter (" invoice" does not match "Invoice 123"),
	// so it is part of the signature too. Each value is quoted, so one
	// holding the separator cannot pass for two.
	norm := func(v string) string { return strconv.Quote(strings.ToLower(v)) }
	return strings.Join([]string{
		mode, strings.Join(ws, "|"), strconv.Itoa(maxResults),
		norm(sender), norm(recipient), norm(subject), norm(keywords),
		flag(matchAll), flag(searchSubject), flag(searchSender), flag(searchBody),
	}, "::")
}

// Bounds on what one search request may carry. They are enforced here, on
// the server; the form's maxlength attributes only mirror them.
const (
	// maxSearchQueryBytes is the longest query string an inbox or Outbox
	// request may have (414 above it). View pagination keeps a stack of
	// cursor ids in the URL, which is what needs the room.
	maxSearchQueryBytes = 16 << 10
	// maxFilterChars bounds each of sender, recipient, subject and sent-by.
	maxFilterChars = 256
	// maxKeywordChars bounds the whole comma-separated keyword field.
	maxKeywordChars = 1024
	// maxKeywords bounds the number of fuzzy keywords.
	maxKeywords = 20
	// maxDateWindows bounds the number of date ranges in one search.
	maxDateWindows = 31
	// searchRetryAfter is the Retry-After of a 429, in seconds.
	searchRetryAfter = "5"
)

// filterLengthError is the message for an over-long filter, or "".
func filterLengthError(filters map[string]string, keywords string) string {
	for _, label := range []string{"Sender", "Recipient", "Subject", "Sent by"} {
		if utf8.RuneCountInString(filters[label]) > maxFilterChars {
			return fmt.Sprintf("%s filter is too long. Keep it at or under %d characters.", label, maxFilterChars)
		}
	}
	if utf8.RuneCountInString(keywords) > maxKeywordChars {
		return fmt.Sprintf("Keywords are too long. Keep them at or under %d characters in total.", maxKeywordChars)
	}
	n := 0
	for _, k := range strings.Split(keywords, ",") {
		if strings.TrimSpace(k) != "" {
			n++
		}
	}
	if n > maxKeywords {
		return fmt.Sprintf("Too many keywords (%d). Use at most %d per search.", n, maxKeywords)
	}
	return ""
}

// queryTooLong answers 414 for a query string over maxSearchQueryBytes and
// reports whether it did. route is the handler's own fixed name for the log:
// nothing taken from the request is logged.
func queryTooLong(w http.ResponseWriter, r *http.Request, route string) bool {
	if len(r.URL.RawQuery) <= maxSearchQueryBytes {
		return false
	}
	slog.Warn("request refused", "limit", "query_bytes", "route", route, "max", maxSearchQueryBytes)
	http.Error(w, "Request URI Too Long", http.StatusRequestURITooLong)
	return true
}

// searchCaller is who a search counts against: the signed-in person, or
// the browser session when there is no identity to name.
func searchCaller(r *http.Request, owner string) string {
	if id := identityFrom(r); id != nil {
		if who := strings.ToLower(strings.TrimSpace(firstNonEmpty(id.Email, id.Subject))); who != "" {
			return "user:" + who
		}
	}
	return "session:" + owner
}

// busyMessage logs a search refused by the concurrency limit (which limit,
// never who or what was searched) and returns the sentence the page shows.
func (s *Server) busyMessage(err error) string {
	scope, msg := "server", "Explorer is running as many searches as it allows right now. Wait a few seconds and try again."
	if errors.Is(err, limit.ErrCallerBusy) {
		scope = "user"
		msg = "You already have the maximum number of searches running. Wait for one to finish, or cancel it, then try again."
	}
	slog.Warn("search refused", "limit", "concurrent_searches", "scope", scope, "active", s.searches.Active())
	return msg
}

func (s *Server) ownerID(r *http.Request) string {
	sess := sessionFrom(r)
	if sess.data.SearchOwnerID == "" {
		sess.data.SearchOwnerID = newID()
		sess.dirty = true
	}
	return sess.data.SearchOwnerID
}

func toArchiveRanges(ranges []dayRange) []archive.DateRange {
	out := make([]archive.DateRange, len(ranges))
	for i, r := range ranges {
		out[i] = archive.DateRange{Start: r.Start, End: r.End}
	}
	return out
}

func toRowViews(rows []archive.Row) []rowView {
	out := make([]rowView, len(rows))
	for i, row := range rows {
		subject := row.Subject
		if subject == "" {
			subject = "(no subject)"
		}
		out[i] = rowView{Row: row, SenderLabel: parseSender(row.From).Display,
			SubjectOrPlaceholder: subject, LikelyAttachment: row.SizeBytes > 100000}
	}
	return out
}

func today(now time.Time) day {
	l := now.Local()
	return time.Date(l.Year(), l.Month(), l.Day(), 0, 0, 0, 0, time.UTC)
}

// handleInbox serves the inbox. A GET only shows things: the form, a day's
// listing, or a background search's progress and results. Starting and
// cancelling a background search is the search form's POST, which must
// come from Explorer's own page (formPostAllowed) and answers with a
// redirect to the job's GET page, so polling and reloading stay GETs.
func (s *Server) handleInbox(w http.ResponseWriter, r *http.Request) {
	raw, ok := inboxParams(w, r)
	if !ok {
		return
	}
	q, _ := url.ParseQuery(raw) // as r.URL.Query(): malformed pairs are dropped
	post := r.Method == http.MethodPost
	if post && !s.formPostAllowed(w, r, "inbox", q.Get("csrf_token")) {
		return
	}
	owner := s.ownerID(r)
	s.jobs.prune()

	mode := strings.ToLower(strings.TrimSpace(firstNonEmpty(q.Get("mode"), q.Get("search_mode"), "view")))
	if mode != "view" && mode != "exact" && mode != "fuzzy" {
		mode = "view"
	}
	page := &inboxPage{
		Mode:              mode,
		MaxSearchDays:     s.settings.MaxDatePrefixDays,
		MaxBodySearchDays: min(s.settings.MaxDatePrefixDays, s.settings.MaxBodySearchDays),
		Sender:            q.Get("sender"),
		Recipient:         q.Get("recipient"),
		Subject:           q.Get("subject"),
		Keywords:          q.Get("keywords"),
		MaxResults:        100,
		PageNumber:        1,
		IsPaginatedView:   mode == "view",
		SearchStatus:      "idle",
		Searched:          q.Get("run_search") == "1",
		OutboxEnabled:     s.outbox != nil,
	}
	page.CSRFToken = s.csrfToken(r)

	hasSearchParams := false
	for _, k := range []string{"search_subject", "search_sender", "search_body", "match_all", "keywords", "mode", "search_mode"} {
		if q.Has(k) {
			hasSearchParams = true
		}
	}
	page.SearchSubject = !hasSearchParams || q.Has("search_subject")
	page.SearchSender = !hasSearchParams || q.Has("search_sender")
	page.SearchBody = q.Has("search_body")
	page.MatchAll = q.Has("match_all")

	if raw := q.Get("max_results"); raw != "" {
		n, err := strconv.Atoi(strings.TrimSpace(raw))
		if err != nil || n < 1 || n > 500 {
			page.Error = "Results per search must be a number from 1 to 500."
		} else {
			page.MaxResults = n
		}
	}
	if raw := q.Get("page"); raw != "" {
		if n, err := strconv.Atoi(strings.TrimSpace(raw)); err == nil && n >= 1 {
			page.PageNumber = n
		}
	}

	selectedDay := today(s.now())
	ranges := []dayRange{{selectedDay, selectedDay}}
	if raw := q.Get("day"); raw != "" && page.Error == "" {
		d, err := parseDay(raw)
		if err != nil {
			page.Error = "Invalid date. Use YYYY-MM-DD."
		} else {
			selectedDay = d
		}
	}
	page.SelectedDay = selectedDay.Format(isoDate)
	page.DateWindows = []dateWindow{{page.SelectedDay, page.SelectedDay}}
	if page.Error == "" {
		if mode == "view" {
			ranges = []dayRange{{selectedDay, selectedDay}}
		} else {
			parsed, windows, err := parseDateWindows(q["date_from"], q["date_to"], selectedDay, q.Get("date_ranges"))
			switch {
			case err != nil:
				page.Error = errBadRanges.Error()
			case len(parsed) > maxDateWindows:
				page.Error = fmt.Sprintf("Too many date ranges (%d). Use at most %d per search.", len(parsed), maxDateWindows)
			default:
				ranges, page.DateWindows = parsed, windows
				total := countDaysCovered(ranges)
				maxDays := s.settings.MaxDatePrefixDays
				bodySearch := mode == "fuzzy" && page.SearchBody
				if bodySearch {
					maxDays = min(maxDays, s.settings.MaxBodySearchDays)
				}
				if total > maxDays {
					if bodySearch {
						page.Error = fmt.Sprintf("Body fuzzy search spans %d days. Keep it at or under %d days per search, or uncheck Body.", total, maxDays)
					} else {
						page.Error = fmt.Sprintf("Date ranges cover %d days. Keep it at or under %d days per search.", total, maxDays)
					}
				}
			}
		}
	}
	page.SearchedWindows = len(ranges)
	if page.Error == "" && mode != "view" {
		page.Error = filterLengthError(map[string]string{
			"Sender": page.Sender, "Recipient": page.Recipient, "Subject": page.Subject}, page.Keywords)
	}

	if post {
		s.postSearch(w, r, page, ranges, owner, q, queryPairs(raw))
		return
	}
	if page.Searched && page.Error == "" {
		if mode == "view" {
			s.viewPage(r.Context(), q, page, ranges, owner)
		} else {
			s.searchPage(page, owner, q)
		}
	}
	s.render(w, r, http.StatusOK, "inbox", page)
}

// inboxParams returns the inbox request's parameters, URL-encoded: a GET's
// query string or a POST's form body. It answers the request itself (405,
// 413, 414, 415) and returns false when there is nothing to serve.
func inboxParams(w http.ResponseWriter, r *http.Request) (string, bool) {
	switch r.Method {
	case http.MethodGet:
		if queryTooLong(w, r, "inbox") {
			return "", false
		}
		return r.URL.RawQuery, true
	case http.MethodPost:
		return readSearchForm(w, r)
	default:
		// GET patterns also match HEAD; a HEAD must not start an S3 search.
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return "", false
	}
}

// readSearchForm reads a search form POST body (URL-encoded, as a browser
// sends a form), bounded like a GET's query string.
func readSearchForm(w http.ResponseWriter, r *http.Request) (string, bool) {
	if ct, _, _ := strings.Cut(r.Header.Get("Content-Type"), ";"); strings.TrimSpace(strings.ToLower(ct)) != "application/x-www-form-urlencoded" {
		http.Error(w, "Unsupported Media Type", http.StatusUnsupportedMediaType)
		return "", false
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxSearchQueryBytes+1))
	if err != nil {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return "", false
	}
	if len(body) > maxSearchQueryBytes {
		slog.Warn("request refused", "limit", "form_bytes", "route", "inbox", "max", maxSearchQueryBytes)
		http.Error(w, "Request Entity Too Large", http.StatusRequestEntityTooLarge)
		return "", false
	}
	return string(body), true
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

// viewPage lists one day with cursor pagination. Cursors are opaque ids for
// server-held S3 continuation state; the page keeps a stack of them so
// "Previous page" can step back.
func (s *Server) viewPage(ctx context.Context, q url.Values, page *inboxPage, ranges []dayRange, owner string) {
	cursor := q.Get("cursor")
	signature := viewSignature(page.DateWindows, page.MaxResults)
	var stack []string
	for _, item := range strings.Split(q.Get("cursor_stack"), ",") {
		if item != "" {
			stack = append(stack, item)
		}
	}
	state := s.jobs.loadCursor(cursor, signature, owner)
	if cursor != "" && state == nil {
		page.CursorExpired = true
		stack = nil
	}
	rows, next, scanned, err := s.inbox.ViewPage(ctx, toArchiveRanges(ranges), page.MaxResults, state)
	if err != nil {
		page.Error = userError(err)
		return
	}
	page.Rows, page.Scanned = toRowViews(rows), scanned
	common := []kv{{"run_search", "1"}, {"mode", page.Mode}, {"max_results", strconv.Itoa(page.MaxResults)}, {"day", page.SelectedDay}}
	if next != nil {
		nextID := s.jobs.stashCursor(next, signature, owner)
		marker := cursor
		if marker == "" {
			marker = "FIRST"
		}
		page.NextParams = append(append([]kv{}, common...),
			kv{"cursor", nextID}, kv{"cursor_stack", strings.Join(append(append([]string{}, stack...), marker), ",")},
			kv{"page", strconv.Itoa(page.PageNumber + 1)})
	}
	if len(stack) > 0 {
		prev := append(append([]kv{}, common...), kv{"page", strconv.Itoa(max(1, page.PageNumber-1))})
		if marker := stack[len(stack)-1]; marker != "FIRST" {
			prev = append(prev, kv{"cursor", marker})
		}
		if rest := stack[:len(stack)-1]; len(rest) > 0 {
			prev = append(prev, kv{"cursor_stack", strings.Join(rest, ",")})
		}
		page.PrevParams = prev
	}
}

// postSearch handles the search form's POST (already checked by
// formPostAllowed): it starts the search, or joins the same one already
// running for this browser, or cancels it when the form says
// cancel_search=1, then redirects to the job's GET page. A form that
// cannot run (view mode, invalid input) redirects to the GET page that
// shows why. pairs is the form in its original order; the CSRF token never
// goes into a URL.
func (s *Server) postSearch(w http.ResponseWriter, r *http.Request, page *inboxPage, ranges []dayRange, owner string,
	q url.Values, pairs []kv,
) {
	pairs = withoutKey(withoutKey(pairs, "csrf_token"), "cancel_search")
	if page.Searched && page.Error == "" && page.Mode != "view" {
		signature := searchSignature(page.Mode, page.DateWindows, page.MaxResults, page.Sender, page.Recipient,
			page.Subject, page.Keywords, page.MatchAll, page.SearchSubject, page.SearchSender, page.SearchBody)
		if q.Get("cancel_search") == "1" {
			// An unknown or expired job needs nothing: its GET page says so.
			if jobID := q.Get("search_job"); s.jobs.load(jobID, signature, owner) != nil {
				s.jobs.requestCancel(jobID)
			}
		} else {
			id, err := s.startSearch(page, ranges, signature, owner, searchCaller(r, owner))
			if err != nil {
				page.Error = s.busyMessage(err)
				w.Header().Set("Retry-After", searchRetryAfter)
				s.render(w, r, http.StatusTooManyRequests, "inbox", page)
				return
			}
			pairs = append(withoutKey(pairs, "search_job"), kv{"search_job", id})
		}
	}
	http.Redirect(w, r, "/?"+encodePairs(pairs), http.StatusSeeOther)
}

// searchPage shows a background search's progress or results (a GET). A
// search link without a job has not been run: the form shows it ready.
func (s *Server) searchPage(page *inboxPage, owner string, q url.Values) {
	jobID := q.Get("search_job")
	if jobID == "" {
		page.Searched, page.ReadyToRun = false, true
		return
	}
	signature := searchSignature(page.Mode, page.DateWindows, page.MaxResults, page.Sender, page.Recipient,
		page.Subject, page.Keywords, page.MatchAll, page.SearchSubject, page.SearchSender, page.SearchBody)
	job := s.jobs.load(jobID, signature, owner)
	if job == nil {
		page.Error = "This search session expired. Run the search again."
		return
	}

	now := s.now()
	page.SearchStatus = string(job.Status)
	page.PendingSeconds = max(0, int(now.Sub(job.StartedAt).Seconds()))
	switch job.Status {
	case jobDone:
		page.Rows, page.Scanned = toRowViews(job.Rows), job.Scanned
		page.CompletedSeconds = max(0, int(job.CompletedAt.Sub(job.StartedAt).Seconds()))
	case jobCancelled:
		page.SearchCancelled = true
		page.CancelReason = job.CancelReason
		page.CompletedSeconds = max(0, int(job.CompletedAt.Sub(job.StartedAt).Seconds()))
	case jobError:
		page.Error = job.Err
	default:
		page.SearchInProgress = true
		cancel := []kv{{"run_search", "1"}, {"mode", page.Mode}, {"max_results", strconv.Itoa(page.MaxResults)},
			{"search_job", jobID}, {"cancel_search", "1"}}
		if page.Mode == "exact" {
			cancel = append(cancel, kv{"sender", page.Sender}, kv{"recipient", page.Recipient}, kv{"subject", page.Subject})
		} else {
			cancel = append(cancel, kv{"keywords", page.Keywords})
			for _, f := range []struct {
				on   bool
				name string
			}{{page.MatchAll, "match_all"}, {page.SearchSubject, "search_subject"}, {page.SearchSender, "search_sender"}, {page.SearchBody, "search_body"}} {
				if f.on {
					cancel = append(cancel, kv{f.name, "on"})
				}
			}
		}
		for _, w := range page.DateWindows {
			cancel = append(cancel, kv{"date_from", w.From})
		}
		for _, w := range page.DateWindows {
			cancel = append(cancel, kv{"date_to", w.To})
		}
		page.CancelParams = cancel
	}
}

func (s *Server) startSearch(page *inboxPage, ranges []dayRange, signature, owner, caller string) (string, error) {
	mode, maxResults := page.Mode, page.MaxResults
	sender, recipient, subject, keywords := page.Sender, page.Recipient, page.Subject, page.Keywords
	fields := archive.FuzzyFields{Subject: page.SearchSubject, Sender: page.SearchSender, Body: page.SearchBody}
	matchAll := page.MatchAll
	dr := toArchiveRanges(ranges)
	return s.jobs.start(signature, owner, caller, time.Duration(s.settings.SearchJobMaxSeconds)*time.Second,
		func(ctx context.Context) ([]archive.Row, int, error) {
			if mode == "fuzzy" {
				if !fields.Subject && !fields.Sender && !fields.Body {
					return nil, 0, inputError("Choose at least one fuzzy search field.")
				}
				if strings.TrimSpace(keywords) == "" {
					return nil, 0, inputError("Enter at least one fuzzy keyword.")
				}
				return s.inbox.SearchFuzzy(ctx, dr, strings.Split(keywords, ","), fields, matchAll, maxResults)
			}
			return s.inbox.Search(ctx, dr, archive.ExactQuery{Sender: sender, Recipient: recipient, Subject: subject}, maxResults)
		})
}

// inputError is an error whose text was written for the person using the
// page (a missing search field), so it is shown as is.
type inputError string

func (m inputError) Error() string { return string(m) }

// archiveUnreadable is what the page says for any storage failure.
const archiveUnreadable = "The archive could not be read. Try again; if it keeps failing, ask an administrator to check the Explorer logs."

// userError turns a failed listing or search into the message the page
// shows. Only text written for the reader is shown as is: a inputError, or
// the unset-bucket hint (which names the setting, never its value). Any
// other failure comes from S3 or the SDK and can name the bucket, a key, a
// request id or an endpoint, so it goes to the service log and the page
// gets a fixed sentence.
func userError(err error) string {
	var msg inputError
	switch {
	case isCancellation(err):
		return "The request was cancelled before it finished."
	case errors.As(err, &msg):
		return string(msg)
	case errors.Is(err, archive.ErrBucketUnset):
		return archive.ErrBucketUnset.Error()
	}
	slog.Warn("archive read failed", "err", err)
	return archiveUnreadable
}
