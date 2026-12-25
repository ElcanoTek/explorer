// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 ElcanoTek, Inc.

package archive

import (
	"context"
	"errors"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/ElcanoTek/explorer/internal/mailmsg"
)

// The agent search API: what /mcp and /api/v1 run for Fleet's agents. It is
// the Go home of the bundles' Python search tools (search_emails,
// search_emails_fuzzy, find_latest_report) and keeps their contract, so the
// web UI's own searches (Search, SearchFuzzy, ViewPage) are untouched by it.
//
// Differences from the UI searches, all deliberate:
//
//   - Sender authentication (senderauth.go): by default only mail whose
//     From domain the receiver authenticated is returned, and sender filters
//     match the parsed From mailbox, never the display name. Skipped mail is
//     counted so the caller can say so instead of reporting "no report".
//   - Payload detection: has_payload asks for an attachment or a
//     download-likely body link (links.go), which needs the full message.
//   - A day partition is authoritative for the day it names: an object
//     listed under a day the window covers in full is not filtered again by
//     LastModified (a copy made just after midnight still belongs to its
//     partition's day). A window that cuts a day short is checked against
//     LastModified on that day.
//   - Fail loudly: any S3 error fails the whole search. Only a message that
//     cannot be read as mail (an empty object, an oversize object) is
//     skipped, and counted in ParseErrors.
//   - Bounded memory: a fixed pool processes candidates, a whole
//     message is reduced to its small result (names, links, a preview) as
//     soon as it is read, and the kept matches never exceed the limit.

// AgentMatch is one search result.
type AgentMatch struct {
	S3Key               string
	Subject, From, To   string
	Date                string
	ReceivedAt          string
	SizeBytes           int64
	SenderAuthenticated bool
	// Opened reports whether the full message was read (payload filter,
	// body preview or a body search): only then are Attachments and
	// DownloadLinks known.
	Opened        bool
	Attachments   []string
	DownloadLinks []DownloadLink
	BodyPreview   string
	// Fuzzy only.
	MatchScore      float64
	MatchedKeywords []string

	sortAt time.Time
}

// AgentStats describe one search's scan.
type AgentStats struct {
	Scanned, HeaderFetches, FullFetches, ParseErrors int
	// UnauthenticatedSkipped matched every filter but its sender was not
	// authenticated; UnauthenticatedUnchecked matched what could be checked
	// without opening it (its payload or body was never read).
	UnauthenticatedSkipped, UnauthenticatedUnchecked int
	Prefixes                                         int
	UsedPartitions                                   bool
}

// AgentQuery is a targeted search. From and To are inclusive instants
// (UTC); both are required.
type AgentQuery struct {
	SubjectContains    string
	SubjectKeywords    []string
	SenderContains     string
	RecipientContains  string
	From, To           time.Time
	HasPayload         *bool
	MaxResults         int
	IncludeBodyPreview bool
}

// AgentFuzzyQuery is a keyword search.
type AgentFuzzyQuery struct {
	Keywords              []string
	Subject, Sender, Body bool
	MatchAll              bool
	From, To              time.Time
	MaxResults            int
}

// bodyPreviewChars is the include_body_preview length.
const bodyPreviewChars = 500

// SenderAuthOff reports whether EMAIL_SENDER_AUTH=off.
func (in *Inbox) SenderAuthOff() bool { return in.s.SenderAuth == "off" }

type agentHeaders struct {
	subject, from, to, date string
	authenticated           bool
}

// Bind both GETs to the listed version. A concurrent overwrite must never
// poison the cache or open a replacement body under a cached verdict.
func (in *Inbox) getListed(ctx context.Context, obj Object, n int64) ([]byte, error) {
	if st, ok := in.store.(interface {
		getListed(context.Context, Object, int64) ([]byte, error)
	}); ok {
		return st.getListed(ctx, obj, n)
	}
	return in.store.Get(ctx, obj.Key, n)
}

// readAgentHeaders reads the header block with a ranged GET. ok is false for
// an object that is not mail (empty: S3 answers InvalidRange); any other
// error is an S3 failure.
func (in *Inbox) readAgentHeaders(ctx context.Context, obj Object) (agentHeaders, bool, error) {
	k := headerKey{obj.Key, obj.ETag}
	if obj.ETag != "" {
		if h, ok := in.cache.get(k); ok {
			return h, true, nil
		}
	}
	chunk, err := in.getListed(ctx, obj, int64(in.s.HeaderFetchBytes))
	if errors.Is(err, ErrInvalidRange) {
		return agentHeaders{}, false, nil
	}
	if err != nil {
		return agentHeaders{}, false, err
	}
	h := in.headersOf(mailmsg.ParseHeaders(chunk))
	if obj.ETag != "" {
		in.cache.put(k, h)
	}
	return h, true, nil
}

func (in *Inbox) headersOf(h mailmsg.Header) agentHeaders {
	var results, froms []string
	for _, f := range h {
		switch {
		case strings.EqualFold(f.Name, "Authentication-Results"):
			results = append(results, f.Value)
		case strings.EqualFold(f.Name, "From"):
			froms = append(froms, mailmsg.DecodeHeader(f.Value))
		}
	}
	return agentHeaders{
		subject:       mailmsg.DecodeHeader(h.Get("Subject")),
		from:          mailmsg.DecodeHeader(h.Get("From")),
		to:            mailmsg.DecodeHeader(h.Get("To")),
		date:          h.Get("Date"),
		authenticated: AuthenticatedSenderDomain(results, froms, in.s.AuthservID) != "",
	}
}

// digest is what a search keeps of a whole message: never the message.
type digest struct {
	attachments []string
	links       []DownloadLink
	preview     string
	body        string // lower-cased, only for a body search
	ok          bool
}

// digestMessage reads one whole message and reduces it to a digest. ok is
// false for an object that cannot be read as mail; any other error is an S3
// failure.
func (in *Inbox) digestMessage(ctx context.Context, obj Object, keepBody bool) (digest, error) {
	raw, err := in.getListed(ctx, obj, 0)
	if errors.Is(err, ErrTooLarge) {
		return digest{}, nil
	}
	if err != nil {
		return digest{}, err
	}
	msg := mailmsg.Parse(raw)
	d := digest{ok: true}
	for _, a := range attachmentParts(msg) {
		if !a.inline {
			d.attachments = append(d.attachments, a.Filename)
		}
	}
	plain, htmls := allBodies(msg)
	html := strings.Join(htmls, "\n")
	d.links = downloadLinks(plain, htmls...)
	text := plain
	if text == "" {
		text = html
	}
	d.preview = truncateRunes(text, bodyPreviewChars)
	if keepBody {
		// Both alternatives: a keyword may be only in the HTML part.
		d.body = strings.ToLower(plain + "\n" + html)
	}
	return d, nil
}

// cleanReportedFilename collapses folded whitespace, so a name copied back
// into a download tool matches the part.
func cleanReportedFilename(name string) string {
	return strings.Trim(strings.Join(strings.Fields(name), " "), " .")
}

// reportedAttachment finds the part attachmentParts reported as name, so
// every name search and get_email hand out (collapsed whitespace,
// "unknown") resolves for get_download_link.
func reportedAttachment(msg *mailmsg.Part, name string) (*mailmsg.Part, bool) {
	seen := map[string]bool{}
	for _, part := range msg.Walk() {
		n, ok := reportedName(part)
		if !ok || seen[n] {
			continue
		}
		seen[n] = true
		if n == name {
			return part, true
		}
	}
	return nil, false
}

// isInlineResource reports a body resource (a logo or tracking image
// referenced by Content-ID) rather than a delivered file: get_email lists
// it, but it never makes an email a payload match.
func isInlineResource(part *mailmsg.Part) bool {
	disposition := strings.ToLower(part.Header.Get("Content-Disposition"))
	return !strings.Contains(disposition, "attachment") && part.Header.Get("Content-ID") != ""
}

// reportedName is the name attachmentParts gives part, and whether part is
// an attachment at all.
func reportedName(part *mailmsg.Part) (string, bool) {
	if part.MainType() == "multipart" {
		return "", false
	}
	disposition := part.Header.Get("Content-Disposition")
	contentID := normalizeCID(part.Header.Get("Content-ID"))
	rawName := part.Filename()
	if !strings.Contains(strings.ToLower(disposition), "attachment") && rawName == "" && contentID == "" {
		return "", false
	}
	name := cleanReportedFilename(mailmsg.DecodeHeader(rawName))
	if name == "" && contentID != "" {
		name = inlineFilenameForCID(contentID, part.ContentType())
	}
	if name == "" {
		name = "unknown"
	}
	return name, true
}

// attachmentParts lists a message's attachments the way the UI names them
// (GetEmail): a part with an attachment disposition, a filename or a
// Content-ID; its decoded filename, else the Content-ID-derived inline
// name, else "unknown". Names are deduplicated.
func attachmentParts(msg *mailmsg.Part) []AttachmentInfo {
	var out []AttachmentInfo
	seen := map[string]bool{}
	for _, part := range msg.Walk() {
		name, ok := reportedName(part)
		if !ok || seen[name] {
			continue
		}
		seen[name] = true
		payload, _ := part.Payload()
		out = append(out, AttachmentInfo{Filename: name, ContentType: part.ContentType(), SizeBytes: len(payload),
			inline: isInlineResource(part)})
	}
	return out
}

// scanPrefix is one prefix to list: a day partition (day set) or the root
// prefix.
type scanPrefix struct {
	prefix string
	day    time.Time
}

// dayUnique reports whether prefix p, formatted for day d, places its
// objects on d and no other day. The format must name one calendar day
// (namesOneDay); a format that repeats (%A/, %d/, %m/%d/, %j/) or is coarser
// than a day (%Y/%m/) never does. The comparison with the neighbouring days
// and the same day a week, a month and a year earlier stays as a second
// check on the formatted result.
func (in *Inbox) dayUnique(p string, d time.Time) bool {
	f := in.s.DatePrefixFormat
	if !namesOneDay(f) {
		return false
	}
	for _, other := range []time.Time{d.AddDate(0, 0, -1), d.AddDate(0, 0, 1), d.AddDate(0, 0, -7), d.AddDate(0, -1, 0), d.AddDate(-1, 0, 0)} {
		if Strftime(f, other) == p {
			return false
		}
	}
	return true
}

func (in *Inbox) agentPrefixes(from, to time.Time) ([]scanPrefix, bool) {
	start, end := Day(from), Day(to)
	prefixes := BuildSearchPrefixes(in.s.Prefix, in.s.DatePrefixFormat, in.s.MaxDatePrefixDays, start, end)
	if len(prefixes) == 1 && prefixes[0] == in.s.Prefix {
		return []scanPrefix{{prefix: in.s.Prefix}}, false
	}
	// A prefix speaks for its day only when no other day shares it, inside
	// the window or next to it (a coarser format such as %Y/ never does): a
	// shared prefix is listed once and its objects are placed by LastModified.
	days := map[string]int{}
	for _, p := range prefixes {
		days[p]++
	}
	out := make([]scanPrefix, 0, len(prefixes))
	listed := map[string]bool{}
	for i, p := range prefixes {
		if listed[p] {
			continue
		}
		listed[p] = true
		sp := scanPrefix{prefix: p}
		if d := end.AddDate(0, 0, -i); days[p] == 1 && in.dayUnique(p, d) {
			sp.day = d
		}
		out = append(out, sp)
	}
	return out, true
}

// candidate is one listed object with where it came from.
type candidate struct {
	obj Object
	sp  scanPrefix
}

// inWindow places a listed object: LastModified inside the window, or, for
// a day partition the window covers in full, simply being listed there.
func inWindow(c candidate, from, to time.Time) bool {
	lm := c.obj.LastModified.UTC()
	if !lm.Before(from) && !lm.After(to) {
		return true
	}
	if c.sp.day.IsZero() {
		return false
	}
	dayEnd := c.sp.day.Add(24*time.Hour - time.Microsecond)
	return !c.sp.day.Before(from) && !dayEnd.After(to)
}

// eachPage lists the prefixes and hands in-window objects to fn one
// page at a time (deduplicated, link-archive objects dropped). fn
// returns reached=true once the limit is reached: with day partitions the
// current partition is still finished (keys are not in time order) and only
// later, older partitions are skipped; without partitions (whole-prefix
// mode) every page is scanned, because listing order is not result order.
func (in *Inbox) eachPage(ctx context.Context, from, to time.Time, stats *AgentStats,
	fn func([]candidate) (reached bool, err error),
) error {
	prefixes, partitioned := in.agentPrefixes(from, to)
	stats.UsedPartitions = partitioned
	// One prefix is listed once and S3 never repeats a key across its pages:
	// only several prefixes need a key set.
	dedupe := len(prefixes) > 1
	seen := map[string]bool{}
	for _, sp := range prefixes {
		stats.Prefixes++
		reached := false
		token := ""
		for {
			if err := ctx.Err(); err != nil {
				return err
			}
			page, err := in.store.List(ctx, sp.prefix, token, listPageSize)
			if err != nil {
				return err
			}
			var batch []candidate
			for _, obj := range page.Objects {
				if obj.Key == sp.prefix || (dedupe && seen[obj.Key]) {
					continue
				}
				if dedupe {
					seen[obj.Key] = true
				}
				if !in.s.AllowedEmailKey(obj.Key) { // the link archive under the prefix
					continue
				}
				if c := (candidate{obj, sp}); inWindow(c, from, to) {
					batch = append(batch, c)
				}
			}
			r, err := fn(batch)
			if err != nil {
				return err
			}
			reached = reached || r
			if page.NextToken == "" {
				break
			}
			token = page.NextToken
		}
		if reached && partitioned && !sp.day.IsZero() {
			return nil
		}
	}
	return nil
}

const agentWorkers = 20

type agentFilter func(context.Context, candidate, agentHeaders, *AgentStats) (*AgentMatch, error)

type scanResult struct {
	match *AgentMatch
	stats AgentStats
}

func (in *Inbox) evaluate(ctx context.Context, c candidate, filter agentFilter) (scanResult, error) {
	var r scanResult
	h, ok, err := in.readAgentHeaders(ctx, c.obj)
	if err != nil {
		return r, err
	}
	if !ok {
		r.stats.ParseErrors++
		return r, nil
	}
	// This API counter counts successful header reads, including cache hits.
	r.stats.HeaderFetches++
	r.match, err = filter(ctx, c, h, &r.stats)
	return r, err
}

// scanPage keeps a sliding window of work ahead of the ordered consumer.
// Each slot holds one result and is reused only after it is drained. Workers
// can therefore publish even when cancellation stops the consumer.
func (in *Inbox) scanPage(parent context.Context, page []candidate, stats *AgentStats, filter agentFilter, accept func(AgentMatch)) error {
	if len(page) == 0 {
		return parent.Err()
	}
	ctx, cancel := context.WithCancelCause(parent)
	var wg sync.WaitGroup
	defer func() { cancel(nil); wg.Wait() }()
	window := min(len(page), 4*agentWorkers)
	slots := make([]chan scanResult, window)
	jobs := make(chan int, window)
	for i := range slots {
		slots[i] = make(chan scanResult, 1)
		jobs <- i
	}
	for range min(agentWorkers, len(page)) {
		wg.Go(func() {
			for {
				select {
				case <-ctx.Done():
					return
				case i := <-jobs:
					if ctx.Err() != nil {
						return
					}
					r, err := in.evaluate(ctx, page[i], filter)
					if err != nil {
						cancel(err)
						return
					}
					slots[i%window] <- r
				}
			}
		})
	}
	for i := range page {
		select {
		case <-ctx.Done():
			return context.Cause(ctx)
		case r := <-slots[i%window]:
			if i+window < len(page) {
				jobs <- i + window
			}
			stats.Scanned++
			stats.HeaderFetches += r.stats.HeaderFetches
			stats.FullFetches += r.stats.FullFetches
			stats.ParseErrors += r.stats.ParseErrors
			stats.UnauthenticatedSkipped += r.stats.UnauthenticatedSkipped
			stats.UnauthenticatedUnchecked += r.stats.UnauthenticatedUnchecked
			if r.match != nil {
				accept(*r.match)
			}
		}
	}
	return context.Cause(ctx)
}

// Only targeted searches can skip older partitions. Fuzzy scores can
// improve on any day. Never schedule speculative reads of another page.
func (in *Inbox) scan(ctx context.Context, from, to time.Time, limit int, targeted bool, filter agentFilter) ([]AgentMatch, AgentStats, error) {
	var stats AgentStats
	var matches []AgentMatch
	less := bestFirst
	if targeted {
		less = newestFirst
	}
	accept := func(m AgentMatch) {
		// Insert after ties to preserve listing order across pages.
		i := sort.Search(len(matches), func(i int) bool { return less(m, matches[i]) })
		if i >= limit {
			return
		}
		if len(matches) < limit {
			matches = append(matches, AgentMatch{})
		}
		copy(matches[i+1:], matches[i:])
		matches[i] = m
	}
	err := in.eachPage(ctx, from, to, &stats, func(page []candidate) (bool, error) {
		err := in.scanPage(ctx, page, &stats, filter, accept)
		return targeted && len(matches) >= limit, err
	})
	if err != nil {
		return nil, stats, err
	}
	return matches, stats, nil
}

func (in *Inbox) openMatch(ctx context.Context, obj Object, body bool, stats *AgentStats) (digest, error) {
	d, err := in.digestMessage(ctx, obj, body)
	if err == nil {
		if d.ok {
			stats.FullFetches++
		} else {
			stats.ParseErrors++
		}
	}
	return d, err
}

func matchFor(c candidate, h agentHeaders) AgentMatch {
	return AgentMatch{
		S3Key: c.obj.Key, Subject: h.subject, From: h.from, To: h.to, Date: h.date,
		ReceivedAt: isoformat(c.obj.LastModified), SizeBytes: c.obj.Size,
		SenderAuthenticated: h.authenticated, sortAt: c.obj.LastModified.UTC(),
	}
}

func newestFirst(a, b AgentMatch) bool { return a.sortAt.After(b.sortAt) }

func bestFirst(a, b AgentMatch) bool {
	if a.MatchScore != b.MatchScore {
		return a.MatchScore > b.MatchScore
	}
	return a.sortAt.After(b.sortAt)
}

// AgentSearch is the targeted search (search_emails).
func (in *Inbox) AgentSearch(ctx context.Context, q AgentQuery) ([]AgentMatch, AgentStats, error) {
	subject := strings.ToLower(q.SubjectContains)
	recipient := strings.ToLower(q.RecipientContains)
	sender := strings.ToLower(q.SenderContains)
	var keywords []string
	for _, k := range q.SubjectKeywords {
		if k = strings.ToLower(strings.TrimSpace(k)); k != "" {
			keywords = append(keywords, k)
		}
	}
	authOff := in.SenderAuthOff()
	needFull := q.HasPayload != nil || q.IncludeBodyPreview
	return in.scan(ctx, q.From, q.To, q.MaxResults, true, func(ctx context.Context, c candidate, h agentHeaders, stats *AgentStats) (*AgentMatch, error) {
		lowerSubject := strings.ToLower(h.subject)
		if subject != "" && !strings.Contains(lowerSubject, subject) ||
			len(keywords) > 0 && !containsAny(lowerSubject, keywords) ||
			sender != "" && !senderFilterMatches(sender, h.from, authOff) ||
			recipient != "" && !strings.Contains(strings.ToLower(h.to), recipient) {
			return nil, nil
		}
		if !authOff && !h.authenticated {
			// Never open an untrusted message. It is "skipped" when the
			// header filters alone decide the match; with a payload filter
			// whether it would match is unknown, so it is "unchecked".
			if q.HasPayload == nil {
				stats.UnauthenticatedSkipped++
			} else {
				stats.UnauthenticatedUnchecked++
			}
			return nil, nil
		}
		m := matchFor(c, h)
		if needFull {
			d, err := in.openMatch(ctx, c.obj, false, stats)
			if err != nil || !d.ok {
				return nil, err
			}
			m.Opened, m.Attachments, m.DownloadLinks = true, d.attachments, d.links
			if q.HasPayload != nil && (len(d.attachments)+len(d.links) > 0) != *q.HasPayload {
				return nil, nil
			}
			if q.IncludeBodyPreview {
				m.BodyPreview = d.preview
			}
		}
		return &m, nil
	})
}

func containsAny(text string, terms []string) bool {
	for _, t := range terms {
		if strings.Contains(text, t) {
			return true
		}
	}
	return false
}

type fuzzyKeyword struct{ original, lower string }

// fuzzyHits returns the keywords (as given) that match searchable (the
// lower-cased subject and/or body) or the sender. While the sender is
// searched with authentication on, a domain- or address-shaped keyword is a
// sender constraint only (vendor.example in a subject on mail from
// attacker@evil.example must not select it), and a plain word never matches
// a sender (MailboxMatches would read "media" as a domain suffix). With
// authentication off a keyword matches anywhere in the whole From header.
func fuzzyHits(keywords []fuzzyKeyword, searchable, from string, searchSender, authOff bool) []string {
	mailbox, header := "", ""
	if searchSender {
		mailbox, header = strings.ToLower(parseMailbox(from)), strings.ToLower(from)
	}
	senderHit := func(k string) bool {
		if authOff {
			return header != "" && strings.Contains(header, k)
		}
		return mailbox != "" && MailboxMatches(strings.TrimLeft(strings.TrimSpace(k), "@"), mailbox)
	}
	var hits []string
	for _, k := range keywords {
		var hit bool
		if searchSender && !authOff {
			if SenderShaped(k.lower) {
				hit = senderHit(k.lower)
			} else {
				hit = strings.Contains(searchable, k.lower)
			}
		} else {
			hit = senderHit(k.lower) || strings.Contains(searchable, k.lower)
		}
		if hit {
			hits = append(hits, k.original)
		}
	}
	return hits
}

func fuzzyMatched(hits []string, total int, matchAll bool) bool {
	if matchAll {
		return len(hits) == total
	}
	return len(hits) > 0
}

// AgentFuzzy is the keyword search (search_emails_fuzzy). An untrusted
// message's body is never read: when only its body could still decide the
// match it is counted as unchecked.
func (in *Inbox) AgentFuzzy(ctx context.Context, q AgentFuzzyQuery) ([]AgentMatch, AgentStats, error) {
	var keywords []fuzzyKeyword
	for _, k := range q.Keywords {
		if t := strings.TrimSpace(k); t != "" {
			keywords = append(keywords, fuzzyKeyword{k, strings.ToLower(k)})
		}
	}
	authOff := in.SenderAuthOff()
	headerText := func(h agentHeaders) string {
		if q.Subject {
			return strings.ToLower(h.subject)
		}
		return ""
	}
	return in.scan(ctx, q.From, q.To, q.MaxResults, false, func(ctx context.Context, c candidate, h agentHeaders, stats *AgentStats) (*AgentMatch, error) {
		trusted := authOff || h.authenticated
		headerHits := fuzzyHits(keywords, headerText(h), h.from, q.Sender, authOff)
		if !trusted {
			switch {
			case fuzzyMatched(headerHits, len(keywords), q.MatchAll):
				stats.UnauthenticatedSkipped++
			case q.Body:
				stats.UnauthenticatedUnchecked++
			}
			return nil, nil
		}
		m := matchFor(c, h)
		hits := headerHits
		if q.Body {
			d, err := in.openMatch(ctx, c.obj, true, stats)
			if err != nil || !d.ok {
				return nil, err
			}
			searchable := strings.TrimSpace(headerText(h) + " " + d.body)
			hits = fuzzyHits(keywords, searchable, h.from, q.Sender, authOff)
			m.Opened, m.Attachments, m.DownloadLinks = true, d.attachments, d.links
		}
		if !fuzzyMatched(hits, len(keywords), q.MatchAll) {
			return nil, nil
		}
		scoreMatch(&m, hits, len(keywords))
		return &m, nil
	})
}

func scoreMatch(m *AgentMatch, hits []string, total int) {
	m.MatchScore = float64(len(hits)) / float64(total)
	m.MatchedKeywords = hits
}
