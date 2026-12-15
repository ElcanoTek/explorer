// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 ElcanoTek, Inc.

// Package htmlsafe turns hostile email HTML into markup that is safe to
// render inside Explorer's pages. It is THE security boundary for message
// bodies: the web layer emits its output unescaped.
//
// The sanitizer parses with the HTML5 tree builder (golang.org/x/net/html,
// the same algorithm a browser runs), walks the tree against an explicit
// allow-list and serializes the survivors itself, so the result is always
// well-formed: every attribute value is double-quoted with " escaped, and
// < > & are escaped in text. Linkify relies on exactly that shape.
//
// Widening the allow-list needs a very good reason (CONTRIBUTING.md).
package htmlsafe

import (
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

// MaxPreviewRunes bounds the sanitized markup kept for one message.
const MaxPreviewRunes = 12000

var allowedTags = map[string]bool{
	"a": true, "b": true, "blockquote": true, "br": true, "code": true,
	"div": true, "em": true, "h1": true, "h2": true, "h3": true, "h4": true,
	"h5": true, "h6": true, "hr": true, "img": true, "li": true, "ol": true,
	"p": true, "pre": true, "span": true, "strong": true, "table": true,
	"tbody": true, "td": true, "th": true, "thead": true, "tr": true,
	"ul": true,
}

var allowedAttrs = map[string]map[string]bool{
	"a":   {"href": true, "title": true, "target": true, "rel": true},
	"img": {"src": true, "alt": true, "title": true, "width": true, "height": true},
}

// Elements removed together with everything inside them. script and style
// carry code; title is metadata; template content is inert in a browser
// but would come alive once unwrapped.
var dropWithContent = map[string]bool{
	"script": true, "style": true, "title": true, "template": true,
}

var voidTags = map[string]bool{"br": true, "hr": true, "img": true}

// Scheme lists. A link may leave Explorer (the reader chooses to follow
// it); an image may not, because the browser fetches it by itself as soon
// as the message opens, which tells a sender-controlled server who read the
// message, when and from where (a tracking pixel). So an image keeps its
// source only when the browser needs no other origin for it: an inline
// data: or cid: image, or Explorer's own attachment route (what GetEmail
// rewrites a message's cid: references to). A link to a data: URL is a
// phishing/XSS vector with no legitimate use in mail.
var (
	linkSchemes  = map[string]bool{"http": true, "https": true, "mailto": true}
	imageSchemes = map[string]bool{"data": true, "cid": true}
	schemeRE     = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9+.-]*):`)
)

// localImagePrefix starts every image URL Explorer serves itself.
const localImagePrefix = "/attachment?"

// compactURL drops what a browser ignores when it reads a URL: ASCII
// control characters and spaces anywhere in the value.
func compactURL(value string) string {
	return strings.Map(func(r rune) rune {
		if r <= 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, value)
}

// urlScheme reads a URL's scheme the way a browser does (compactURL
// first). "" means the URL is relative.
func urlScheme(value string) string {
	if m := schemeRE.FindStringSubmatch(compactURL(value)); m != nil {
		return strings.ToLower(m[1])
	}
	return ""
}

// imageSourceAllowed reports whether an <img src> can be shown without the
// browser contacting another origin. Remote (http, https), protocol-relative
// (//host/…, also written /\host or with control characters inside) and
// other relative sources are all refused; only the attachment route passes
// as a path.
func imageSourceAllowed(value string) bool {
	if s := urlScheme(value); s != "" {
		return imageSchemes[s]
	}
	return strings.HasPrefix(compactURL(value), localImagePrefix)
}

// keptClass is the one class a sender's markup keeps. The body is shown
// inside Explorer's own page, where any other class could pick up
// Explorer's or Flag's styles (a fixed full-screen .modal, a .btn that
// passes for Explorer's own button). gmail_quote is what email.js collapses
// quoted replies by, and nothing in Explorer styles it.
const keptClass = "gmail_quote"

// attrValue returns the value an allowed attribute is written with, and
// false when the attribute is dropped.
func attrValue(tag, name, value string) (string, bool) {
	switch {
	case name == "class":
		if slices.Contains(strings.Fields(value), keptClass) {
			return keptClass, true
		}
		return "", false
	case tag == "a" && name == "rel":
		// "opener" asks the browser to hand a new window window.opener;
		// it is never kept, whatever else rel says.
		var kept []string
		for _, token := range strings.Fields(value) {
			if !strings.EqualFold(token, "opener") {
				kept = append(kept, token)
			}
		}
		return strings.Join(kept, " "), len(kept) > 0
	}
	return value, attrAllowed(tag, name, value)
}

func attrAllowed(tag, name, value string) bool {
	if !allowedAttrs[tag][name] {
		return false
	}
	switch {
	case tag == "a" && name == "href":
		s := urlScheme(value)
		return s == "" || linkSchemes[s]
	case tag == "img" && name == "src":
		return imageSourceAllowed(value)
	}
	return true
}

// newWindowRel are the rel tokens a link that opens a new window must
// carry, so the opened page gets neither window.opener nor a Referer.
var newWindowRel = []string{"noopener", "noreferrer"}

// anchorAttrs returns an <a>'s attributes with newWindowRel added to rel
// when the link names a target. Links without a target are left as written.
func anchorAttrs(attrs []html.Attribute) []html.Attribute {
	target, rel := false, -1
	for i, a := range attrs {
		if a.Namespace != "" {
			continue
		}
		switch a.Key {
		case "target":
			target = true
		case "rel":
			rel = i
		}
	}
	if !target {
		return attrs
	}
	out := append([]html.Attribute(nil), attrs...)
	if rel < 0 {
		return append(out, html.Attribute{Key: "rel", Val: strings.Join(newWindowRel, " ")})
	}
	have := strings.Fields(strings.ToLower(out[rel].Val))
	for _, token := range newWindowRel {
		if !slices.Contains(have, token) {
			out[rel].Val = strings.TrimSpace(out[rel].Val + " " + token)
		}
	}
	return out
}

var bodyContext = &html.Node{Type: html.ElementNode, Data: "body", DataAtom: atom.Body}

// clean parses markup as a <body> fragment and serializes only what the
// allow-list keeps. Comments and foreign (SVG/MathML) content are dropped
// whole; other disallowed elements are unwrapped, keeping their children.
func clean(markup string) string {
	nodes, err := html.ParseFragment(strings.NewReader(markup), bodyContext)
	if err != nil {
		return ""
	}
	var b strings.Builder
	for _, n := range nodes {
		writeNode(&b, n)
	}
	return b.String()
}

func writeNode(b *strings.Builder, n *html.Node) {
	switch n.Type {
	case html.TextNode:
		b.WriteString(escapeText(n.Data))
		return
	case html.ElementNode:
	default:
		// Comments, doctypes and the like never survive.
		return
	}
	if n.Namespace != "" || dropWithContent[n.Data] {
		return
	}
	keep := allowedTags[n.Data]
	if keep {
		b.WriteByte('<')
		b.WriteString(n.Data)
		attrs := n.Attr
		if n.Data == "a" {
			attrs = anchorAttrs(attrs)
		}
		for _, a := range attrs {
			if a.Namespace != "" {
				continue
			}
			val, ok := attrValue(n.Data, a.Key, a.Val)
			if !ok {
				continue
			}
			b.WriteByte(' ')
			b.WriteString(a.Key)
			b.WriteString(`="`)
			b.WriteString(escapeAttr(val))
			b.WriteByte('"')
		}
		b.WriteByte('>')
		if voidTags[n.Data] {
			return
		}
	}
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		writeNode(b, c)
	}
	if keep {
		b.WriteString("</")
		b.WriteString(n.Data)
		b.WriteByte('>')
	}
}

var (
	textEscaper = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "\u00a0", "&nbsp;")
	attrEscaper = strings.NewReplacer("&", "&amp;", `"`, "&quot;", "<", "&lt;", ">", "&gt;", "\u00a0", "&nbsp;")
	// EscapeText is Python's html.escape(s, quote=True), used for plain text.
	plainEscaper = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#x27;")
)

func escapeText(s string) string { return textEscaper.Replace(s) }
func escapeAttr(s string) string { return attrEscaper.Replace(s) }

// EscapeText escapes plain text for HTML exactly like Python's
// html.escape: & < > " and ' are all replaced.
func EscapeText(s string) string { return plainEscaper.Replace(s) }

var (
	preStripNames = []string{"script", "style", "head", "title", "meta", "link"}
	conditionalRE = regexp.MustCompile(`(?is)<!--\[if.*?<!\[endif\]-->`)
)

// asciiLower lowercases ASCII letters only, so byte offsets are unchanged.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 32
		}
	}
	return string(b)
}

// stripBlocks removes <script|style|head|title|meta|link ...>…</same> blocks
// in one left-to-right pass, the way the Python regex
// (?is)<(script|…)[^>]*>.*?</\1> did, except that the name must be whole:
// <header>, <scripts> or <metadata> is another element, not a block to
// strip (the regex read <header> as <head> and removed everything up to a
// later </head>). A start with no matching close is left for the tree
// sanitizer. The scan is linear: the next '>' is tracked
// incrementally, and a name known to have no close after some point is
// never searched again.
func stripBlocks(s string) string {
	lower := asciiLower(s)
	noClose := map[string]int{}
	var out strings.Builder
	pos, emitted, gt := 0, 0, -1
	for pos < len(s) {
		lt := strings.IndexByte(lower[pos:], '<')
		if lt < 0 {
			break
		}
		start := pos + lt
		name := ""
		for _, n := range preStripNames {
			if wholeNameAt(lower, start+1, n) {
				name = n
				break
			}
		}
		if name == "" {
			pos = start + 1
			continue
		}
		nameEnd := start + 1 + len(name)
		if gt < nameEnd {
			i := strings.IndexByte(lower[nameEnd:], '>')
			if i < 0 {
				break // no tag can close any more
			}
			gt = nameEnd + i
		}
		openEnd := gt + 1
		if limit, known := noClose[name]; known && openEnd >= limit {
			pos = start + 1
			continue
		}
		closeAt := strings.Index(lower[openEnd:], "</"+name+">")
		if closeAt < 0 {
			noClose[name] = openEnd
			pos = start + 1
			continue
		}
		out.WriteString(s[emitted:start])
		pos = openEnd + closeAt + len(name) + 3
		emitted = pos
	}
	out.WriteString(s[emitted:])
	return out.String()
}

// wholeNameAt reports whether lower[at:] starts with the tag name n and the
// name ends there (a space, "/" or ">" follows, as the tokenizer reads it).
func wholeNameAt(lower string, at int, n string) bool {
	end := at + len(n)
	return strings.HasPrefix(lower[at:], n) && end < len(lower) && strings.IndexByte(" \t\n\r\f/>", lower[end]) >= 0
}

// PreStrip is the text pass Sanitize makes before parsing: the head,
// title, script, style, meta and link blocks are removed, then each Outlook
// conditional region (<!--[if ...]> through <![endif]-->, downlevel-revealed
// content included). Other readers of the body use it so they drop what the
// rendered email drops, in the same order.
func PreStrip(s string) string {
	return conditionalRE.ReplaceAllString(stripBlocks(s), "")
}

// Sanitize cleans untrusted HTML: the block pre-pass, the allow-list, then
// a cut to MaxPreviewRunes that is cleaned again so nothing is left
// half-open at the boundary.
func Sanitize(htmlText string) string {
	return sanitizeLimit(htmlText, MaxPreviewRunes)
}

func sanitizeLimit(htmlText string, maxRunes int) string {
	source := PreStrip(htmlText)
	out := clean(source)
	if utf8.RuneCountInString(out) > maxRunes {
		out = clean(truncateRunes(out, maxRunes))
	}
	return out
}

func truncateRunes(s string, n int) string {
	i := 0
	for pos := range s {
		if i == n {
			return s[:pos]
		}
		i++
	}
	return s
}
