// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 ElcanoTek, Inc.

package web

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"log/slog"
	"net/http"
	"strings"

	"github.com/ElcanoTek/explorer/internal/centralauth"
)

// Every request that changes state from a browser (starting or cancelling
// a search, signing out) is a POST that must pass two checks, in both
// authentication modes:
//
//   - sameOrigin: the browser says the form came from Explorer's own page
//     (Sec-Fetch-Site, then Origin). Browsers send at least one of them on
//     every POST; a client that sends neither still needs the token.
//   - the CSRF token: a value only Explorer's own pages carry, bound to the
//     sign-in (central mode) or to this browser's UI session (Elcano mode,
//     which has no server-side session).
//
// SameSite=Lax cookies alone are not enough: they still flow on a sibling
// subdomain's POST (same site), and on a cross-site top-level GET, which is
// why nothing that starts work is a GET.

// csrfMessage separates Elcano-mode CSRF tokens from every other use of
// EXPLORER_SESSION_SECRET.
const csrfMessage = "explorer-csrf-v1\x00"

// csrfToken is the token Explorer's forms carry for this browser. In Elcano
// mode it creates the browser's UI session id when there is none yet, so
// the page that shows a form also sets the cookie the token is bound to.
func (s *Server) csrfToken(r *http.Request) string {
	if p, ok := s.auth.(*centralProvider); ok {
		return p.csrfToken(r)
	}
	return s.sessions.csrfToken(s.ownerID(r))
}

// validCSRF reports whether submitted is this browser's token. It never
// creates a session: a POST from a browser without one fails.
func (s *Server) validCSRF(r *http.Request, submitted string) bool {
	if p, ok := s.auth.(*centralProvider); ok {
		return centralauth.VerifyCSRF(p.sessionToken(r), submitted)
	}
	owner := sessionFrom(r).data.SearchOwnerID
	if owner == "" || submitted == "" {
		return false
	}
	return hmac.Equal([]byte(s.sessions.csrfToken(owner)), []byte(submitted))
}

func (c sessionCodec) csrfToken(owner string) string {
	mac := hmac.New(sha256.New, c.key)
	mac.Write([]byte(csrfMessage + owner))
	return hex.EncodeToString(mac.Sum(nil))
}

// sameOrigin reports whether the browser says this request came from a
// page on Explorer's own origin: the request's own scheme and host, or
// EXPLORER_PUBLIC_URL's. Sec-Fetch-Site must be same-origin when sent
// ("same-site" is a sibling subdomain, "none" a typed URL, neither of which
// posts Explorer's forms), and Origin must match when sent.
func (s *Server) sameOrigin(r *http.Request) bool {
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" {
		return false
	}
	origin := strings.ToLower(r.Header.Get("Origin"))
	if origin == "" {
		return true
	}
	if origin == strings.ToLower(requestOrigin(r)) {
		return true
	}
	public := strings.ToLower(strings.TrimRight(strings.TrimSpace(s.settings.PublicURL), "/"))
	return public != "" && origin == public
}

// formPostAllowed runs both checks for a state-changing POST and answers
// 403 when either fails. route is the handler's fixed name for the log;
// nothing from the request is logged.
func (s *Server) formPostAllowed(w http.ResponseWriter, r *http.Request, route, submitted string) bool {
	if s.sameOrigin(r) && s.validCSRF(r, submitted) {
		return true
	}
	slog.Warn("request refused", "check", "csrf", "route", route)
	w.Header().Set("Cache-Control", "no-store")
	s.render(w, r, http.StatusForbidden, "auth_error", messagePage{
		Heading:     "Request refused",
		Message:     "This form expired or did not come from Explorer. Reload Explorer and try again.",
		ActionURL:   "/",
		ActionLabel: "Back to Inbox",
	})
	return false
}
