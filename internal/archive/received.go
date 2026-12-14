// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 ElcanoTek, Inc.

package archive

import (
	"net/mail"
	"strings"
	"time"
)

// dateHeaderSlack is how far a message's Date header may sit from its day
// partition and still be believed: one day either side. That covers a
// partition named in another time zone, mail queued overnight before
// delivery and ordinary clock error, and nothing more.
const dateHeaderSlack = 24 * time.Hour

// receivedAt is the time a UI result row (ViewPage, Search, SearchFuzzy)
// shows and sorts by. day is the day partition the object was listed under
// (scanPrefix.day), zero when the key gives no day.
//
// Under a day partition S3 LastModified is never used: a migration, a
// restore or a copy rewrites it, so it would present the copy time as the
// time the mail arrived. Instead:
//
//  1. The message's Date header, when it parses (RFC 5322, net/mail) and
//     falls within dateHeaderSlack of the partition day. The sender writes
//     that header, so it is only trusted while the partition (written by
//     the receiving side) agrees with it. The result is a full timestamp.
//  2. Otherwise the partition day itself, as a bare date (2024-03-10): the
//     day is known and the time is not, and no time is made up.
//
// Where the key gives no day (a flat archive, the root-prefix fallback, a
// format that does not name one calendar day: see rangePrefixes),
// LastModified is all there is, and it is also what placed the object in
// the requested window, so the row shows it.
//
// A bare date sorts before every timestamp of the same day, so rows without
// a believable Date header list last within their day.
func receivedAt(obj Object, day time.Time, dateHeader string) string {
	if day.IsZero() {
		return isoformat(obj.LastModified)
	}
	if t, err := mail.ParseDate(strings.TrimSpace(dateHeader)); err == nil {
		t = t.UTC()
		if !t.Before(day.Add(-dateHeaderSlack)) && t.Before(day.Add(24*time.Hour+dateHeaderSlack)) {
			return isoformat(t)
		}
	}
	return day.Format("2006-01-02")
}
