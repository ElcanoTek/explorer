// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 ElcanoTek, Inc.

package archive

import (
	"net/url"
	"strconv"
	"strings"
	"time"
)

// maxSignedLifetime bounds the lifetime a presigned URL may claim (S3 and GCS
// cap theirs at 7 days); a longer one is not a signature we understand.
const maxSignedLifetime = 7 * 24 * time.Hour

// SignedURLExpiry reports when a presigned link stops working, as its own
// query string says, so a dead link is recognised without fetching it. It
// reads, for the link and for the target a click tracker wraps:
//
//   - S3 SigV4: X-Amz-Date + X-Amz-Expires (seconds);
//   - GCS V4: X-Goog-Date + X-Goog-Expires (seconds);
//   - GCS V2, S3 SigV2 and CloudFront canned policy: Expires (Unix seconds)
//     beside Signature and GoogleAccessId, AWSAccessKeyId or Key-Pair-Id;
//   - Azure SAS: se (ISO 8601) beside sig and sv.
//
// ok is false when the link carries no expiry it can read: an unsigned link,
// a signature scheme not listed, or a malformed value. Callers then know
// nothing about the link's lifetime.
func SignedURLExpiry(raw string) (expires time.Time, ok bool) {
	cleaned := cleanURL(strings.TrimSpace(raw))
	if target := unwrapURL(cleaned); target != cleaned {
		if t, ok := queryExpiry(target); ok {
			return t, true
		}
	}
	return queryExpiry(cleaned)
}

// queryExpiry reads one URL's signature expiry (SignedURLExpiry).
func queryExpiry(raw string) (time.Time, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.RawQuery == "" {
		return time.Time{}, false
	}
	// Parameter names are matched case-insensitively; a repeated name is
	// ambiguous, so it is not read.
	q := map[string]string{}
	repeated := map[string]bool{}
	values, _ := url.ParseQuery(u.RawQuery)
	for k, vs := range values {
		lk := strings.ToLower(k)
		if _, seen := q[lk]; seen || len(vs) != 1 {
			repeated[lk] = true
		}
		if len(vs) > 0 {
			q[lk] = vs[0]
		}
	}
	get := func(name string) (string, bool) {
		v, ok := q[name]
		return v, ok && !repeated[name]
	}
	has := func(name string) bool { _, ok := q[name]; return ok }

	for _, scheme := range []string{"x-amz", "x-goog"} {
		date, okDate := get(scheme + "-date")
		secs, okSecs := get(scheme + "-expires")
		if !okDate || !okSecs || (!has(scheme+"-signature") && !has(scheme+"-credential")) {
			continue
		}
		start, err := time.Parse("20060102T150405Z", date)
		if err != nil {
			return time.Time{}, false
		}
		n, err := strconv.ParseInt(secs, 10, 64)
		if err != nil || n <= 0 || time.Duration(n)*time.Second > maxSignedLifetime {
			return time.Time{}, false
		}
		return start.Add(time.Duration(n) * time.Second).UTC(), true
	}

	if epoch, ok := get("expires"); ok && has("signature") &&
		(has("googleaccessid") || has("awsaccesskeyid") || has("key-pair-id")) {
		n, err := strconv.ParseInt(epoch, 10, 64)
		// Unix seconds between 2001 and 5138; anything else is not a
		// timestamp (milliseconds, or a different meaning of Expires).
		if err != nil || n < 1_000_000_000 || n >= 100_000_000_000 {
			return time.Time{}, false
		}
		return time.Unix(n, 0).UTC(), true
	}

	if se, ok := get("se"); ok && has("sig") && has("sv") {
		for _, layout := range []string{time.RFC3339, "2006-01-02T15:04Z", "2006-01-02T15:04:05Z", "2006-01-02"} {
			if t, err := time.Parse(layout, se); err == nil {
				return t.UTC(), true
			}
		}
	}
	return time.Time{}, false
}
