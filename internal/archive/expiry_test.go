// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 ElcanoTek, Inc.

package archive

import (
	"net/url"
	"testing"
	"time"
)

func TestSignedURLExpiryReadsEachSigningScheme(t *testing.T) {
	gcsV2 := "https://storage.googleapis.com/bucket.example/r/Full_Data_Report.csv.gz?GoogleAccessId=svc%40proj.iam.example" +
		"&Expires=1780000000&Signature=abc%2Fdef%3D"
	cases := []struct {
		name string
		url  string
		want time.Time
		ok   bool
	}{
		{"GCS V2 (Expires epoch)", gcsV2, time.Unix(1780000000, 0).UTC(), true},
		{"S3 SigV2 (Expires epoch)", "https://bucket.s3.example/r.csv?AWSAccessKeyId=AKIA&Expires=1780000000&Signature=x",
			time.Unix(1780000000, 0).UTC(), true},
		{"CloudFront canned policy", "https://d111.cloudfront.example/r.csv?Expires=1780000000&Signature=x&Key-Pair-Id=K2",
			time.Unix(1780000000, 0).UTC(), true},
		{"S3 SigV4", "https://bucket.s3.example/r.csv?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=a%2F20261101%2Fus-east-1%2Fs3%2Faws4_request" +
			"&X-Amz-Date=20261101T120000Z&X-Amz-Expires=86400&X-Amz-SignedHeaders=host&X-Amz-Signature=ff",
			time.Date(2026, 11, 2, 12, 0, 0, 0, time.UTC), true},
		{"S3 SigV4, lower-case names", "https://bucket.s3.example/r.csv?x-amz-date=20261101T120000Z&x-amz-expires=3600&x-amz-signature=ff",
			time.Date(2026, 11, 1, 13, 0, 0, 0, time.UTC), true},
		{"GCS V4", "https://storage.googleapis.com/b/r.csv?X-Goog-Algorithm=GOOG4-RSA-SHA256&X-Goog-Credential=x" +
			"&X-Goog-Date=20261101T000000Z&X-Goog-Expires=604800&X-Goog-SignedHeaders=host&X-Goog-Signature=ab",
			time.Date(2026, 11, 8, 0, 0, 0, 0, time.UTC), true},
		{"Azure SAS", "https://acct.blob.core.windows.net/c/r.csv?sv=2022-11-02&se=2026-11-03T08%3A00%3A00Z&sr=b&sp=r&sig=abc",
			time.Date(2026, 11, 3, 8, 0, 0, 0, time.UTC), true},
		{"tracker wrapping a signed URL", "https://x.r.us-east-1.awstrack.me/L0/" + url.QueryEscape(gcsV2) + "/1/abc",
			time.Unix(1780000000, 0).UTC(), true},

		{"unsigned link", "https://reports.vendor.example/export?format=csv", time.Time{}, false},
		{"Expires without a signature", "https://reports.vendor.example/r.csv?Expires=1780000000", time.Time{}, false},
		{"Expires in milliseconds", "https://storage.googleapis.com/b/r.csv?GoogleAccessId=a&Expires=1780000000000&Signature=s", time.Time{}, false},
		{"Expires not a number", "https://storage.googleapis.com/b/r.csv?GoogleAccessId=a&Expires=never&Signature=s", time.Time{}, false},
		{"SigV4 malformed date", "https://b.s3.example/r.csv?X-Amz-Date=yesterday&X-Amz-Expires=60&X-Amz-Signature=s", time.Time{}, false},
		{"SigV4 lifetime over 7 days", "https://b.s3.example/r.csv?X-Amz-Date=20261101T120000Z&X-Amz-Expires=9999999&X-Amz-Signature=s", time.Time{}, false},
		{"SigV4 without a signature", "https://b.s3.example/r.csv?X-Amz-Date=20261101T120000Z&X-Amz-Expires=60", time.Time{}, false},
		{"repeated Expires", "https://storage.googleapis.com/b/r.csv?GoogleAccessId=a&Expires=1780000000&Expires=1790000000&Signature=s", time.Time{}, false},
		{"not a URL", "%%%", time.Time{}, false},
	}
	for _, c := range cases {
		got, ok := SignedURLExpiry(c.url)
		if ok != c.ok || !got.Equal(c.want) {
			t.Errorf("%s: got %v %v, want %v %v", c.name, got, ok, c.want, c.ok)
		}
	}
}
