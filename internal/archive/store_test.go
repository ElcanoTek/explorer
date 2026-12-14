// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 ElcanoTek, Inc.

package archive

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ElcanoTek/explorer/internal/config"
)

// s3Against returns the real S3 store pointed at an HTTP handler standing in
// for S3, so the SDK's timeouts, retries and size checks run for real with
// no network and no bucket.
func s3Against(t *testing.T, tune s3Tuning, maxMessage int, h http.HandlerFunc) Store {
	t.Helper()
	ts := httptest.NewServer(h)
	t.Cleanup(ts.Close)
	t.Setenv("AWS_ENDPOINT_URL_S3", ts.URL)
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
	t.Setenv("AWS_CONFIG_FILE", "/nonexistent")
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", "/nonexistent")
	st, err := newS3Store(context.Background(), config.Settings{
		Bucket: "bucket", AWSRegion: "us-east-2", S3ForcePathStyle: true, MaxMessageBytes: maxMessage,
		AWSAccessKeyID: "AKIAEXAMPLE", AWSSecretAccessKey: "secret",
	}, tune)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

var quickTuning = s3Tuning{
	connect: time.Second, responseHeader: 2 * time.Second, call: 5 * time.Second, object: 5 * time.Second,
	maxAttempts: 3, maxBackoff: 10 * time.Millisecond,
}

// An object over EMAIL_MAX_MESSAGE_BYTES is refused from the size S3
// reports: the handler never gets to send its body.
func TestOversizedObjectIsRefusedBeforeItsBodyIsRead(t *testing.T) {
	released := make(chan struct{})
	st := s3Against(t, quickTuning, 1024, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(1<<30))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("From: a@example.com\r\n"))
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		<-r.Context().Done() // a gigabyte that is never sent
		close(released)
	})
	start := time.Now()
	_, err := st.Get(context.Background(), "emails/huge", 0)
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("got %v, want ErrTooLarge", err)
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("refusal took %s: the body was waited for", took)
	}
	select {
	case <-released:
	case <-time.After(3 * time.Second):
		t.Fatal("the connection was kept open after the refusal")
	}
}

func TestObjectAtTheLimitIsReadAndRangedReadsAreNotLimitedByIt(t *testing.T) {
	body := strings.Repeat("x", 1024)
	st := s3Against(t, quickTuning, 1024, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Range") != "" {
			w.Header().Set("Content-Range", "bytes 0-9/4096")
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write([]byte(body[:10]))
			return
		}
		_, _ = w.Write([]byte(body))
	})
	if data, err := st.Get(context.Background(), "emails/ok", 0); err != nil || len(data) != 1024 {
		t.Fatalf("at the limit: %d bytes, %v", len(data), err)
	}
	if data, err := st.Get(context.Background(), "emails/ok", 10); err != nil || len(data) != 10 {
		t.Fatalf("ranged read: %d bytes, %v", len(data), err)
	}
}

// A response with no usable length is still cut off at the limit.
func TestUnsizedOversizedObjectIsCutOff(t *testing.T) {
	st := s3Against(t, quickTuning, 1024, func(w http.ResponseWriter, _ *http.Request) {
		f := w.(http.Flusher)
		for i := 0; i < 8; i++ { // chunked: no Content-Length
			_, _ = w.Write([]byte(strings.Repeat("x", 512)))
			f.Flush()
		}
	})
	if _, err := st.Get(context.Background(), "emails/chunked", 0); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("got %v, want ErrTooLarge", err)
	}
}

func TestFailingS3IsRetriedABoundedNumberOfTimes(t *testing.T) {
	var calls atomic.Int32
	st := s3Against(t, quickTuning, 0, func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/xml")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`<?xml version="1.0"?><Error><Code>InternalError</Code><Message>try later</Message></Error>`))
	})
	if _, err := st.Get(context.Background(), "emails/x", 100); err == nil {
		t.Fatal("no error from a failing S3")
	}
	if n := calls.Load(); n != int32(quickTuning.maxAttempts) {
		t.Fatalf("GET attempts = %d, want %d", n, quickTuning.maxAttempts)
	}
	calls.Store(0)
	if _, err := st.List(context.Background(), "emails/", "", 10); err == nil {
		t.Fatal("no error from a failing S3")
	}
	if n := calls.Load(); n != int32(quickTuning.maxAttempts) {
		t.Fatalf("LIST attempts = %d, want %d", n, quickTuning.maxAttempts)
	}
}

// An S3 that accepts the request and never answers ends in an error after
// the response-header timeout, once per attempt.
func TestSilentS3TimesOut(t *testing.T) {
	var calls atomic.Int32
	tune := quickTuning
	tune.responseHeader, tune.maxAttempts = 50*time.Millisecond, 2
	st := s3Against(t, tune, 0, func(_ http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		<-r.Context().Done()
	})
	start := time.Now()
	_, err := st.List(context.Background(), "emails/", "", 10)
	if err == nil {
		t.Fatal("no error from a silent S3")
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		t.Fatalf("an S3 timeout must not look like the caller's own deadline: %v", err)
	}
	if took := time.Since(start); took > 3*time.Second {
		t.Fatalf("took %s", took)
	}
	if n := calls.Load(); n != 2 {
		t.Fatalf("attempts = %d, want 2", n)
	}
}

// A body that stalls is cut off by the per-call bound, reported as
// ErrS3Timeout; the caller's own cancellation stays a cancellation.
func TestStalledBodyHitsTheCallBound(t *testing.T) {
	tune := quickTuning
	tune.object = 100 * time.Millisecond
	st := s3Against(t, tune, 0, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "1000")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("partial"))
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	})
	if _, err := st.Get(context.Background(), "emails/stalled", 0); !errors.Is(err, ErrS3Timeout) {
		t.Fatalf("got %v, want ErrS3Timeout", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(30*time.Millisecond, cancel)
	if _, err := st.Get(ctx, "emails/stalled", 0); !errors.Is(err, context.Canceled) || errors.Is(err, ErrS3Timeout) {
		t.Fatalf("cancelled read: %v", err)
	}
}

func TestAttachmentOverTheLimitIsRefused(t *testing.T) {
	fake := newFake(map[string][]byte{"emails/2026/06/01/m": []byte("From: a@example.com\r\nSubject: s\r\nMIME-Version: 1.0\r\n" +
		"Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nBody\r\n" +
		"--b\r\nContent-Type: text/csv\r\nContent-Disposition: attachment; filename=\"small.csv\"\r\n\r\na,b\r\n" +
		"--b\r\nContent-Type: application/octet-stream\r\nContent-Transfer-Encoding: base64\r\n" +
		"Content-Disposition: attachment; filename=\"big.bin\"\r\n\r\n" + strings.Repeat("QUFB", 20) + "\r\n--b--\r\n")})
	in := New(fake, config.Settings{Prefix: "emails/", DatePrefixFormat: "emails/%Y/%m/%d/", MaxAttachmentBytes: 32})
	if _, err := in.Attachment(context.Background(), "emails/2026/06/01/m", "big.bin"); !errors.Is(err, ErrAttachmentTooLarge) {
		t.Fatalf("60-byte attachment with a 32-byte limit: %v", err)
	}
	if att, err := in.Attachment(context.Background(), "emails/2026/06/01/m", "small.csv"); err != nil || string(att.Data) != "a,b" {
		t.Fatalf("small attachment: %v", err)
	}
}
