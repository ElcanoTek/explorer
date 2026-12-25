// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 ElcanoTek, Inc.

package archive

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ElcanoTek/explorer/internal/config"
)

type taggedStore struct {
	*fakeStore
	tag    string
	before func(context.Context, string) error
}

func (s *taggedStore) List(ctx context.Context, prefix, token string, n int32) (ListPage, error) {
	p, err := s.fakeStore.List(ctx, prefix, token, n)
	for i := range p.Objects {
		p.Objects[i].ETag = s.tag
	}
	return p, err
}
func (s *taggedStore) Get(ctx context.Context, key string, n int64) ([]byte, error) {
	if s.before != nil {
		if err := s.before(ctx, key); err != nil {
			return nil, err
		}
	}
	return s.fakeStore.Get(ctx, key, n)
}
func scanFixture(n int) *taggedStore {
	objects := map[string][]byte{}
	mail := buildMail(mailSpec{from: "a@vendor.example", auth: passAuth})
	for i := range n {
		objects[fmt.Sprintf("%s%04d", agentDay, i)] = mail
	}
	return &taggedStore{fakeStore: newFake(objects), tag: "v1"}
}

func TestHeaderFIFO(t *testing.T) {
	c := newHeaderCache(2)
	a, b, d := headerKey{"a", "1"}, headerKey{"b", "1"}, headerKey{"d", "1"}
	h := agentHeaders{subject: "x", authenticated: true}
	c.put(a, h)
	c.put(b, h)
	c.put(a, h)
	c.put(d, h)
	if _, ok := c.get(a); ok {
		t.Fatal("oldest survived")
	}
	for _, k := range []headerKey{b, d} {
		if got, ok := c.get(k); !ok || got != h {
			t.Fatal(k, got)
		}
	}
	if c.bytes != 6 {
		t.Fatal(c.bytes)
	}
	// Exercise the byte limit with spare slots in the ring.
	c = newHeaderCache(10)
	c.maxBytes = 6
	c.put(a, h)
	c.put(b, h)
	c.put(d, agentHeaders{subject: "12345"})
	if len(c.entries) != 2 {
		t.Fatal("oversized entry displaced live entries")
	}
	c.put(d, agentHeaders{subject: "12"})
	if _, ok := c.get(d); !ok || c.bytes != 4 || len(c.entries) != 1 {
		t.Fatal("byte limit ignored")
	}
}

func TestAgentCachedAuth(t *testing.T) {
	for _, mode := range []string{"required", "off"} {
		t.Run(mode, func(t *testing.T) {
			s := scanFixture(1)
			s.objects[agentDay+"bad"] = fakeObj{buildMail(mailSpec{from: "a@vendor.example"}), received}
			in := New(s, agentSettings(t, map[string]string{"EMAIL_SENDER_AUTH": mode}))
			from, to := oneAgentDay()
			for _, search := range []func() ([]AgentMatch, AgentStats, error){
				func() ([]AgentMatch, AgentStats, error) {
					return in.AgentSearch(t.Context(), AgentQuery{From: from, To: to, MaxResults: 5, IncludeBodyPreview: true})
				},
				func() ([]AgentMatch, AgentStats, error) {
					return in.AgentFuzzy(t.Context(), AgentFuzzyQuery{From: from, To: to, MaxResults: 5, Subject: true, Body: true, Keywords: []string{"report"}})
				},
			} {
				in.cache = newHeaderCache(10)
				start := s.gets - s.fullGets
				cold, cs, err := search()
				if err != nil || s.gets-s.fullGets != start+2 {
					t.Fatal(cs, err)
				}
				warm, ws, err := search()
				if err != nil || !reflect.DeepEqual(cold, warm) || cs != ws || s.gets-s.fullGets != start+2 {
					t.Fatal(cold, warm, cs, ws, err)
				}
				if len(warm) == 0 || !warm[0].SenderAuthenticated || ws.FullFetches != len(warm) {
					t.Fatal(warm, ws)
				}
				if mode == "required" && (len(warm) != 1 || ws.UnauthenticatedSkipped != 1) {
					t.Fatal(warm, ws)
				}
				if mode == "off" && (len(warm) != 2 || warm[1].SenderAuthenticated) {
					t.Fatal(warm)
				}
			}
		})
	}
}

func TestHeaderVersionAndMissingTag(t *testing.T) {
	s := scanFixture(1)
	in := New(s, agentSettings(t, nil))
	obj := Object{Key: agentDay + "0000", ETag: "v1"}
	for i, tag := range []string{"v1", "v1", "v2", "", ""} {
		if i == 2 {
			s.objects[obj.Key] = fakeObj{buildMail(mailSpec{from: "a@vendor.example"}), received}
		}
		obj.ETag = tag
		h, ok, err := in.readAgentHeaders(t.Context(), obj)
		if err != nil || !ok || h.authenticated != (i < 2) {
			t.Fatal(i, h, err)
		}
	}
	if s.gets != 4 {
		t.Fatal(s.gets)
	}
}

func TestAgentConditionalReads(t *testing.T) {
	var reads atomic.Int32
	store := s3Against(t, quickTuning, 4096, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Has("list-type") {
			fmt.Fprintf(w, "<ListBucketResult><Contents><Key>%sa</Key><ETag>&quot;v1&quot;</ETag></Contents></ListBucketResult>", agentDay)
			return
		}
		reads.Add(1)
		if r.Header.Get("If-Match") != `"v1"` {
			t.Error("missing version precondition")
		}
		if r.Header.Get("Range") == "" {
			w.WriteHeader(http.StatusPreconditionFailed)
			return
		}
		w.Write(buildMail(mailSpec{from: "a@vendor.example", auth: passAuth}))
	})
	in := New(store, agentSettings(t, nil))
	from, to := oneAgentDay()
	q := AgentQuery{From: from, To: to, MaxResults: 1}
	if got, _, err := in.AgentSearch(t.Context(), q); err != nil || len(got) != 1 {
		t.Fatal(got, err)
	}
	q.IncludeBodyPreview = true
	if _, _, err := in.AgentSearch(t.Context(), q); err == nil || reads.Load() != 2 {
		t.Fatal("replacement body accepted or header refetched", err, reads.Load())
	}
}

func TestAgentSlidingOrderAndStop(t *testing.T) {
	s := scanFixture(120)
	s.pageSize = 100
	s.objects["emails/2026/05/31/old"] = fakeObj{nil, received}
	release := make(chan struct{})
	s.before = func(ctx context.Context, k string) error {
		switch k {
		case agentDay + "0000":
			select {
			case <-release:
			case <-ctx.Done():
				return ctx.Err()
			}
		case fmt.Sprintf("%s%04d", agentDay, agentWorkers):
			close(release)
		}
		return nil
	}
	s.setModified(agentDay+"0119", received.Add(time.Hour))
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	_, to := oneAgentDay()
	got, stats, err := New(s, agentSettings(t, nil)).AgentSearch(ctx, AgentQuery{From: day.AddDate(0, 0, -1), To: to, MaxResults: 2})
	if err != nil || stats.Prefixes != 1 || s.gets != 120 || !reflect.DeepEqual(keys(got), []string{agentDay + "0119", agentDay + "0000"}) {
		t.Fatal(keys(got), stats, err)
	}
}

func TestAgentWorkersJoin(t *testing.T) {
	for _, fail := range []bool{false, true} {
		s := scanFixture(150)
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		var started, active atomic.Int32
		boom := errors.New("read failed")
		s.before = func(ctx context.Context, _ string) error {
			active.Add(1)
			defer active.Add(-1)
			if started.Add(1) == agentWorkers {
				if fail {
					return boom
				}
				cancel()
			}
			<-ctx.Done()
			return ctx.Err()
		}
		from, to := oneAgentDay()
		_, _, err := New(s, agentSettings(t, nil)).AgentFuzzy(ctx, AgentFuzzyQuery{From: from, To: to, MaxResults: 1, Keywords: []string{"report"}, Subject: true})
		cancel()
		want := context.Canceled
		if fail {
			want = boom
		}
		if !errors.Is(err, want) || active.Load() != 0 || started.Load() != agentWorkers {
			t.Fatal(err, active.Load(), started.Load())
		}
	}
}

func TestAgentConcurrentScans(t *testing.T) {
	s := scanFixture(100)
	in := New(s, agentSettings(t, nil))
	in.cache = newHeaderCache(32)
	from, to := oneAgentDay()
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Go(func() {
			var got []AgentMatch
			var err error
			if i%2 == 0 {
				got, _, err = in.AgentSearch(t.Context(), AgentQuery{From: from, To: to, MaxResults: 1})
			} else {
				got, _, err = in.AgentFuzzy(t.Context(), AgentFuzzyQuery{From: from, To: to, MaxResults: 1, Subject: true, Keywords: []string{"report"}})
			}
			if err != nil || len(got) != 1 || got[0].S3Key != agentDay+"0000" || !got[0].SenderAuthenticated {
				t.Error(got, err)
			}
		})
	}
	wg.Wait()
}

func BenchmarkRepeatedAgentScan(b *testing.B) {
	for _, tag := range []string{"", "v1"} {
		name := "uncached"
		if tag != "" {
			name = "warm"
		}
		b.Run(name, func(b *testing.B) {
			s := scanFixture(200)
			s.tag = tag
			s.before = func(context.Context, string) error { time.Sleep(time.Millisecond); return nil }
			settings, err := config.FromEnv(map[string]string{"EMAIL_S3_BUCKET": "test"})
			if err != nil {
				b.Fatal(err)
			}
			in := New(s, settings)
			from, to := oneAgentDay()
			scan := func() {
				got, _, err := in.AgentSearch(b.Context(), AgentQuery{From: from, To: to, MaxResults: 10})
				if err != nil || len(got) != 10 {
					b.Fatal(err)
				}
			}
			scan()
			start := s.gets
			for b.Loop() {
				scan()
			}
			b.ReportMetric(float64(s.gets-start)/float64(b.N), "GETs/op")
		})
	}
}
