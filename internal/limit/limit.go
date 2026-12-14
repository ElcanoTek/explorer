// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 ElcanoTek, Inc.

// Package limit bounds how many archive searches run at once: in total, and
// for any one caller (a signed-in person, a browser session or an API
// token). A search over the limit is refused at once rather than queued, so
// excess requests cost no goroutine and no S3 call.
package limit

import (
	"errors"
	"sync"
)

var (
	// ErrCallerBusy: this caller already runs as many searches as allowed.
	ErrCallerBusy = errors.New("too many searches running for this caller")
	// ErrServerBusy: the whole service is at its search limit.
	ErrServerBusy = errors.New("too many searches running on this server")
)

// Searches is the shared counter. The zero value refuses everything; build
// one with New. Safe for concurrent use.
type Searches struct {
	mu       sync.Mutex
	global   int
	active   int
	byCaller map[string]int
}

// New allows global searches at once.
func New(global int) *Searches {
	return &Searches{global: global, byCaller: map[string]int{}}
}

// Acquire reserves a slot for caller, who may hold perCaller of them, or
// reports which limit is full. The returned release must be called when the
// search has stopped (calling it again is harmless).
func (s *Searches) Acquire(caller string, perCaller int) (release func(), err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.byCaller[caller] >= perCaller {
		return nil, ErrCallerBusy
	}
	if s.active >= s.global {
		return nil, ErrServerBusy
	}
	s.active++
	s.byCaller[caller]++
	var once sync.Once
	return func() {
		once.Do(func() {
			s.mu.Lock()
			defer s.mu.Unlock()
			s.active--
			if s.byCaller[caller]--; s.byCaller[caller] <= 0 {
				delete(s.byCaller, caller)
			}
		})
	}, nil
}

// Active is the number of searches holding a slot.
func (s *Searches) Active() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.active
}
