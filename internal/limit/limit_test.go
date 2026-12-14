// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 ElcanoTek, Inc.

package limit

import (
	"errors"
	"sync"
	"testing"
)

func TestPerCallerAndGlobalLimits(t *testing.T) {
	s := New(3)
	a1, err := s.Acquire("a", 2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Acquire("a", 2); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Acquire("a", 2); !errors.Is(err, ErrCallerBusy) {
		t.Fatalf("third search for one caller: %v", err)
	}
	if _, err := s.Acquire("b", 2); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Acquire("c", 2); !errors.Is(err, ErrServerBusy) {
		t.Fatalf("fourth search overall: %v", err)
	}
	if s.Active() != 3 {
		t.Fatalf("active = %d", s.Active())
	}
	a1()
	a1() // a second release must not free another slot
	if s.Active() != 2 {
		t.Fatalf("active after release = %d", s.Active())
	}
	if _, err := s.Acquire("c", 2); err != nil {
		t.Fatalf("after a release: %v", err)
	}
}

func TestConcurrentAcquireNeverExceedsTheLimit(t *testing.T) {
	s := New(5)
	var wg sync.WaitGroup
	var mu sync.Mutex
	granted := 0
	for i := 0; i < 200; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := s.Acquire("x", 5); err == nil {
				mu.Lock()
				granted++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if granted != 5 || s.Active() != 5 {
		t.Fatalf("granted %d, active %d", granted, s.Active())
	}
}
