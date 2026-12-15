// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 ElcanoTek, Inc.

package web

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/ElcanoTek/explorer/internal/archive"
	"github.com/ElcanoTek/explorer/internal/limit"
)

// Long searches run in the background so a page can poll them, show an
// elapsed counter and offer Cancel. Jobs and view cursors live in memory
// only, scoped to the browser that started them and dropped after 15 idle
// minutes, or sooner when the store is full (maxRetainedJobs,
// maxRetainedCursors).
const (
	searchJobTTL  = 15 * time.Minute
	viewCursorTTL = 15 * time.Minute
	// maxRetainedJobs and maxRetainedCursors bound the store whatever the
	// traffic: past them the oldest finished job or the oldest cursor goes.
	maxRetainedJobs    = 256
	maxRetainedCursors = 2048
)

type jobStatus string

const (
	jobRunning    jobStatus = "running"
	jobCancelling jobStatus = "cancelling"
	jobCancelled  jobStatus = "cancelled"
	jobDone       jobStatus = "done"
	jobError      jobStatus = "error"
)

// searchJob is a snapshot; the live copy is only touched under jobStore.mu.
type searchJob struct {
	Signature    string
	OwnerID      string
	Status       jobStatus
	CancelReason string
	Rows         []archive.Row
	Scanned      int
	Err          string
	StartedAt    time.Time
	CompletedAt  time.Time
	expiresAt    time.Time
	cancel       context.CancelCauseFunc
}

type viewCursor struct {
	state     *archive.CursorState
	signature string
	ownerID   string
	expiresAt time.Time
}

// errUserCancel and errTimeout are the causes a job context is cancelled
// with, which become the "user" / "timeout" reasons the page explains.
var (
	errUserCancel = errors.New("search cancelled by user")
	errTimeout    = errors.New("search timed out")
)

type jobStore struct {
	mu      sync.Mutex
	jobs    map[string]*searchJob
	cursors map[string]*viewCursor
	now     func() time.Time
	// searches bounds how many jobs run at once (shared with the API);
	// perUser is one person's share of it.
	searches *limit.Searches
	perUser  int
}

func newJobStore(now func() time.Time, searches *limit.Searches, perUser int) *jobStore {
	return &jobStore{jobs: map[string]*searchJob{}, cursors: map[string]*viewCursor{}, now: now,
		searches: searches, perUser: perUser}
}

func newID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (s *jobStore) prune() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked(s.now())
}

func (s *jobStore) pruneLocked(now time.Time) {
	for id, j := range s.jobs {
		if !j.expiresAt.After(now) {
			if j.cancel != nil {
				j.cancel(errUserCancel)
			}
			delete(s.jobs, id)
		}
	}
	for id, c := range s.cursors {
		if !c.expiresAt.After(now) {
			delete(s.cursors, id)
		}
	}
}

// makeRoomForJobLocked keeps the store under maxRetainedJobs before a job
// is added: expired entries go first, then finished jobs, oldest first. A
// running job is never evicted (the concurrency limit already bounds those,
// far below the cap); its results are what someone is waiting for.
func (s *jobStore) makeRoomForJobLocked(now time.Time) {
	if len(s.jobs) < maxRetainedJobs {
		return
	}
	s.pruneLocked(now)
	for len(s.jobs) >= maxRetainedJobs {
		oldest := ""
		for id, j := range s.jobs {
			if j.Status == jobRunning || j.Status == jobCancelling {
				continue
			}
			if oldest == "" || j.CompletedAt.Before(s.jobs[oldest].CompletedAt) {
				oldest = id
			}
		}
		if oldest == "" {
			return
		}
		delete(s.jobs, oldest)
	}
}

// makeRoomForCursorLocked keeps the store under maxRetainedCursors before a
// cursor is added: expired cursors go first, then the oldest. A page whose
// cursor went starts again from the first page and says so.
func (s *jobStore) makeRoomForCursorLocked(now time.Time) {
	if len(s.cursors) < maxRetainedCursors {
		return
	}
	s.pruneLocked(now)
	for len(s.cursors) >= maxRetainedCursors {
		oldest := ""
		for id, c := range s.cursors {
			if oldest == "" || c.expiresAt.Before(s.cursors[oldest].expiresAt) {
				oldest = id
			}
		}
		delete(s.cursors, oldest)
	}
}

// start registers a job and runs fn in the background with a context that
// ends on Cancel or after maxRuntime. owner is the browser session the job
// belongs to; caller is who it counts against (the signed-in person, so
// opening a second browser does not double their share).
//
// The same search already running for owner is not started twice: its id
// comes back instead. A search over the caller's or the service's limit is
// refused with limit.ErrCallerBusy / limit.ErrServerBusy before any
// goroutine or S3 call exists; nothing is queued.
func (s *jobStore) start(signature, owner, caller string, maxRuntime time.Duration,
	fn func(ctx context.Context) ([]archive.Row, int, error),
) (string, error) {
	now := s.now()
	s.mu.Lock()
	for id, j := range s.jobs {
		if j.Status == jobRunning && j.OwnerID == owner && j.Signature == signature && j.expiresAt.After(now) {
			j.expiresAt = now.Add(searchJobTTL)
			s.mu.Unlock()
			return id, nil
		}
	}
	release, err := s.searches.Acquire(caller, s.perUser)
	if err != nil {
		s.mu.Unlock()
		return "", err
	}
	s.makeRoomForJobLocked(now)
	id := newID()
	ctx, cancel := context.WithCancelCause(context.Background())
	ctx, stopTimer := context.WithTimeoutCause(ctx, maxRuntime, errTimeout)
	s.jobs[id] = &searchJob{
		Signature: signature, OwnerID: owner, Status: jobRunning,
		StartedAt: now, expiresAt: now.Add(searchJobTTL), cancel: cancel,
	}
	s.mu.Unlock()
	go func() {
		// The slot is held until the scan has really stopped, so a cancelled
		// job that is still winding down keeps counting.
		defer release()
		defer stopTimer()
		defer cancel(nil)
		rows, scanned, err := fn(ctx)
		s.mu.Lock()
		defer s.mu.Unlock()
		j, ok := s.jobs[id]
		if !ok {
			return
		}
		j.CompletedAt = s.now()
		j.expiresAt = j.CompletedAt.Add(searchJobTTL)
		cause := context.Cause(ctx)
		switch {
		case ctx.Err() != nil && (err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) ||
			errors.Is(err, errUserCancel) || errors.Is(err, errTimeout)):
			j.Status = jobCancelled
			j.Rows, j.Scanned = nil, 0
			if errors.Is(cause, errTimeout) {
				j.CancelReason = "timeout"
			} else if j.CancelReason == "" {
				j.CancelReason = "user"
			}
		case err != nil:
			j.Status, j.Err = jobError, userError(err)
		default:
			j.Status, j.Rows, j.Scanned = jobDone, rows, scanned
		}
		j.cancel = nil
	}()
	return id, nil
}

// load returns a snapshot of the job when it exists, is live, matches the
// search signature and belongs to owner.
func (s *jobStore) load(id, signature, owner string) *searchJob {
	if id == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	j, ok := s.jobs[id]
	if !ok {
		return nil
	}
	if !j.expiresAt.After(s.now()) {
		delete(s.jobs, id)
		return nil
	}
	if j.Signature != signature || j.OwnerID != owner {
		return nil
	}
	j.expiresAt = s.now().Add(searchJobTTL)
	snap := *j
	snap.cancel = nil
	return &snap
}

// requestCancel asks a running job to stop.
func (s *jobStore) requestCancel(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	j, ok := s.jobs[id]
	if !ok || (j.Status != jobRunning && j.Status != jobCancelling) {
		return
	}
	j.Status, j.CancelReason = jobCancelling, "user"
	if j.cancel != nil {
		j.cancel(errUserCancel)
	}
}

func (s *jobStore) stashCursor(state *archive.CursorState, signature, owner string) string {
	id := newID()
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	s.makeRoomForCursorLocked(now)
	s.cursors[id] = &viewCursor{state: state, signature: signature, ownerID: owner, expiresAt: now.Add(viewCursorTTL)}
	return id
}

func (s *jobStore) loadCursor(id, signature, owner string) *archive.CursorState {
	if id == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.cursors[id]
	if !ok {
		return nil
	}
	if !c.expiresAt.After(s.now()) {
		delete(s.cursors, id)
		return nil
	}
	if c.signature != signature || c.ownerID != owner {
		return nil
	}
	return c.state
}

func viewSignature(windows []dateWindow, pageSize int) string {
	parts := make([]string, len(windows))
	for i, w := range windows {
		parts[i] = w.From + ".." + w.To
	}
	return strings.Join(parts, "|") + "::" + itoa(pageSize)
}
