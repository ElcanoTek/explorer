// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 ElcanoTek, Inc.

package archive

import (
	"strings"
	"sync"
)

type headerKey struct{ key, etag string }

// One FIFO per Inbox isolates buckets, header limits and receiver policies.
// The ring and map share string storage. Cap retained strings at 24 MiB
// in addition to bounding the index, even for hostile oversized headers.
type headerCache struct {
	mu              sync.Mutex
	entries         map[headerKey]agentHeaders
	ring            []headerKey
	next            int
	bytes, maxBytes int
}

func newHeaderCache(limit int) *headerCache {
	return &headerCache{maxBytes: 24 << 20, entries: make(map[headerKey]agentHeaders), ring: make([]headerKey, limit)}
}

func (c *headerCache) get(k headerKey) (agentHeaders, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	h, ok := c.entries[k]
	return h, ok
}

func headerBytes(k headerKey, h agentHeaders) int {
	return len(k.key) + len(k.etag) + len(h.subject) + len(h.from) + len(h.to) + len(h.date)
}

func (c *headerCache) put(k headerKey, h agentHeaders) {
	size := headerBytes(k, h)
	if size > c.maxBytes {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.entries[k]; ok {
		return
	}
	for len(c.entries) == len(c.ring) || c.bytes+size > c.maxBytes {
		old := c.ring[c.next]
		c.bytes -= headerBytes(old, c.entries[old])
		delete(c.entries, old)
		c.ring[c.next] = headerKey{}
		c.next = (c.next + 1) % len(c.ring)
	}
	// Parsed fields may be substrings of much larger buffers.
	k = headerKey{strings.Clone(k.key), strings.Clone(k.etag)}
	h.subject, h.from = strings.Clone(h.subject), strings.Clone(h.from)
	h.to, h.date = strings.Clone(h.to), strings.Clone(h.date)
	c.ring[(c.next+len(c.entries))%len(c.ring)] = k
	c.entries[k] = h
	c.bytes += size
}
