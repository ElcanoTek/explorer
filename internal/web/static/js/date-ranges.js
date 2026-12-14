// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 ElcanoTek, Inc.

// The search form's date-range arithmetic, kept apart from the DOM so it is
// unit-tested under Node. It mirrors the server (dates.go countDaysCovered):
// reversed ranges are swapped, overlapping and adjacent ranges merge, and the
// total is the number of distinct days covered. The server stays the
// authority; this only drives the warning and the confirm prompt.
//
// parseReceivedAt reads a result row's received time, which the server sends
// as a UTC timestamp or, when only the day partition is known, a bare date.
(function (root, factory) {
  const api = factory();
  if (typeof module === "object" && module.exports) {
    module.exports = api;
  } else {
    root.ExplorerDateRanges = api;
  }
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";

  /** YYYY-MM-DD as a whole-day number (days since 1970-01-01 UTC), else null. */
  function toDayNumber(value) {
    const parts = String(value || "").split("-").map(Number);
    if (parts.length !== 3 || parts.some((part) => Number.isNaN(part))) {
      return null;
    }
    return Math.floor(Date.UTC(parts[0], parts[1] - 1, parts[2]) / 86400000);
  }

  /** pairs: [[from, to], ...] as YYYY-MM-DD strings; incomplete rows are skipped. */
  function summarizeRanges(pairs) {
    const ranges = [];
    pairs.forEach(([from, to]) => {
      if (!from || !to) return;
      let start = toDayNumber(from);
      let end = toDayNumber(to);
      if (start === null || end === null) return;
      if (end < start) [start, end] = [end, start];
      ranges.push([start, end]);
    });
    ranges.sort((a, b) => a[0] - b[0]);
    const merged = [];
    ranges.forEach((range) => {
      const last = merged[merged.length - 1];
      if (last && range[0] <= last[1] + 1) {
        last[1] = Math.max(last[1], range[1]);
        return;
      }
      merged.push(range.slice());
    });
    const totalDays = merged.reduce((sum, range) => sum + (range[1] - range[0] + 1), 0);
    return { totalDays, rangeCount: ranges.length };
  }

  /** Days at which a search is slow enough to warn and ask before running. */
  function expensiveThreshold(mode, searchBody) {
    if (mode === "fuzzy") return searchBody ? 4 : 7;
    if (mode === "exact") return 14;
    return 21;
  }

  /** The most days a search may span (the body-search cap applies to fuzzy + Body). */
  function maxAllowedDays(mode, searchBody, maxDays, maxBodyDays) {
    if (mode === "fuzzy" && searchBody) return Math.min(maxDays, maxBodyDays);
    return maxDays;
  }

  /**
   * A row's received time (archive.receivedAt on the server): a timestamp
   * gives { date, dateOnly: false }; a bare YYYY-MM-DD gives that calendar
   * day at local midnight with dateOnly: true, so it is shown as that day in
   * every time zone and without a made-up time. Anything else is null.
   */
  function parseReceivedAt(value) {
    const raw = String(value || "").trim();
    const day = /^(\d{4})-(\d{2})-(\d{2})$/.exec(raw);
    if (day) {
      const [year, month, dayOfMonth] = day.slice(1).map(Number);
      const date = new Date(year, month - 1, dayOfMonth);
      if (date.getFullYear() !== year || date.getMonth() !== month - 1 || date.getDate() !== dayOfMonth) {
        return null;
      }
      return { date, dateOnly: true };
    }
    const date = new Date(raw);
    if (!raw || Number.isNaN(date.getTime())) {
      return null;
    }
    return { date, dateOnly: false };
  }

  return { toDayNumber, summarizeRanges, expensiveThreshold, maxAllowedDays, parseReceivedAt };
});
