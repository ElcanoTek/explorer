// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 ElcanoTek, Inc.

// Unit tests for session-expiry helpers in static/js/inbox.js (no DOM):
// node --test internal/web/jstest/*.test.js
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const inbox = require("../static/js/inbox.js");

const ORIGIN = "https://explorer.example.com";

function fakeResponse({ status = 200, ok = status >= 200 && status < 300, redirected = false, url = `${ORIGIN}/email?s3_key=emails%2Fm1`, jsonBody, jsonErr = false, textBody = "" }) {
  return {
    status,
    ok,
    redirected,
    url,
    async json() {
      if (jsonErr) throw new SyntaxError("Unexpected token < in JSON");
      return jsonBody;
    },
    async text() {
      return textBody;
    },
  };
}

test("isSafeLocalPath accepts only same-origin relative paths", () => {
  for (const good of ["/", "/auth/login", "/?mode=view&day=2026-12-22", "/email?s3_key=emails%2Fm1"]) {
    assert.equal(inbox.isSafeLocalPath(good), true, good);
  }
  for (const bad of [
    "",
    null,
    undefined,
    "https://evil.example/login",
    "//evil.example/login",
    "/\\evil.example",
    "javascript:alert(1)",
    "auth/login",
    "/bad\npath",
    "/bad\x7fpath",
    `/${"a".repeat(2049)}`,
  ]) {
    assert.equal(inbox.isSafeLocalPath(bad), false, String(bad));
  }
});

test("buildSignInUrl preserves the current inbox URL in next and sanitizes unsafe inputs", () => {
  assert.equal(
    inbox.buildSignInUrl("/auth/login", "/?run_search=1&mode=view&day=2026-12-22"),
    "/auth/login?next=%2F%3Frun_search%3D1%26mode%3Dview%26day%3D2026-12-22",
  );
  assert.equal(inbox.buildSignInUrl("/auth/login", "/"), "/auth/login");
  assert.equal(inbox.buildSignInUrl("/auth/login", ""), "/auth/login");
  assert.equal(inbox.buildSignInUrl("/auth/login", "/auth/login?next=%2F"), "/auth/login");
  assert.equal(inbox.buildSignInUrl("/auth/login", "/login"), "/auth/login");
  assert.equal(inbox.buildSignInUrl("/auth/login", "/signed-out"), "/auth/login");
  assert.equal(inbox.buildSignInUrl("/auth/login?next=%2Foutbox", "/?mode=view"), "/auth/login?next=%2Foutbox");
  assert.equal(inbox.buildSignInUrl("https://evil.example/phish", "/?mode=view"), "/auth/login?next=%2F%3Fmode%3Dview");
  assert.equal(inbox.buildSignInUrl("javascript:alert(1)", "/?mode=view"), "/auth/login?next=%2F%3Fmode%3Dview");
  assert.equal(inbox.buildSignInUrl("/auth/login", "https://evil.example/steal"), "/auth/login");
  assert.equal(inbox.buildSignInUrl("/auth/login", "//evil.example/steal"), "/auth/login");
});

test("isLoginRedirect detects auth redirects without flagging errors or normal emails", () => {
  assert.equal(inbox.isLoginRedirect({ status: 200, redirected: true, url: `${ORIGIN}/auth/login?next=%2Femail` }, ORIGIN), true);
  assert.equal(inbox.isLoginRedirect({ status: 200, redirected: true, url: `${ORIGIN}/login` }, ORIGIN), true);
  assert.equal(inbox.isLoginRedirect({ status: 200, redirected: true, url: `${ORIGIN}/signed-out` }, ORIGIN), true);
  assert.equal(inbox.isLoginRedirect({ status: 200, redirected: true, url: "https://auth.example.com/authorize?client_id=explorer" }, ORIGIN), true);

  assert.equal(inbox.isLoginRedirect({ status: 200, redirected: false, url: `${ORIGIN}/auth/login` }, ORIGIN), false);
  assert.equal(inbox.isLoginRedirect({ status: 200, redirected: true, url: `${ORIGIN}/email?s3_key=emails%2Fm1` }, ORIGIN), false);
  assert.equal(inbox.isLoginRedirect({ status: 403, redirected: true, url: `${ORIGIN}/auth/login` }, ORIGIN), false);
  assert.equal(inbox.isLoginRedirect({ status: 500, redirected: true, url: `${ORIGIN}/auth/login` }, ORIGIN), false);
  assert.equal(inbox.isLoginRedirect({ status: 502, redirected: true, url: "https://auth.example.com/authorize" }, ORIGIN), false);
});

test("classifyDetailResponse treats 401 as session-expired and reads login_url safely", async () => {
  const fromJson = await inbox.classifyDetailResponse(
    fakeResponse({ status: 401, jsonBody: { error: "session expired", login_url: "/auth/login" } }),
    ORIGIN,
  );
  assert.deepEqual(fromJson, { status: "session-expired", loginUrl: "/auth/login" });

  const customLocal = await inbox.classifyDetailResponse(
    fakeResponse({ status: 401, jsonBody: { error: "session expired", login_url: "/login" } }),
    ORIGIN,
  );
  assert.deepEqual(customLocal, { status: "session-expired", loginUrl: "/login" });

  const unsafeLoginUrl = await inbox.classifyDetailResponse(
    fakeResponse({ status: 401, jsonBody: { error: "session expired", login_url: "https://evil.example/phish" } }),
    ORIGIN,
  );
  assert.deepEqual(unsafeLoginUrl, { status: "session-expired", loginUrl: "/auth/login" });

  const nonJson = await inbox.classifyDetailResponse(
    fakeResponse({ status: 401, jsonErr: true }),
    ORIGIN,
  );
  assert.deepEqual(nonJson, { status: "session-expired", loginUrl: "/auth/login" });
});

test("classifyDetailResponse detects login redirects as defense-in-depth", async () => {
  for (const url of [
    `${ORIGIN}/auth/login?next=%2Femail%3Fs3_key%3Demails%252Fm1`,
    `${ORIGIN}/login`,
    "https://auth.example.com/?return_to=https%3A%2F%2Fexplorer.example.com%2Femail",
  ]) {
    const res = await inbox.classifyDetailResponse(
      fakeResponse({ status: 200, redirected: true, url, textBody: "<html><body>Sign in</body></html>" }),
      ORIGIN,
    );
    assert.deepEqual(res, { status: "session-expired", loginUrl: "/auth/login" }, url);
  }
});

test("classifyDetailResponse never treats 403, 404, or 5xx as session-expired", async () => {
  for (const status of [403, 404, 413, 500, 502, 503]) {
    const res = await inbox.classifyDetailResponse(
      fakeResponse({ status, redirected: true, url: `${ORIGIN}/auth/login` }),
      ORIGIN,
    );
    assert.deepEqual(res, { status: "error", httpStatus: status }, String(status));
  }
});

test("classifyDetailResponse returns html on 200 email detail response", async () => {
  const html = '<main class="page"><section class="card">Hello</section></main>';
  const res = await inbox.classifyDetailResponse(
    fakeResponse({ status: 200, redirected: false, textBody: html }),
    ORIGIN,
  );
  assert.deepEqual(res, { status: "ok", html });
});
