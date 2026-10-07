# OAuth/SaaS Identity Portal Upskill Lab

This guide turns the identity portal into a training lab for authentication lifecycles: login, server-side sessions, refresh tokens, revocation, and security events. The whole backend is [server/src/index.ts](../server/src/index.ts), 49 lines long.

**Read this first.** This is a security-themed app, and the most important lesson is how far the code is from what its name promises. **The server does not authenticate anyone.** Any email and any password of at least 8 characters logs in as `user-1`. The access token is a fixed string. Every session, including its refresh-token hash, can be listed and revoked by anyone. Each of these was verified by running the server (see [Verification Notes](#verification-notes)). This guide documents the gaps as findings, never as features, and then teaches the real patterns by having you build them.

## 1. What Is Actually Here

| Capability | In running code? | Evidence |
| --- | --- | --- |
| Login | Accepts any well-formed email + any password of at least 8 characters. **No user lookup, no password check** | [index.ts:19-26](../server/src/index.ts) |
| Refresh token generation | Yes: `crypto.randomBytes(24)`, 192 bits | index.ts:21 |
| Refresh token stored hashed | Yes: SHA-256 hex | index.ts:22, 45-47 |
| Access token | **A constant string** (`"short-lived-jwt-demo"`), not signed and never checked | index.ts:25 |
| Refresh checks revocation | Yes | index.ts:30 |
| Refresh checks expiry | **No.** `expiresAt` is stored but never read | index.ts:30 |
| Refresh token rotation | **No.** The same token works forever (until revoked) | index.ts:32 |
| Logout revokes server-side | Yes, but **unauthenticated**: anyone can revoke any session ID | index.ts:35-40 |
| List sessions | Yes, **all users' sessions, including hashes and IPs, to anyone** | index.ts:42 |
| Security events | Login only, readable by anyone; logout is not recorded | index.ts:24, 43 |
| Password reset | **No route** (the earlier README claimed one) | none |
| Users, organizations, memberships, MFA | **Schema only** | [schema.prisma:10-37](../server/prisma/schema.prisma) |
| Any route that requires a token | **None** | whole file |

What it does right, and worth keeping: a high-entropy refresh token, stored only as a hash, returned once in the login response, and rejected after revocation.

## 2. Fast Track

| Goal | Command | Status |
| --- | --- | --- |
| Install | `npm install` from the parent monorepo root | Inferred, not run |
| Run API | `npm run dev -w @learning/oauth-saas-identity-portal-server` (port 4034 or `$PORT`) | Inferred |
| Run UI | `npm run dev -w @learning/oauth-saas-identity-portal-client` | Inferred |
| Seed | `npm run seed -w @learning/oauth-saas-identity-portal-server` | Inferred. [seed.ts](../server/prisma/seed.ts) only exports a constant |

Both `tsconfig.json` files extend `../../../tsconfig.base.json`, which exists only in the parent `newcodex3` monorepo, and the server's `package.json` declares an unused `@learning/shared`.

## 3. Complete Backend Trace

### 3.1 Boot and state (lines 1-15)

`node:crypto` is the only security dependency, and it is built into Node. The `sessions` array holds one seed session for `user-1` whose refresh token is the literal string `"refresh-demo"` (line 13). `events` is `unknown[]`.

Because the seed token is in the source, its hash is public. `sha256("refresh-demo")` is `20f36db7...df7b06`, and posting `{"refreshToken":"refresh-demo"}` to `/api/refresh` returned 200 (verified). Any deployment of this code has a known valid refresh token until `ses-1` is revoked.

### 3.2 `POST /api/login` (lines 19-26)

```ts
const input = z.object({ email: z.string().email(), password: z.string().min(8) }).parse(req.body);
const refreshToken = `rt_${crypto.randomBytes(24).toString("hex")}`;
const session = { id: `ses-${sessions.length + 1}`, userId: "user-1", refreshTokenHash: hash(refreshToken), ... };
```

1. Validation checks *shape only*. The password is never compared with anything. `userId` is hardcoded to `"user-1"`. Verified: `attacker@evil.test` / `anything-at-all` returned 200 with a session for `user-1`.
2. The refresh token has 24 random bytes (192 bits) and an `rt_` prefix. The prefix is a good habit: secret scanners can recognise the token format.
3. The server keeps only `hash(refreshToken)`. The raw token appears once, in this response.
4. **But the response also includes the whole `session` object**, `refreshTokenHash` included. The hash is not useful for logging in (you need the preimage), but returning it is needless exposure. Return a session summary instead.
5. `userAgent` comes from the request header and `ipAddress` from `req.ip`. In the verification run that was `::ffff:127.0.0.1`, an IPv4-mapped IPv6 address. Behind a reverse proxy, `req.ip` is the proxy's address unless Express's `trust proxy` is configured (framework behaviour, *verify* for your deployment).
6. A `login.succeeded` event stores the **submitted** email next to `userId: "user-1"`. The audit trail therefore says that `attacker@evil.test` logged in as user-1. In a real system that mismatch would be the first alarm.
7. There is no `login.failed` event, because login cannot fail except on validation, which throws a 500.

### 3.3 `POST /api/refresh` (lines 28-33)

```ts
const session = sessions.find((item) => item.refreshTokenHash === hash(input.refreshToken) && !item.revokedAt);
if (!session) return res.sendStatus(401);
res.json({ accessToken: "rotated-short-lived-jwt-demo" });
```

- Hashing the presented token and comparing hashes is the correct shape for high-entropy tokens. A fast hash (SHA-256) is fine here. Slow hashes (bcrypt, scrypt) exist to protect *low-entropy* secrets like passwords, not 192-bit random tokens.
- `===` on hex strings is not constant-time. Because both sides are hashes of the input, an attacker learns nothing useful about a valid token from timing. Still, `crypto.timingSafeEqual` is the habit to build, and it matters for things like HMAC signatures.
- **Expiry is ignored.** A session whose `expiresAt` is in the past still refreshes. This was verified with an extracted copy of the predicate and a session dated 2000-01-01.
- **Nothing rotates.** The response's `"rotated-..."` string is a label. The presented refresh token stays valid, so a stolen token works until someone revokes that session.
- Validation is `z.string()` with no minimum, so an empty string is a valid input that simply finds no match (401).

### 3.4 `POST /api/logout/:sessionId` (lines 35-40)

- The server really revokes the session: after logout, refreshing with `refresh-demo` returned 401 (verified). This is the "server-side logout" pattern working.
- **No caller identity.** Anyone who knows or guesses a session ID can revoke it. IDs are `ses-1`, `ses-2`, ... so they are trivially guessable. An attacker can log every user out by walking the sequence (a denial-of-service).
- A second logout of the same session returns 204 again and **overwrites** `revokedAt`, which loses the original revocation time.
- No `session.revoked` event is written.

### 3.5 `GET /api/sessions` and `GET /api/security-events` (lines 42-43)

Both return **everything to anyone**. The sessions response includes every user's `refreshTokenHash`, user agent, and IP address (verified). The events response includes submitted emails. The schema's rationale for hashing ("database leaks should not expose usable tokens") is undercut when the API itself publishes the hashes. A real "your sessions" page filters by the authenticated user and never returns hashes.

### 3.6 `hash` (lines 45-47)

`hash` returns the SHA-256 hex digest. It is a function declaration, so it is hoisted, which is why line 13 can call it before line 45 defines it. That is worth noticing when you reorganise the file.

## 4. Concept Chapters

### 4.1 Authentication, sessions, tokens: the vocabulary

| Term | Meaning | In this repo |
| --- | --- | --- |
| Authentication | Proving who the caller is | Not done (login trusts anyone) |
| Session | Server-side record of a login | `sessions` array, schema `Session` |
| Refresh token | Long-lived secret that can get new access tokens | Random, hashed at rest, not rotated |
| Access token | Short-lived credential sent on each API call | A constant string; nothing checks it |
| Revocation | Making a session unusable before expiry | Works, but anyone can do it |
| Authorization | Deciding what an authenticated caller may do | None; `Membership.role` is schema-only |

### 4.2 Hashing: which hash, for which secret

| Secret | Entropy | Store as | Why |
| --- | --- | --- | --- |
| Refresh token (`randomBytes(24)`) | 192 bits | SHA-256 | Brute force is infeasible, so speed does not matter |
| Password | low (people choose it) | scrypt / argon2 / bcrypt with a per-user salt | The hash must be slow, to make guessing expensive |
| Password reset token | high if random | SHA-256 + expiry + single use | Same reasoning as refresh tokens |

Node ships `crypto.scryptSync` and `crypto.timingSafeEqual`, so exercise E3 needs no installs.

### 4.3 Rotation and reuse detection

Rotation means every refresh returns a *new* refresh token and invalidates the old one. Reuse detection means that if an old (already used) token is presented again, someone has a copy, so the server revokes the whole session family. The reference solution for E6 models this with a `familyId` and a `usedAt` timestamp. Its test shows that after one legitimate refresh, replaying the first token returns 401 and also kills the newly issued token.

### 4.4 Where tokens should live in the browser

This API returns the refresh token in a JSON body, which pushes clients toward `localStorage`, where any XSS can read it. The usual alternative is an `HttpOnly; Secure; SameSite` cookie scoped to the refresh path, with CSRF protection on that path. The trade-off is a design discussion (E10). The code does neither yet.

### 4.5 Identity versus organization roles

[schema.prisma:28-37](../server/prisma/schema.prisma) models `Membership(userId, organizationId, role)` with `@@unique([userId, organizationId])`: one role per user per org. That allows "admin in acme, member in northwind". Authorization must therefore always ask "role **in which org**?" Nothing in `index.ts` uses memberships yet.

### 4.6 Schema versus runtime drift

| Concept | schema.prisma | index.ts |
| --- | --- | --- |
| `User.passwordHash` | required | no users, no passwords |
| `User.mfaEnabled` | present | no MFA |
| `Organization`, `Membership` | present | absent |
| `Session.expiresAt` | required | stored, **never checked** |
| `SecurityEvent.metadata Json` | present | event has a flat `email` field |
| IDs | `cuid()` | `ses-N`, guessable |

## 5. Feature Traces

### Flow: Login and Create Session

| Step | Owner | File:line | What happens | Risk |
| --- | --- | --- | --- | --- |
| Validate | zod | index.ts:20 | Email format; password at least 8 characters | **No credential check** |
| Mint token | crypto | index.ts:21 | 24 random bytes, `rt_` prefix | Good |
| Store session | memory | index.ts:22-23 | Hash only; `userId` fixed | Everyone becomes `user-1` |
| Audit | memory | index.ts:24 | `login.succeeded` with the submitted email | Events readable by anyone |
| Respond | handler | index.ts:25 | Constant access token, raw refresh token, full session | Hash exposed in response |

### Flow: Refresh Access Token

| Step | Owner | File:line | What happens | Risk |
| --- | --- | --- | --- | --- |
| Hash input | crypto | index.ts:30 | SHA-256 of the presented token | Fine for high-entropy tokens |
| Match + not revoked | handler | index.ts:30 | Linear search | **Expiry ignored** |
| Respond | handler | index.ts:32 | Constant access token | **No rotation** |

### Flow: Logout

| Step | Owner | File:line | What happens | Risk |
| --- | --- | --- | --- | --- |
| Find by ID | handler | index.ts:36 | From the URL | **No caller check**; guessable IDs |
| Revoke | handler | index.ts:38 | Sets `revokedAt` | Re-logout overwrites the time |
| Audit | none | n/a | Nothing recorded | Missing event |

## 6. Pattern Cards

### Pattern: Hashed Refresh Token

**Problem:** A database leak should not expose usable refresh tokens.
**In this repo:** implemented correctly at rest (index.ts:21-22, 45-47).
**Failure modes seen here:** the API returns hashes to anyone (index.ts:25, 42), and a seed token whose preimage is in the source.

### Pattern: Server-Side Logout

**Problem:** A stolen token stays valid if only the browser "logs out".
**In this repo:** `revokedAt` is set and refresh honours it (verified).
**Failure modes seen here:** no ownership check, so logout is a weapon.

### Pattern: Security Event Timeline

**Problem:** Users and responders need to see account activity.
**In this repo:** one event type, `login.succeeded`, held in memory.
**Failure modes seen here:** no failure, logout, or refresh events; the timeline is world-readable.

## 7. Exercise Ladder

Each exercise has a **Goal** and a **Check**. Items marked *(plain node)* need only Node 22 and `node:crypto`. The reference solutions for E1, E3, E4, and E6 passed with `node --test` (5 tests). The rest need the monorepo install.

**E1. Prove the seed token is public** *(plain node)*
Goal: compute `sha256("refresh-demo")` with `node:crypto`.
Check: the digest equals the `refreshTokenHash` of `ses-1` returned by `GET /api/sessions`: `20f36db7aafc6b8551e41b867cf58f6693b2a93af0d4ba32d4383a5f39df7b06`. Then write one sentence on why seed credentials must never be valid in production.

**E2. Inventory the trust gaps** *(read-only)*
Goal: for each of the six routes, write down who *should* be allowed to call it and who *can* call it today.
Check: your table has "anyone" in the "can" column for all six, and at least four rows where "should" is narrower.

**E3. Real password verification** *(plain node)*
Goal: create an in-memory `users` array where each user has `{ email, salt, passwordHash }`, computed with `crypto.scryptSync(password, salt, 64)`. Write `verify(email, password)` using `crypto.timingSafeEqual`.
Check: the right password returns `true` and `"anything-at-all"` returns `false`. Then wire it into `/api/login` and return **401 with the same message** for an unknown email and a wrong password, so the response cannot be used to enumerate users.

**E4. Enforce expiry** *(plain node)*
Goal: extract the line-30 predicate as `findLive(sessions, token, now)` and add `new Date(s.expiresAt) > now`.
Check: a session dated `2000-01-01` is found by the original predicate and rejected by yours.

**E5. Sign the access token**
Goal: replace the constant with an HMAC-signed token (`base64url(payload).base64url(hmacSha256(secret, payload))`), with `sub`, `sid`, and `exp` 15 minutes ahead, using only `node:crypto`.
Check: a tampered payload fails verification (`timingSafeEqual` on the signatures), and a token with a past `exp` is rejected.

**E6. Rotate and detect reuse** *(plain node, then wire it in)*
Goal: on refresh, mark the session `usedAt`, issue a new token in the same `familyId`, and on any reuse revoke the whole family.
Check: refresh with T1 succeeds and returns T2; refreshing with T1 again returns 401 **and** T2 then also returns 401.

**E7. Require authentication**
Goal: write middleware that verifies the E5 access token and sets `req.user`. Apply it to logout, sessions, and security events.
Check: without a token those routes return 401. With a valid token they work.

**E8. Scope to the caller**
Goal: `GET /api/sessions` returns only the caller's sessions, without `refreshTokenHash`. Logout returns 404 for another user's session ID (not 403, to avoid confirming that it exists).
Check: two users each see only their own sessions. User A cannot revoke user B's `ses-N`.

**E9. Complete the event timeline**
Goal: record `login.failed`, `session.refreshed`, and `session.revoked` events, with the session ID in `metadata` (schema shape). Make logout idempotent without overwriting the first `revokedAt`.
Check: a failed login, a refresh, and two logouts produce exactly one event of each type, and `revokedAt` keeps its first value.

**E10. Cookie transport (design + build)**
Goal: return the refresh token as `Set-Cookie: rt=...; HttpOnly; Secure; SameSite=Strict; Path=/api/refresh` and stop returning it in JSON.
Check: the login JSON no longer contains `refreshToken`. Write down which CSRF defence you rely on for `/api/refresh` and why `SameSite=Strict` alone may not be enough for your deployment.

**E11. Rate-limit login**
Goal: an in-memory counter per email and per IP: 5 failures in 15 minutes leads to 429.
Check: the sixth wrong password within the window returns 429, and a correct password after the window resets succeeds.

**E12. Password reset (design + build)**
Goal: `POST /api/password-reset` issues a random token (stored hashed, 15-minute expiry, single use) and `POST /api/password-reset/confirm` consumes it. On success, revoke all of the user's sessions.
Check: the token works once; a second use returns 400; existing refresh tokens return 401 after the reset. This matches the original testing recipe "reset token can be used only once".

**E13. Org-scoped roles**
Goal: add in-memory `memberships` and a `requireOrgRole(orgId, role)` middleware.
Check: the same user is allowed an admin action in `acme` and denied it in `northwind`.

## 7a. Reproduce the Probes

From the monorepo, after `npm install`, start the API (port 4034) and send these requests in order. The table records what the verification run observed. Re-run it after each exercise and compare.

| # | Request | Body | Observed | Target after E3-E9 |
| --- | --- | --- | --- | --- |
| 1 | `POST /api/login` | `{"email":"attacker@evil.test","password":"anything-at-all"}` | 200, session `ses-2` for `user-1`, response includes `refreshTokenHash` | 401, uniform message |
| 2 | `POST /api/login` | `{"email":"x@y.z","password":"short"}` | 500 HTML `ZodError` | 400 or 401 JSON |
| 3 | `POST /api/refresh` | `{"refreshToken":"refresh-demo"}` | 200 | 401 (seed credential removed) |
| 4 | `POST /api/refresh` | `{"refreshToken":"nope"}` | 401 text | 401 |
| 5 | `GET /api/sessions` | none | 200, both sessions with hashes and IPs | 401 without a token; own sessions only, no hashes, with one |
| 6 | `GET /api/security-events` | none | 200, includes `attacker@evil.test` | 401 without a token |
| 7 | `POST /api/logout/ses-1` | none | 204 | 401 without a token; 404 if not the caller's session |
| 8 | `POST /api/refresh` | `{"refreshToken":"refresh-demo"}` | 401 (revocation works) | 401 |
| 9 | `POST /api/logout/ses-1` again | none | 204, `revokedAt` overwritten | 204, `revokedAt` unchanged |
| 10 | `POST /api/logout/ses-9` | none | 404 text | 404 |

Rows 3 and 8 together are the one piece of real security behaviour in the file: revocation is checked on refresh. Keep a test for it while you change everything around it.

## 8. Senior Review Findings

Every finding was verified by running the server unless marked "read".

| ID | Severity | Finding | Evidence | Fix |
| --- | --- | --- | --- | --- |
| F1 | Critical | Login accepts any credentials and always yields `user-1` | index.ts:20-22; `attacker@evil.test` got a session | E3 |
| F2 | Critical | Access token is a constant, and no route checks any token | index.ts:25, 32 | E5 + E7 |
| F3 | High | Seed refresh token `"refresh-demo"` is valid and its preimage is in the source | index.ts:13; refresh returned 200 | Remove it, or revoke at boot outside demo mode |
| F4 | High | Session list exposes all users' token hashes, IPs, and user agents to anyone | index.ts:42 | E7 + E8 |
| F5 | High | Unauthenticated logout of any guessable session ID | index.ts:35-38; `ses-N` IDs | E7 + E8 + random IDs |
| F6 | High | Refresh ignores `expiresAt` | index.ts:30 (read + extracted test) | E4 |
| F7 | High | No refresh rotation or reuse detection | index.ts:32 | E6 |
| F8 | Medium | Login response returns `refreshTokenHash` | index.ts:25 | Session summary DTO |
| F9 | Medium | Security events are world-readable; only login is recorded | index.ts:24, 43 | E7 + E9 |
| F10 | Medium | Validation errors return 500 HTML with a stack | no error middleware; bad email returned 500 | JSON 400 handler |
| F11 | Low | Re-logout overwrites `revokedAt` | index.ts:38; second logout returned 204 | Keep the first value |
| F12 | Low | `req.ip` without `trust proxy` records the proxy's address | index.ts:22 (read) | Configure deliberately |

## 9. Cross-Stack Comparison (TypeScript vs the `-net` twin)

| Concern | TypeScript (this repo) | .NET twin `Program.cs` |
| --- | --- | --- |
| Credential check | none | none |
| Login input validation | email format, password at least 8 | none (record binding only) |
| Refresh token | `randomBytes(24)` hex | `RandomNumberGenerator.GetBytes(24)` hex |
| Hash | SHA-256 hex | SHA-256 hex (same digests) |
| Refresh checks expiry | **no** | **yes** (`ExpiresAt > UtcNow`) |
| Rotation | no | no |
| Logout auth | none | none |
| Event IDs | none | every login event gets the same ID, `"evt-login"` |
| Health route | yes | no |
| Shared state | single-threaded | `List<T>` across threads (not thread-safe) |

Because both twins use SHA-256 hex over UTF-8, a refresh token minted by one would validate against a session store written by the other. That makes a good interoperability test if you ever share the store.

## 10. Debugging Scenarios

1. **"A user is still logged in after logout."** Check which session ID the client revoked; it may have revoked a different one. The refresh path itself honours `revokedAt` (verified). With access tokens implemented (E5), remember that an already-issued access token stays valid until its `exp`. That is the trade-off of stateless tokens.
2. **"Sessions never expire."** That is F6. Line 30 never reads `expiresAt`.
3. **"Every login shows up as the same user."** That is F1. `userId` is hardcoded at line 22.
4. **"Someone logged everyone out."** Look for a burst of `POST /api/logout/ses-N` calls. There is no auth and IDs are sequential (F5). Add logging first, then E7/E8.
5. **"Login returns 500."** Validation failed (bad email or a short password) and the `ZodError` became a 500. Return a uniform 400/401 instead.
6. **"The security events page lists strangers."** The route has no user filter (F9).

## 11. Contribution Practice

Good first tickets: E4 (expiry), F8 (session summary DTO), F11 (idempotent logout), a JSON error handler, removing the seed token.

Mid-level tickets: E3 (passwords), E5 + E7 (signed tokens + middleware), E6 (rotation), E8 (scoping), E9 (events).

Senior projects: E10 (cookie transport + CSRF), E12 (reset flow), MFA enrollment with recovery codes, OAuth provider linking, enterprise SSO, and suspicious-login detection built on the event timeline.

## 12. Interview Prep From This App

- **Code review drill:** hand someone `index.ts` and ask for the top three security findings. Expected: F1, F2, and either F4 or F5.
- **Concept:** why SHA-256 is fine for refresh tokens but wrong for passwords (section 4.2).
- **Design:** "Design Auth0-lite for SaaS." Cover sessions versus stateless tokens, rotation with reuse detection, org-scoped roles, reset flows, and audit.
- **Trade-off:** where should the refresh token live in the browser, and what does each choice cost?

## 13. Risk Register

| Risk | Evidence | Impact | Confidence | Suggested fix |
| --- | --- | --- | --- | --- |
| No authentication at all | index.ts:20-25 | Full account takeover is trivial | High (run) | E3, E5, E7 |
| Data exposure via sessions/events routes | index.ts:42-43 | Privacy breach, hash exposure | High (run) | E7, E8 |
| Token replay (no rotation, no expiry) | index.ts:30-32 | Stolen tokens live forever | High (read + extracted test) | E4, E6 |
| Logout as DoS | index.ts:35-38 | Mass forced logout | High (run) | E7, E8 |
| Events lost on restart | index.ts:15 | Lost audit | Medium | Persist `SecurityEvent` |

## Verification Notes

Refined on 2026-10-06 against the committed code.

What was run:

- `server/src/index.ts` was copied to a scratch folder, its imports were pointed at already-installed Express 4.22, zod 3.25, and cors 2.8, and helmet was replaced by a pass-through stub (helmet is not installed locally, so its headers were **not** verified). The copy was run with `node --experimental-strip-types` (Node 22.16) and probed with `fetch`: the attacker login, the `refresh-demo` refresh (200, then 401 after logout), the double logout (204, 204), the unknown-session logout (404), the world-readable sessions and events, and the 500 on a bad email.
- The E1, E3, E4, and E6 reference solutions (5 tests: the expired-session predicate, the fixed predicate, rotation with reuse detection, scrypt with `timingSafeEqual`, and the seed hash) passed with `node --test`.

Not run: `npm install`, `tsc`, Prisma, Vite, the React client, and the .NET twin. The client's "Password reset: token expires in 15m" and "12 this month" tiles are hardcoded text with no backing feature.
