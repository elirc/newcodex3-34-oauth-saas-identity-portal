# OAuth/SaaS Identity Portal Upskill Lab

This guide turns the identity portal into a training lab for login, sessions, refresh tokens, revocation, password recovery, MFA-ready design, organization memberships, and security events.

## Fast Track

| Goal | Command | Status |
| --- | --- | --- |
| Install | `npm install` from repo root | Inferred, not run |
| Run API | `npm run dev -w @learning/oauth-saas-identity-portal-server` | Inferred, not run |
| Run UI | `npm run dev -w @learning/oauth-saas-identity-portal-client` | Inferred, not run |
| Seed | `npm run seed -w @learning/oauth-saas-identity-portal-server` | Inferred, not run |

First files to open:

1. [schema.prisma](../server/prisma/schema.prisma) - users, organizations, memberships, sessions, security events.
2. [index.ts](../server/src/index.ts) - login, refresh, logout, session list.
3. [App.tsx](../client/src/App.tsx) - account security console.

## Key Flows

### Flow: Login and Create Session

| Step | Owner | File | What happens | Risk |
| --- | --- | --- | --- | --- |
| Validate credentials | API | [index.ts](../server/src/index.ts) | Accepts email/password shape | Password check is scaffold-only |
| Create refresh token | Auth | [index.ts](../server/src/index.ts) | Generates raw token and stores hash | Token must be shown once |
| Record event | Security | [index.ts](../server/src/index.ts) | Adds login event | Needs durable persistence |

### Flow: Refresh Access Token

| Step | Owner | File | What happens | Risk |
| --- | --- | --- | --- | --- |
| Hash incoming token | Auth | [index.ts](../server/src/index.ts) | Compares hash to session | Timing and rotation concerns |
| Check revocation | Auth | [index.ts](../server/src/index.ts) | Rejects revoked session | Expiry also needed |
| Return access token | API | [index.ts](../server/src/index.ts) | Returns demo short-lived token value | JWT signing not implemented |

## Stack Mastery

**Refresh token hashing:** [schema.prisma](../server/prisma/schema.prisma) stores `refreshTokenHash`. Raw refresh tokens are credentials.

**Session revocation:** Logout should revoke server-side session state, not simply clear local storage.

**Organization membership:** Identity and authorization are related but separate. A user can belong to multiple organizations with different roles.

**Security events:** Login, failed login, password reset, MFA changes, and session revocation should be observable.

## Pattern Cards

### Pattern: Hashed Refresh Token

**Problem:** Database leaks should not expose usable refresh tokens.
**Real example:** [index.ts](../server/src/index.ts), [schema.prisma](../server/prisma/schema.prisma).
**Failure modes:** storing raw refresh tokens, never rotating them.

### Pattern: Server-Side Logout

**Problem:** A stolen token remains valid if only the browser logs out.
**Real example:** `/api/logout/:sessionId` in [index.ts](../server/src/index.ts).
**Failure modes:** no revocation list or session table.

### Pattern: Security Event Timeline

**Problem:** Users need to inspect account risk.
**Real example:** `SecurityEvent` in [schema.prisma](../server/prisma/schema.prisma).
**Failure modes:** no trace of account recovery or suspicious login.

## Code Reading Gym

1. Annotate [index.ts](../server/src/index.ts): raw token lifecycle.
2. Annotate [schema.prisma](../server/prisma/schema.prisma): session and membership relationships.
3. Annotate [App.tsx](../client/src/App.tsx): what actions a user should be able to take on sessions.

Fake-code contrast:

```ts
// Illustrative fake code: not from this repo.
localStorage.removeItem("token");
```

Better shape: revoke the server-side session and clear client state.

## Quality Engineering

Testing recipes:

- Refresh fails after logout.
- Refresh fails after expiry.
- Password reset token can be used only once.
- User role differs by organization.
- Security event is written for login and logout.

Debug scenarios:

1. User remains logged in after logout: inspect session revocation.
2. Wrong org permissions: inspect active organization and membership.
3. Refresh token reuse: inspect rotation strategy.

Security checklist:

- Hash refresh tokens.
- Rotate refresh tokens on use.
- Store session cookies as HttpOnly, Secure, SameSite.
- Rate-limit login and reset endpoints.
- Log sensitive account events.

## Contribution Practice

Good first tickets: add session revoke button, add security event list, add organization switcher.

Mid-level tickets: add password reset flow, add refresh token rotation, add OAuth provider linking.

Senior projects: design MFA enrollment, design suspicious-login detection, design enterprise SSO.

## Interview Prep From This App

System design: Design Auth0-lite for SaaS. Mid-level focus: sessions, refresh tokens, org roles, password reset, MFA.

Code review: Block storing raw refresh tokens or treating frontend logout as sufficient.

## Risk Register

| Risk | Evidence | Impact | Confidence | Suggested fix |
| --- | --- | --- | --- | --- |
| Password check is scaffold-only | [index.ts](../server/src/index.ts) | Invalid auth model | High | Add password hashing/verification |
| No refresh rotation | [index.ts](../server/src/index.ts) | Token replay | High | Rotate and detect reuse |
| Security events in memory | [index.ts](../server/src/index.ts) | Lost audit | Medium | Persist events |

## Verification Notes

Created on 2026-07-05. No installs, builds, database migrations, email, OAuth providers, or security tests were run.
