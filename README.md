# 34. OAuth/SaaS Identity Portal

A JS/React/TypeScript/Node learning app about the authentication lifecycle: login, server-side sessions, refresh tokens, revocation, and security events, with a schema for users, organizations, memberships, and MFA readiness.

This repo is one app from the `newcodex3` learning monorepo (`apps/34-oauth-saas-identity-portal`). Its sibling `newcodex3-34-oauth-saas-identity-portal-net` implements the same API in ASP.NET Core.

## Security status: teaching scaffold, not an auth system

These were verified by running the server. Do not reuse this code as-is.

- `POST /api/login` checks only that the email is well-formed and the password has at least 8 characters. **It never verifies a password**, and every login becomes `user-1`.
- The access token is the constant string `"short-lived-jwt-demo"`, and no route checks any token.
- `GET /api/sessions` and `GET /api/security-events` return every user's data, including refresh-token hashes, to any caller. `POST /api/logout/:sessionId` lets anyone revoke any session.
- Refresh ignores `expiresAt` and never rotates the token. The seed refresh token `"refresh-demo"` is valid.

What it does correctly: refresh tokens are 192-bit random values stored only as SHA-256 hashes, and revoked sessions cannot refresh.

## What is inside

| Path | What it is | Status |
| --- | --- | --- |
| `server/src/index.ts` | The whole Express API in 49 lines: login, refresh, logout, session list, security events | Runs. In-memory |
| `server/prisma/schema.prisma` | `User` (with `passwordHash`, `mfaEnabled`), `Organization`, `Membership`, `Session`, `SecurityEvent` | Design only |
| `server/prisma/seed.ts` | A constant listing demo users and orgs | Writes nothing |
| `client/src/App.tsx` | Account security console mock | Hardcoded; does not call the API |
| `docs/upskill.md` | Trace, security findings, and an exercise ladder that builds real password hashing, signed tokens, rotation, and scoping | Start here |

Not implemented: password reset, MFA, organizations and roles, and token verification middleware.

## Running it

The app needs the parent monorepo (the `tsconfig.json` files extend `../../../tsconfig.base.json`). Inferred and not run:

```bash
npm install
npm run dev -w @learning/oauth-saas-identity-portal-server   # API on port 4034
npm run dev -w @learning/oauth-saas-identity-portal-client   # Vite UI
```

See [docs/upskill.md](docs/upskill.md).
