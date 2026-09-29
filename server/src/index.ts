import crypto from "node:crypto";
import cors from "cors";
import express from "express";
import helmet from "helmet";
import { z } from "zod";

const app = express();
app.use(helmet());
app.use(cors());
app.use(express.json());

const sessions = [
  { id: "ses-1", userId: "user-1", refreshTokenHash: hash("refresh-demo"), userAgent: "Chrome on Windows", ipAddress: "127.0.0.1", revokedAt: null, expiresAt: new Date(Date.now() + 30 * 86400_000).toISOString() }
];
const events: unknown[] = [];

app.get("/health", (_req, res) => res.json({ ok: true, service: "oauth-saas-identity-portal" }));

app.post("/api/login", (req, res) => {
  const input = z.object({ email: z.string().email(), password: z.string().min(8) }).parse(req.body);
  const refreshToken = `rt_${crypto.randomBytes(24).toString("hex")}`;
  const session = { id: `ses-${sessions.length + 1}`, userId: "user-1", refreshTokenHash: hash(refreshToken), userAgent: req.header("user-agent") ?? "unknown", ipAddress: req.ip ?? "unknown", revokedAt: null, expiresAt: new Date(Date.now() + 30 * 86400_000).toISOString() };
  sessions.push(session);
  events.push({ userId: "user-1", type: "login.succeeded", email: input.email, createdAt: new Date().toISOString() });
  res.json({ accessToken: "short-lived-jwt-demo", refreshToken, session });
});

app.post("/api/refresh", (req, res) => {
  const input = z.object({ refreshToken: z.string() }).parse(req.body);
  const session = sessions.find((item) => item.refreshTokenHash === hash(input.refreshToken) && !item.revokedAt);
  if (!session) return res.sendStatus(401);
  res.json({ accessToken: "rotated-short-lived-jwt-demo" });
});

app.post("/api/logout/:sessionId", (req, res) => {
  const session = sessions.find((item) => item.id === req.params.sessionId);
  if (!session) return res.sendStatus(404);
  session.revokedAt = new Date().toISOString();
  res.status(204).send();
});

app.get("/api/sessions", (_req, res) => res.json(sessions));
app.get("/api/security-events", (_req, res) => res.json(events));

function hash(value: string) {
  return crypto.createHash("sha256").update(value).digest("hex");
}

app.listen(process.env.PORT ?? 4034, () => console.log("Identity Portal API listening"));
