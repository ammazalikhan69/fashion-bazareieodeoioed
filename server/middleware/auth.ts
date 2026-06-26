import type { Request, Response, NextFunction } from "express";

// In-memory token store: token -> expiry timestamp
const activeSessions = new Map<string, number>();

const SESSION_TTL_MS = 24 * 60 * 60 * 1000; // 24 hours

export function createSession(token: string): void {
  activeSessions.set(token, Date.now() + SESSION_TTL_MS);
}

export function destroySession(token: string): void {
  activeSessions.delete(token);
}

export function isValidSession(token: string): boolean {
  const expiry = activeSessions.get(token);
  if (!expiry) return false;
  if (Date.now() > expiry) {
    activeSessions.delete(token);
    return false;
  }
  return true;
}

export function requireAuth(req: Request, res: Response, next: NextFunction): void {
  const authHeader = req.headers.authorization;
  if (!authHeader?.startsWith("Bearer ")) {
    res.status(401).json({ error: "Unauthorized" });
    return;
  }
  const token = authHeader.slice(7);
  if (!isValidSession(token)) {
    res.status(401).json({ error: "Session expired" });
    return;
  }
  next();
}
