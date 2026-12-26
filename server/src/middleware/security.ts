import type { NextFunction, Request, RequestHandler, Response } from "express";
import rateLimit from "express-rate-limit";
import jwt, { type SignOptions } from "jsonwebtoken";
import { config } from "../config.js";

export type TokenPurpose = "session" | "pending_2fa";

export interface AuthTokenPayload {
  sub: string;
  email: string;
  purpose: TokenPurpose;
}

export interface AuthenticatedRequest extends Request {
  auth?: AuthTokenPayload;
}

export function issueToken(payload: AuthTokenPayload): string {
  const expiresIn = (
    payload.purpose === "pending_2fa" ? config.pending2faExpiresIn : config.jwtExpiresIn
  ) as SignOptions["expiresIn"];
  return jwt.sign(payload, config.jwtSecret, {
    algorithm: "HS256",
    expiresIn,
  });
}

function extractBearerToken(req: Request): string | null {
  const header = req.headers.authorization;
  if (!header || !header.startsWith("Bearer ")) {
    return null;
  }
  const token = header.slice("Bearer ".length).trim();
  return token.length > 0 ? token : null;
}

function verifyToken(token: string): AuthTokenPayload | null {
  try {
    const decoded = jwt.verify(token, config.jwtSecret, {
      algorithms: ["HS256"],
    }) as Partial<AuthTokenPayload>;
    if (!decoded.sub || !decoded.email || !decoded.purpose) {
      return null;
    }
    return {
      sub: decoded.sub,
      email: decoded.email,
      purpose: decoded.purpose,
    };
  } catch {
    return null;
  }
}

/**
 * Requires a full authenticated session JWT (`purpose: "session"`).
 * Explicitly rejects `pending_2fa` tokens so stolen Auth Keys cannot bypass 2FA to read `/vault`.
 */
export const requireSessionAuth: RequestHandler = (
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): void => {
  const token = extractBearerToken(req);
  if (!token) {
    res.status(401).json({ error: "Authentication token required." });
    return;
  }
  const payload = verifyToken(token);
  if (!payload || payload.purpose !== "session") {
    res.status(401).json({ error: "Invalid or expired session token." });
    return;
  }
  req.auth = payload;
  next();
};

/**
 * Requires a short-lived `pending_2fa` JWT issued after Auth Key verification.
 */
export const requirePending2faAuth: RequestHandler = (
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): void => {
  const token = extractBearerToken(req);
  if (!token) {
    res.status(401).json({ error: "2FA verification token required." });
    return;
  }
  const payload = verifyToken(token);
  if (!payload || payload.purpose !== "pending_2fa") {
    res.status(401).json({ error: "Invalid or expired 2FA verification token." });
    return;
  }
  req.auth = payload;
  next();
};

/**
 * Enforce HTTPS/TLS when `ENFORCE_HTTPS=true` (always enabled in production).
 * Exempts `/health` so platform health probes keep working.
 */
export const enforceHttps: RequestHandler = (
  req: Request,
  res: Response,
  next: NextFunction
): void => {
  if (!config.enforceHttps || req.path === "/health") {
    next();
    return;
  }
  const forwardedProto = req.headers["x-forwarded-proto"];
  const isHttps =
    req.secure ||
    (typeof forwardedProto === "string" && forwardedProto.split(",")[0].trim() === "https");

  if (!isHttps) {
    res.status(403).json({
      error: "HTTPS/TLS is strictly required for Vaultify API requests.",
    });
    return;
  }
  next();
};

/** Rate limiter for authentication routes to slow credential stuffing & brute force. */
export const authRateLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 60,
  standardHeaders: true,
  legacyHeaders: false,
  skip: () => config.nodeEnv === "test",
  message: { error: "Too many authentication attempts. Please try again later." },
});

/** General API error handler that never leaks stack traces or sensitive payloads. */
export function errorHandler(
  err: unknown,
  _req: Request,
  res: Response,
  _next: NextFunction
): void {
  if (err && typeof err === "object" && "type" in err && (err as { type: string }).type === "entity.too.large") {
    res.status(413).json({ error: "Encrypted payload exceeds maximum allowed size." });
    return;
  }
  if (err instanceof SyntaxError && "body" in err) {
    res.status(400).json({ error: "Malformed JSON request body." });
    return;
  }
  res.status(500).json({ error: "An unexpected server error occurred." });
}
