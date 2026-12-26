import crypto from "node:crypto";
import { Router, type Response } from "express";
import { z } from "zod";
import { config } from "../config.js";
import { deriveDecoySalt, hashSecret, verifySecret } from "../crypto.js";
import type { DatabaseAdapter } from "../db/index.js";
import {
  type AuthenticatedRequest,
  issueToken,
  requireSessionAuth,
} from "../middleware/security.js";

const emailSchema = z.string().trim().toLowerCase().email().max(254);

const registerSchema = z.object({
  email: emailSchema,
  authKey: z.string().min(32).max(256),
  salt: z.string().min(20).max(256),
  iterations: z.number().int().min(config.minKdfIterations).max(2_000_000),
});

const loginSchema = z.object({
  email: emailSchema,
  authKey: z.string().min(32).max(256),
});

export function createAuthRouter(db: DatabaseAdapter): Router {
  const router = Router();

  /**
   * GET /auth/salt?email=...
   * Returns the user's KDF salt & iterations so the browser can derive keys locally.
   * For unknown emails, returns a deterministic HMAC decoy salt to prevent account enumeration.
   */
  router.get("/salt", async (req, res, next) => {
    try {
      const parsed = emailSchema.safeParse(req.query.email);
      if (!parsed.success) {
        res.status(400).json({ error: "A valid email query parameter is required." });
        return;
      }
      const user = await db.findUserByEmail(parsed.data);
      if (!user) {
        res.json({
          salt: deriveDecoySalt(parsed.data),
          iterations: config.defaultKdfIterations,
        });
        return;
      }
      res.json({
        salt: user.kdfSalt,
        iterations: user.kdfIterations,
      });
    } catch (err) {
      next(err);
    }
  });

  /**
   * POST /auth/register
   * Accepts ONLY the client-derived `authKey`, `salt`, and `iterations`.
   * Rejects any unexpected `masterPassword` / `password` field defensively.
   */
  router.post("/register", async (req, res, next) => {
    try {
      if (req.body && ("masterPassword" in req.body || "password" in req.body)) {
        res.status(400).json({
          error: "Zero-knowledge violation: never send your Master Password to the server.",
        });
        return;
      }

      const parsed = registerSchema.safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({
          error: "Invalid registration payload.",
          details: parsed.error.flatten().fieldErrors,
        });
        return;
      }

      const { email, authKey, salt, iterations } = parsed.data;
      const existing = await db.findUserByEmail(email);
      if (existing) {
        res.status(409).json({ error: "An account with this email already exists." });
        return;
      }

      const authKeyHash = await hashSecret(authKey);
      const user = await db.createUser({
        id: crypto.randomUUID(),
        email,
        kdfSalt: salt,
        kdfIterations: iterations,
        authKeyHash,
      });

      const token = issueToken({ sub: user.id, email: user.email, purpose: "session" });
      res.status(201).json({
        token,
        user: {
          id: user.id,
          email: user.email,
          totpEnabled: user.totpEnabled,
          kdfIterations: user.kdfIterations,
        },
      });
    } catch (err) {
      next(err);
    }
  });

  /**
   * POST /auth/login
   * Verifies the client-derived `authKey` using constant-time scrypt comparison.
   * If TOTP 2FA is enabled, issues a restricted `pending_2fa` token instead of a session JWT.
   */
  router.post("/login", async (req, res, next) => {
    try {
      if (req.body && ("masterPassword" in req.body || "password" in req.body)) {
        res.status(400).json({
          error: "Zero-knowledge violation: never send your Master Password to the server.",
        });
        return;
      }

      const parsed = loginSchema.safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({ error: "Valid email and authKey are required." });
        return;
      }

      const { email, authKey } = parsed.data;
      const user = await db.findUserByEmail(email);
      if (!user) {
        res.status(401).json({ error: "Invalid email or master password." });
        return;
      }

      const valid = await verifySecret(authKey, user.authKeyHash);
      if (!valid) {
        res.status(401).json({ error: "Invalid email or master password." });
        return;
      }

      if (user.totpEnabled) {
        const tempToken = issueToken({
          sub: user.id,
          email: user.email,
          purpose: "pending_2fa",
        });
        res.json({
          requires2FA: true,
          tempToken,
        });
        return;
      }

      const token = issueToken({
        sub: user.id,
        email: user.email,
        purpose: "session",
      });
      res.json({
        requires2FA: false,
        token,
        user: {
          id: user.id,
          email: user.email,
          totpEnabled: user.totpEnabled,
          kdfIterations: user.kdfIterations,
        },
      });
    } catch (err) {
      next(err);
    }
  });

  /**
   * GET /auth/me
   * Returns non-sensitive session metadata for the authenticated user.
   */
  router.get("/me", requireSessionAuth, async (req: AuthenticatedRequest, res: Response, next) => {
    try {
      const user = await db.findUserById(req.auth!.sub);
      if (!user) {
        res.status(404).json({ error: "Account not found." });
        return;
      }
      res.json({
        user: {
          id: user.id,
          email: user.email,
          totpEnabled: user.totpEnabled,
          kdfIterations: user.kdfIterations,
          recoveryCodesRemaining: user.recoveryHashes.length,
          createdAt: user.createdAt,
        },
      });
    } catch (err) {
      next(err);
    }
  });

  return router;
}
