import { Router, type Response } from "express";
import { authenticator } from "otplib";
import QRCode from "qrcode";
import { z } from "zod";
import {
  decryptServerSecret,
  encryptServerSecret,
  generateRecoveryCodes,
  hashSecret,
  verifySecret,
} from "../crypto.js";
import type { DatabaseAdapter } from "../db/index.js";
import {
  type AuthenticatedRequest,
  issueToken,
  requirePending2faAuth,
  requireSessionAuth,
} from "../middleware/security.js";

// Allow +/- 30s clock drift window for TOTP verification
authenticator.options = { window: 1 };

const totpCodeSchema = z.object({
  code: z
    .string()
    .trim()
    .transform((v) => v.replace(/\s+/g, "").toUpperCase())
    .refine((v) => /^[0-9]{6}$/.test(v) || /^[0-9A-F]{4}-[0-9A-F]{4}$/.test(v), {
      message: "Enter a valid 6-digit TOTP code or recovery code.",
    }),
});

const disableSchema = z.object({
  authKey: z.string().min(32).max(256),
  code: z.string().trim().min(6).max(16),
});

export function createTwoFactorRouter(db: DatabaseAdapter): Router {
  const router = Router();

  /**
   * POST /auth/2fa/setup
   * Generates a new TOTP secret, encrypts it at rest as pending, and returns QR code + otpauth URL.
   * 2FA is not enforced until the user verifies a live 6-digit code via `/auth/2fa/verify-setup`.
   */
  router.post("/setup", requireSessionAuth, async (req: AuthenticatedRequest, res: Response, next) => {
    try {
      const user = await db.findUserById(req.auth!.sub);
      if (!user) {
        res.status(404).json({ error: "Account not found." });
        return;
      }

      const secret = authenticator.generateSecret();
      const otpauthUrl = authenticator.keyuri(user.email, "Vaultify", secret);
      const qrCodeDataUrl = await QRCode.toDataURL(otpauthUrl, {
        width: 220,
        margin: 1,
        color: {
          dark: "#0f172a",
          light: "#ffffff",
        },
      });

      await db.setPendingTotpSecret(user.id, encryptServerSecret(secret));

      res.json({
        secret,
        otpauthUrl,
        qrCodeDataUrl,
      });
    } catch (err) {
      next(err);
    }
  });

  /**
   * POST /auth/2fa/verify-setup
   * Confirms the user's authenticator app generates valid TOTP codes, activates 2FA,
   * and returns one-time recovery codes (stored ONLY as scrypt hashes).
   */
  router.post(
    "/verify-setup",
    requireSessionAuth,
    async (req: AuthenticatedRequest, res: Response, next) => {
      try {
        const parsed = totpCodeSchema.safeParse(req.body);
        if (!parsed.success || !/^[0-9]{6}$/.test(parsed.data.code)) {
          res.status(400).json({ error: "Enter the 6-digit code from your authenticator app." });
          return;
        }

        const user = await db.findUserById(req.auth!.sub);
        if (!user || !user.totpPendingEnc) {
          res.status(400).json({ error: "No pending 2FA setup found. Start setup again." });
          return;
        }

        const secret = decryptServerSecret(user.totpPendingEnc);
        if (!authenticator.check(parsed.data.code, secret)) {
          res.status(401).json({ error: "Invalid verification code. Please check your device time and try again." });
          return;
        }

        const recoveryCodes = generateRecoveryCodes(8);
        const recoveryHashes = await Promise.all(recoveryCodes.map((c) => hashSecret(c)));
        await db.enableTotp(user.id, user.totpPendingEnc, recoveryHashes);

        res.json({
          enabled: true,
          recoveryCodes,
        });
      } catch (err) {
        next(err);
      }
    }
  );

  /**
   * POST /auth/2fa/login
   * Second authentication factor: exchanges a `pending_2fa` token + valid TOTP (or single-use
   * recovery code) for a full session JWT that grants access to `GET /vault` and `PUT /vault`.
   */
  router.post("/login", requirePending2faAuth, async (req: AuthenticatedRequest, res: Response, next) => {
    try {
      const parsed = totpCodeSchema.safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({ error: "Enter a valid 6-digit TOTP code or recovery code." });
        return;
      }

      const user = await db.findUserById(req.auth!.sub);
      if (!user || !user.totpEnabled || !user.totpSecretEnc) {
        res.status(400).json({ error: "2FA is not enabled on this account." });
        return;
      }

      const code = parsed.data.code;
      let verified = false;
      let recoveryCodesRemaining = user.recoveryHashes.length;

      if (/^[0-9]{6}$/.test(code)) {
        const secret = decryptServerSecret(user.totpSecretEnc);
        verified = authenticator.check(code, secret);
      } else {
        // Attempt single-use recovery code match
        for (let i = 0; i < user.recoveryHashes.length; i++) {
          if (await verifySecret(code, user.recoveryHashes[i])) {
            const remaining = user.recoveryHashes.filter((_, idx) => idx !== i);
            await db.updateRecoveryHashes(user.id, remaining);
            recoveryCodesRemaining = remaining.length;
            verified = true;
            break;
          }
        }
      }

      if (!verified) {
        res.status(401).json({ error: "Invalid 2FA code or recovery code." });
        return;
      }

      const token = issueToken({
        sub: user.id,
        email: user.email,
        purpose: "session",
      });

      res.json({
        token,
        user: {
          id: user.id,
          email: user.email,
          totpEnabled: user.totpEnabled,
          kdfIterations: user.kdfIterations,
          recoveryCodesRemaining,
        },
      });
    } catch (err) {
      next(err);
    }
  });

  /**
   * POST /auth/2fa/disable
   * Requires both the current client-derived `authKey` AND a live TOTP code (or recovery code).
   */
  router.post(
    "/disable",
    requireSessionAuth,
    async (req: AuthenticatedRequest, res: Response, next) => {
      try {
        const parsed = disableSchema.safeParse(req.body);
        if (!parsed.success) {
          res.status(400).json({ error: "Current authKey and valid 2FA code are required." });
          return;
        }

        const user = await db.findUserById(req.auth!.sub);
        if (!user || !user.totpEnabled || !user.totpSecretEnc) {
          res.status(400).json({ error: "2FA is not currently enabled." });
          return;
        }

        const authOk = await verifySecret(parsed.data.authKey, user.authKeyHash);
        if (!authOk) {
          res.status(401).json({ error: "Master password verification failed." });
          return;
        }

        const cleanCode = parsed.data.code.replace(/\s+/g, "").toUpperCase();
        const secret = decryptServerSecret(user.totpSecretEnc);
        let codeOk = /^[0-9]{6}$/.test(cleanCode) && authenticator.check(cleanCode, secret);
        if (!codeOk) {
          for (const hash of user.recoveryHashes) {
            if (await verifySecret(cleanCode, hash)) {
              codeOk = true;
              break;
            }
          }
        }

        if (!codeOk) {
          res.status(401).json({ error: "Invalid 2FA verification code." });
          return;
        }

        await db.disableTotp(user.id);
        res.json({ enabled: false });
      } catch (err) {
        next(err);
      }
    }
  );

  return router;
}
