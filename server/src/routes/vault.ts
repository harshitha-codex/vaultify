import { Router, type Response } from "express";
import { z } from "zod";
import { config } from "../config.js";
import type { DatabaseAdapter } from "../db/index.js";
import { type AuthenticatedRequest, requireSessionAuth } from "../middleware/security.js";

const encryptedEnvelopeSchema = z.object({
  version: z.literal(1),
  alg: z.literal("AES-256-GCM"),
  iv: z.string().min(1),
  ciphertext: z.string().min(1),
  aad: z.string().optional(),
});

const putVaultSchema = z.object({
  encryptedVault: z
    .string()
    .min(2)
    .refine((value) => Buffer.byteLength(value, "utf8") <= config.maxVaultBytes, {
      message: "Encrypted vault exceeds maximum allowed size.",
    })
    .refine(
      (value) => {
        try {
          const parsed = JSON.parse(value);
          return encryptedEnvelopeSchema.safeParse(parsed).success;
        } catch {
          return false;
        }
      },
      {
        message: "encryptedVault must be a valid serialized AES-256-GCM JSON envelope.",
      }
    ),
  expectedVersion: z.number().int().min(0).optional(),
});

/**
 * The "Dumb" Vault Storage Router.
 * Accepts and returns ONLY opaque AES-256-GCM encrypted JSON blobs.
 * The server has zero knowledge of the contents or the Encryption Key.
 */
export function createVaultRouter(db: DatabaseAdapter): Router {
  const router = Router();

  router.use(requireSessionAuth);

  /** GET /vault — fetch the user's encrypted vault blob. */
  router.get("/", async (req: AuthenticatedRequest, res: Response, next) => {
    try {
      const vault = await db.getVault(req.auth!.sub);
      if (!vault) {
        res.json({
          encryptedVault: null,
          version: 0,
          updatedAt: null,
        });
        return;
      }
      res.json({
        encryptedVault: vault.encryptedBlob,
        version: vault.version,
        updatedAt: vault.updatedAt,
      });
    } catch (err) {
      next(err);
    }
  });

  /** PUT /vault — replace the user's encrypted vault blob (supports optimistic locking). */
  router.put("/", async (req: AuthenticatedRequest, res: Response, next) => {
    try {
      const parsed = putVaultSchema.safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({
          error: "Invalid encrypted vault payload.",
          details: parsed.error.flatten().fieldErrors,
        });
        return;
      }

      const result = await db.saveVault(
        req.auth!.sub,
        parsed.data.encryptedVault,
        parsed.data.expectedVersion
      );

      if (result.conflict) {
        res.status(409).json({
          error: "Vault version conflict. Reload and re-apply your changes.",
          version: result.vault.version,
          updatedAt: result.vault.updatedAt,
        });
        return;
      }

      res.json({
        version: result.vault.version,
        updatedAt: result.vault.updatedAt,
      });
    } catch (err) {
      next(err);
    }
  });

  return router;
}
