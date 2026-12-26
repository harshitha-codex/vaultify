import cors from "cors";
import express, { type Express } from "express";
import helmet from "helmet";
import { config } from "./config.js";
import type { DatabaseAdapter } from "./db/index.js";
import { authRateLimiter, enforceHttps, errorHandler } from "./middleware/security.js";
import { createAuthRouter } from "./routes/auth.js";
import { createVaultRouter } from "./routes/vault.js";

export interface AppExtras {
  mountExtraRoutes?: (app: Express, db: DatabaseAdapter) => void;
}

export function createApp(db: DatabaseAdapter, extras?: AppExtras): Express {
  const app = express();

  if (config.trustProxy) {
    app.set("trust proxy", 1);
  }

  // Strict security headers including HSTS (TLS enforcement signal to browsers)
  app.use(
    helmet({
      hsts: {
        maxAge: 31536000,
        includeSubDomains: true,
        preload: true,
      },
      contentSecurityPolicy: {
        directives: {
          defaultSrc: ["'self'"],
          scriptSrc: ["'self'"],
          styleSrc: ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com"],
          fontSrc: ["'self'", "https://fonts.gstatic.com", "data:"],
          imgSrc: ["'self'", "data:"],
          connectSrc: ["'self'", "https://api.pwnedpasswords.com"],
          objectSrc: ["'none'"],
          frameAncestors: ["'none'"],
        },
      },
    })
  );

  app.use(
    cors({
      origin: config.corsOrigins,
      credentials: false,
      methods: ["GET", "POST", "PUT", "DELETE", "OPTIONS"],
      allowedHeaders: ["Content-Type", "Authorization"],
    })
  );

  // Enforce HTTPS/TLS in production (or when ENFORCE_HTTPS=true)
  app.use(enforceHttps);

  // Parse JSON payloads up to configured vault size limit + small envelope overhead
  app.use(express.json({ limit: config.maxVaultBytes + 65_536 }));

  app.get("/health", (_req, res) => {
    res.json({
      status: "ok",
      storage: db.kind,
      httpsEnforced: config.enforceHttps,
      timestamp: new Date().toISOString(),
    });
  });

  app.use("/auth", authRateLimiter, createAuthRouter(db));
  app.use("/vault", createVaultRouter(db));

  if (extras?.mountExtraRoutes) {
    extras.mountExtraRoutes(app, db);
  }

  app.use((_req, res) => {
    res.status(404).json({ error: "Endpoint not found." });
  });

  app.use(errorHandler);

  return app;
}
