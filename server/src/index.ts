import fs from "node:fs";
import path from "node:path";
import express from "express";
import { createApp } from "./app.js";
import { config } from "./config.js";
import { createDatabaseAdapter } from "./db/index.js";
import { createBreachRouter } from "./routes/breach.js";
import { createTwoFactorRouter } from "./routes/twoFactor.js";

async function start(): Promise<void> {
  const db = createDatabaseAdapter();
  await db.init();

  const app = createApp(db, {
    mountExtraRoutes(expressApp, database) {
      expressApp.use("/auth/2fa", createTwoFactorRouter(database));
      expressApp.use("/breach", createBreachRouter());

      // Optional single-origin hosting: serve built React SPA from client/dist
      if (process.env.SERVE_CLIENT === "true") {
        const clientDist = path.resolve(process.cwd(), "..", "client", "dist");
        if (fs.existsSync(clientDist)) {
          expressApp.use(express.static(clientDist));
          expressApp.get(/^\/(?!auth|vault|breach|health).*/, (_req, res) => {
            res.sendFile(path.join(clientDist, "index.html"));
          });
        }
      }
    },
  });

  const server = app.listen(config.port, () => {
    console.log(
      `Vaultify API listening on http://localhost:${config.port} (storage: ${db.kind}, httpsEnforced: ${config.enforceHttps})`
    );
  });

  const shutdown = async () => {
    server.close(async () => {
      await db.close();
      process.exit(0);
    });
  };

  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
}

start().catch((err) => {
  console.error("Failed to start Vaultify server:", err);
  process.exit(1);
});
