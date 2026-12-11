//src/server.ts
import http from "node:http";
import { promises as fsp } from "node:fs";
import os from "node:os";
import path from "node:path";
import { promisify, inspect } from "node:util";
import { PORT, HOST, IS_DEV } from "./config/env.js";
import { app } from "./app.js";
import { connectWithRetry, pool } from "./db/psql.js";
import { connectRedis } from "./db/redis.js";
import { verifyCloudinary } from "./db/cloudinary.js";
import { startTokenCleanupWorker } from "./workers/tokenCleanup.js";
import { zombieRecoveryService } from "./features/ai/core-scanners/zombieRecovery.service.js";
import { abortAllClaudeScans } from "./features/ai/claude/claude.service.js";
import { abortAllGeminiScans } from "./features/ai/gemini/gemini.service.js";

process.on("unhandledRejection", (reason) => {
  process.stderr.write(
    `[UNHANDLED_REJECTION] ${inspect(reason, { depth: null })}\n`,
  );
});

process.on("uncaughtException", (err) => {
  process.stderr.write(
    `[UNCAUGHT_EXCEPTION] ${inspect(err, { depth: null })}\n`,
  );
  process.exit(1);
});

const server = http.createServer(app);

server.keepAliveTimeout = 65000;
server.headersTimeout = 66000;
server.requestTimeout = 30000;

const closeServer = promisify(server.close.bind(server));

let isShuttingDown = false;

const performGracefulShutdown = async (signal: string) => {
  if (isShuttingDown) return;
  isShuttingDown = true;

  console.log(`\n🫩  Received ${signal}. Starting graceful shutdown...`);

  const forceExit = setTimeout(() => {
    process.stderr.write(
      JSON.stringify({
        level: "FATAL",
        message: "Shutdown timed out, forcing exit",
        timestamp: new Date().toISOString(),
      }) + "\n",
    );
    process.exit(1);
  }, 10000);

  try {
    console.log("🫩  Aborting any active background scans...");
    abortAllClaudeScans();
    abortAllGeminiScans();

    console.log("🫩  Closing HTTP server (waiting for active requests)...");
    await closeServer();

    console.log("🫩  Closing Postgres DB connection pool...");
    await pool.end();

    console.log("🫩  All services closed. Goodbye!");
    clearTimeout(forceExit);
    process.exit(0);
  } catch (err: any) {
    process.stderr.write(`[SHUTDOWN_ERROR] ${inspect(err, { depth: null })}\n`);
    process.exit(1);
  }
};

process.on("SIGINT", () => performGracefulShutdown("SIGINT"));
process.on("SIGTERM", () => performGracefulShutdown("SIGTERM"));

const purgeStaleTempWorkspaces = async (): Promise<void> => {
  const tempDir = os.tmpdir();
  const STALE_AGE_MS = 60 * 60 * 1000; // 1 hour
  const now = Date.now();
  let removedCount = 0;

  try {
    const entries = await fsp.readdir(tempDir);
    for (const entryName of entries) {
      if (
        !entryName.startsWith("appsec-git-workspace-") &&
        !entryName.startsWith("appsec-semgrep-") &&
        !entryName.startsWith("appsec-gitleaks-") &&
        !entryName.startsWith("appsec-trivy-")
      ) {
        continue;
      }

      const fullPath = path.join(tempDir, entryName);
      try {
        const stat = await fsp.stat(fullPath);
        if (now - stat.mtimeMs > STALE_AGE_MS) {
          await fsp.rm(fullPath, { recursive: true, force: true });
          removedCount++;
        }
      } catch (rmErr: any) {
        process.stderr.write(
          `[TEMP_SWEEP_WARN] Failed to inspect or remove stale temp path ${fullPath}: ${inspect(rmErr, { depth: null })}\n`,
        );
      }
    }

    if (removedCount > 0) {
      console.log(
        `🧹  Purged ${removedCount} stale scanner temp item(s) from ${tempDir}.`,
      );
    }
  } catch (err: any) {
    process.stderr.write(
      `[TEMP_SWEEP_ERROR] Could not read OS temp directory ${tempDir}: ${inspect(err, { depth: null })}\n`,
    );
  }
};

const startServer = async () => {
  try {
    console.log("🥹  Initializing Production Environment...");

    if (IS_DEV && HOST === "0.0.0.0") {
      process.stderr.write(
        "\n⚠️  [SECURITY_BOOT_WARNING] NODE_ENV=development is running bound to HOST=0.0.0.0! All login brute-force protections, ban checks, and global rate limiters are DISABLED while the server is reachable on all network interfaces. Never expose this configuration to the public internet.\n\n",
      );
    }

    await purgeStaleTempWorkspaces();
    await verifyCloudinary();
    await connectWithRetry();
    await connectRedis();

    startTokenCleanupWorker();
    zombieRecoveryService.resumeZombies().catch((err) => {
      process.stderr.write(
        `🫩  Failed to start Zombie Sweeper: ${inspect(err, { depth: null })}\n`,
      );
    });
    server.listen(parseInt(PORT, 10), HOST, () => {
      console.log(`🥹  Server listening on http://${HOST}:${PORT}`);
    });
  } catch (error: any) {
    const extractMessage = (err: any): string => {
      if (!err) return "Unknown error";
      if (err.errors && Array.isArray(err.errors) && err.errors.length > 0) {
        return err.errors[0].message || err.message;
      }
      return err.message || "No message provided";
    };

    const rootCause = error.cause
      ? extractMessage(error.cause)
      : "No underlying cause";

    const fatalLog = {
      level: "FATAL",
      message: error.message,
      root_cause: rootCause,
      code: error.cause?.code || error.cause?.errors?.[0]?.code,
      timestamp: new Date().toISOString(),
    };

    process.stderr.write(JSON.stringify(fatalLog) + "\n");

    console.error(`🫩  Fatal startup error: ${error.message}`);
    console.error(`🫩  Root Cause: ${rootCause}`);
    process.stderr.write(
      `[STARTUP_RAW_ERROR] ${inspect(error, { depth: null })}\n`,
    );

    process.exit(1);
  }
};

startServer();
