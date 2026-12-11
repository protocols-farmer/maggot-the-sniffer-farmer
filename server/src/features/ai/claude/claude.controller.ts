//src/features/ai/claude/claude.controller.ts
import type { IncomingMessage, ServerResponse } from "node:http";
import { inspect } from "node:util";
import jwt from "jsonwebtoken";
import {
  claudeService,
  abortClaudeScan,
  getActiveClaudeScanCounts,
} from "./claude.service.js";
import { getActiveGeminiScanCounts } from "../gemini/gemini.service.js";
import type { ClaudeModelId, ScanRequestDTO } from "./claude.types.js";
import type { JWTPayload } from "../../auth/auth.types.js";
import { pool } from "../../../db/psql.js";
import { DEFAULT_CLAUDE_MODEL, VALID_CLAUDE_MODELS } from "./claude.config.js";
import { redisClient } from "../../../db/redis.js";
import {
  ACCESS_TOKEN_SECRET,
  SCAN_LIMIT_PER_USER_PER_DAY,
  MAX_CONCURRENT_SCANS_PER_USER,
  MAX_GLOBAL_CONCURRENT_SCANS,
  TEST_CONNECTION_LIMIT_PER_USER_PER_HOUR,
} from "../../../config/env.js";

export const claudeController = {
  async scanUrl(req: IncomingMessage, res: ServerResponse): Promise<void> {
    res.setHeader("Content-Type", "application/json");
    process.stdout.write(
      `\n[HTTP] POST /api/v1/ai/claude/scan-url initialized\n`,
    );

    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith("Bearer ")) {
      process.stderr.write(`[HTTP_REJECT] Missing Bearer token.\n`);
      res.statusCode = 401;
      res.end(JSON.stringify({ error: "Unauthorized: Missing token." }));
      return;
    }

    let decoded: JWTPayload;
    try {
      decoded = jwt.verify(
        authHeader.split(" ")[1] as string,
        ACCESS_TOKEN_SECRET as string,
        { algorithms: ["HS256"] },
      ) as JWTPayload;
      if (decoded.token_use !== "access") throw new Error("Invalid token type");
    } catch (err: any) {
      process.stderr.write(
        `[HTTP_REJECT] Invalid JWT: ${inspect(err, { depth: null })}\n`,
      );
      res.statusCode = 401;
      res.end(
        JSON.stringify({ error: "Unauthorized: Invalid or expired token." }),
      );
      return;
    }

    let body: ScanRequestDTO;
    try {
      const rawBody = await new Promise<string>((resolve, reject) => {
        const chunks: Buffer[] = [];
        let totalBytes = 0;
        const maxBytes = 1024 * 1024;
        req.on("data", (chunk: Buffer | string) => {
          let buf: Buffer;
          try {
            buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
          } catch (bufErr) {
            process.stderr.write(
              `[HTTP_REJECT] Failed converting a request body chunk to a Buffer in claude scanUrl: ${inspect(bufErr, { depth: null })}\n`,
            );
            req.destroy(
              bufErr instanceof Error ? bufErr : new Error(String(bufErr)),
            );
            return;
          }
          totalBytes += buf.length;
          if (totalBytes > maxBytes) {
            req.destroy(new Error("PAYLOAD_TOO_LARGE"));
            return;
          }
          chunks.push(buf);
        });
        req.on("end", () => {
          resolve(Buffer.concat(chunks).toString("utf8"));
        });
        req.on("error", (streamErr) => {
          reject(streamErr);
        });
        req.on("close", () => {
          if (!req.readableEnded) {
            reject(new Error("REQUEST_STREAM_CLOSED_EARLY"));
          }
        });
        req.resume();
      });
      body = JSON.parse(rawBody) as ScanRequestDTO;
    } catch (err: any) {
      if (res.headersSent) return;
      process.stderr.write(
        `[HTTP_REJECT] Body Read / Invalid JSON Body: ${inspect(err, { depth: null })}\n`,
      );
      if ((err as Error)?.message === "PAYLOAD_TOO_LARGE") {
        res.statusCode = 413;
        res.end(
          JSON.stringify({
            error: "Payload too large. Max 1MB allowed for JSON.",
          }),
        );
        return;
      }
      res.statusCode = 400;
      res.end(JSON.stringify({ error: "Invalid JSON body payload." }));
      return;
    }

    if (!body.targetUrl || body.targetUrl.trim() === "") {
      res.statusCode = 400;
      res.end(JSON.stringify({ error: "Target URL is strictly required." }));
      return;
    }

    if (!/^https?:\/\//i.test(body.targetUrl)) {
      body.targetUrl = `https://${body.targetUrl.trim()}`;
    }
    try {
      const parsedUrl = new URL(body.targetUrl);
      if (parsedUrl.protocol !== "http:" && parsedUrl.protocol !== "https:") {
        res.statusCode = 400;
        res.end(
          JSON.stringify({
            error: "Invalid protocol. Only HTTP and HTTPS are supported.",
          }),
        );
        return;
      }
    } catch (err: any) {
      process.stderr.write(
        `[HTTP_REJECT] Malformed URL ${JSON.stringify(body.targetUrl)}: ${inspect(err, { depth: null })}\n`,
      );
      res.statusCode = 400;
      res.end(
        JSON.stringify({ error: "Malformed URL provided. Cannot scan." }),
      );
      return;
    }

    let keyType: "global" | "personal" = "global";

    try {
      const keyCheckSql = `
        SELECT
          u.role,
          u.claude_api_key,
          u.has_system_ai_access,
          u.prefer_system_ai_key,
          (SELECT allow_global_claude FROM system_settings WHERE id = 1) AS allow_global_claude
        FROM users u
        WHERE u.id = $1
      `;
      const keyRes = await pool.query(keyCheckSql, [decoded.id]);

      if (keyRes.rows.length === 0) {
        process.stderr.write(
          `[HTTP_SHIELD] Rejected: User ID ${decoded.id} not found in database.\n`,
        );
        res.statusCode = 404;
        res.end(JSON.stringify({ error: "User record not found." }));
        return;
      }

      const userData = keyRes.rows[0];
      const hasPersonalKey =
        userData.claude_api_key && userData.claude_api_key.trim() !== "";
      const hasGlobalAccess = userData.allow_global_claude === true;
      const hasIndividualAiAccess = userData.has_system_ai_access === true;
      const isAdmin =
        userData.role === "admin" || userData.role === "super_admin";
      const isSystemAllowed =
        isAdmin || hasGlobalAccess || hasIndividualAiAccess;

      if (
        !isAdmin &&
        !hasPersonalKey &&
        !hasGlobalAccess &&
        !hasIndividualAiAccess
      ) {
        process.stderr.write(
          `[HTTP_SHIELD] Rejected standard user ${decoded.id}: No BYOK Claude key configured and global/individual access is denied.\n`,
        );
        res.statusCode = 403;
        res.end(
          JSON.stringify({
            error:
              "Access Denied: You do not have permission to use the system AI engine. You must configure a valid Claude API key in your Account Settings.",
          }),
        );
        return;
      }

      if (userData.prefer_system_ai_key === true && isSystemAllowed) {
        keyType = "global";
      } else if (hasPersonalKey) {
        keyType = "personal";
      } else if (isAdmin) {
        keyType = "global";
      } else if (hasGlobalAccess || hasIndividualAiAccess) {
        keyType = "global";
      }
    } catch (dbErr: any) {
      process.stderr.write(
        `[HTTP_CRASH] Failed to check user API key status: ${inspect(dbErr, { depth: null })}\n`,
      );
      res.statusCode = 500;
      res.end(
        JSON.stringify({ error: "Database error during key validation." }),
      );
      return;
    }

    const claudeActiveCounts = getActiveClaudeScanCounts(decoded.id);
    const geminiActiveCounts = getActiveGeminiScanCounts(decoded.id);
    const combinedUserActive =
      claudeActiveCounts.userActive + geminiActiveCounts.userActive;
    const combinedGlobalActive =
      claudeActiveCounts.globalActive + geminiActiveCounts.globalActive;

    if (combinedUserActive >= MAX_CONCURRENT_SCANS_PER_USER) {
      process.stderr.write(
        `[HTTP_SHIELD] Rejected user ${decoded.id}: already has ${combinedUserActive} combined in-process scans running (max ${MAX_CONCURRENT_SCANS_PER_USER}).\n`,
      );
      res.statusCode = 429;
      res.end(
        JSON.stringify({
          error: `You already have ${combinedUserActive} scan(s) in progress. Wait for one to finish before starting another.`,
        }),
      );
      return;
    }

    if (combinedGlobalActive >= MAX_GLOBAL_CONCURRENT_SCANS) {
      process.stderr.write(
        `[HTTP_SHIELD] Rejected user ${decoded.id}: server already running ${combinedGlobalActive} combined in-process scans (max ${MAX_GLOBAL_CONCURRENT_SCANS}).\n`,
      );
      res.statusCode = 503;
      res.end(
        JSON.stringify({
          error:
            "The scan engine is at capacity. Please try again in a few minutes.",
        }),
      );
      return;
    }

    try {
      const concurrentUserScansSql = `SELECT COUNT(*) FROM scan_reports WHERE scanned_by = $1 AND status IN ('pending', 'processing');`;
      const concurrentUserScansRes = await pool.query(concurrentUserScansSql, [
        decoded.id,
      ]);
      const concurrentUserScansCount = parseInt(
        concurrentUserScansRes.rows[0].count,
        10,
      );

      if (concurrentUserScansCount >= MAX_CONCURRENT_SCANS_PER_USER) {
        process.stderr.write(
          `[HTTP_SHIELD] Rejected user ${decoded.id}: already has ${concurrentUserScansCount} scans running (max ${MAX_CONCURRENT_SCANS_PER_USER}).\n`,
        );
        res.statusCode = 429;
        res.end(
          JSON.stringify({
            error: `You already have ${concurrentUserScansCount} scan(s) in progress. Wait for one to finish before starting another.`,
          }),
        );
        return;
      }

      const concurrentGlobalScansSql = `SELECT COUNT(*) FROM scan_reports WHERE status IN ('pending', 'processing');`;
      const concurrentGlobalScansRes = await pool.query(
        concurrentGlobalScansSql,
      );
      const concurrentGlobalScansCount = parseInt(
        concurrentGlobalScansRes.rows[0].count,
        10,
      );

      if (concurrentGlobalScansCount >= MAX_GLOBAL_CONCURRENT_SCANS) {
        process.stderr.write(
          `[HTTP_SHIELD] Rejected user ${decoded.id}: server already running ${concurrentGlobalScansCount} scans (max ${MAX_GLOBAL_CONCURRENT_SCANS}).\n`,
        );
        res.statusCode = 503;
        res.end(
          JSON.stringify({
            error:
              "The scan engine is at capacity. Please try again in a few minutes.",
          }),
        );
        return;
      }
    } catch (concurrencyErr: any) {
      process.stderr.write(
        `[HTTP_CRASH] Failed to check scan concurrency limits: ${inspect(concurrencyErr, { depth: null })}\n`,
      );
      res.statusCode = 500;
      res.end(
        JSON.stringify({ error: "Database error during scan limit check." }),
      );
      return;
    }

    try {
      const dailyScanKey = `ratelimit:scan:user:${decoded.id}`;
      await redisClient.set(dailyScanKey, 0, { nx: true, ex: 86400 });
      const dailyScanCount = await redisClient.incr(dailyScanKey);

      if (dailyScanCount > SCAN_LIMIT_PER_USER_PER_DAY) {
        process.stderr.write(
          `[HTTP_SHIELD] Rejected user ${decoded.id}: exceeded ${SCAN_LIMIT_PER_USER_PER_DAY} scans/day limit.\n`,
        );
        res.statusCode = 429;
        res.end(
          JSON.stringify({
            error: `You have started too many scans today. Limit is ${SCAN_LIMIT_PER_USER_PER_DAY} per day. Try again tomorrow.`,
          }),
        );
        return;
      }
    } catch (rateLimitErr: any) {
      process.stderr.write(
        `[HTTP_RATE_LIMIT_WARN] Scan rate limiter failed, allowing request through: ${inspect(rateLimitErr, { depth: null })}\n`,
      );
    }

    let resolvedModel: ClaudeModelId = DEFAULT_CLAUDE_MODEL;
    if (body.model && VALID_CLAUDE_MODELS.includes(body.model as any)) {
      resolvedModel = body.model;
    }

    try {
      const report = await claudeService.initializeReport(
        body.targetUrl,
        "url",
        decoded.id,
        resolvedModel,
        keyType,
      );

      res.statusCode = 202;
      res.end(
        JSON.stringify({
          message: "URL Scan initialized. Processing in background.",
          reportId: report.id,
        }),
      );

      claudeService
        .runBackgroundUrlScan(
          report.id,
          body.targetUrl,
          decoded.id,
          resolvedModel,
        )
        .catch((workerErr: any) => {
          process.stderr.write(
            `[FATAL_WORKER_ESCAPE] URL Worker failed to contain error: ${inspect(workerErr, { depth: null })}\n`,
          );
        });
    } catch (err: any) {
      process.stderr.write(
        `[HTTP_CRASH] Failed to initialize DB report: ${inspect(err, { depth: null })}\n`,
      );
      res.statusCode = 500;
      res.end(
        JSON.stringify({
          error: "Failed to initialize scan engine database row.",
        }),
      );
    }
  },

  async scanRepo(req: IncomingMessage, res: ServerResponse): Promise<void> {
    res.setHeader("Content-Type", "application/json");
    process.stdout.write(
      `\n[HTTP] POST /api/v1/ai/claude/scan-repo initialized\n`,
    );

    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith("Bearer ")) {
      process.stderr.write(`[HTTP_REJECT] Missing Bearer token.\n`);
      res.statusCode = 401;
      res.end(JSON.stringify({ error: "Unauthorized: Missing token." }));
      return;
    }

    let decoded: JWTPayload;
    try {
      decoded = jwt.verify(
        authHeader.split(" ")[1] as string,
        ACCESS_TOKEN_SECRET as string,
        { algorithms: ["HS256"] },
      ) as JWTPayload;
      if (decoded.token_use !== "access") throw new Error("Invalid token type");
    } catch (err: any) {
      process.stderr.write(
        `[HTTP_REJECT] Invalid JWT: ${inspect(err, { depth: null })}\n`,
      );
      res.statusCode = 401;
      res.end(
        JSON.stringify({ error: "Unauthorized: Invalid or expired token." }),
      );
      return;
    }

    let body: ScanRequestDTO;
    try {
      const rawBody = await new Promise<string>((resolve, reject) => {
        const chunks: Buffer[] = [];
        let totalBytes = 0;
        const maxBytes = 1024 * 1024;
        req.on("data", (chunk: Buffer | string) => {
          let buf: Buffer;
          try {
            buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
          } catch (bufErr) {
            process.stderr.write(
              `[HTTP_REJECT] Failed converting a request body chunk to a Buffer in claude scanRepo: ${inspect(bufErr, { depth: null })}\n`,
            );
            req.destroy(
              bufErr instanceof Error ? bufErr : new Error(String(bufErr)),
            );
            return;
          }
          totalBytes += buf.length;
          if (totalBytes > maxBytes) {
            req.destroy(new Error("PAYLOAD_TOO_LARGE"));
            return;
          }
          chunks.push(buf);
        });
        req.on("end", () => {
          resolve(Buffer.concat(chunks).toString("utf8"));
        });
        req.on("error", (streamErr) => {
          reject(streamErr);
        });
        req.on("close", () => {
          if (!req.readableEnded) {
            reject(new Error("REQUEST_STREAM_CLOSED_EARLY"));
          }
        });
        req.resume();
      });
      body = JSON.parse(rawBody) as ScanRequestDTO;
    } catch (err: any) {
      if (res.headersSent) return;
      process.stderr.write(
        `[HTTP_REJECT] Body Read / Invalid JSON Body: ${inspect(err, { depth: null })}\n`,
      );
      if ((err as Error)?.message === "PAYLOAD_TOO_LARGE") {
        res.statusCode = 413;
        res.end(
          JSON.stringify({
            error: "Payload too large. Max 1MB allowed for JSON.",
          }),
        );
        return;
      }
      res.statusCode = 400;
      res.end(JSON.stringify({ error: "Invalid JSON body payload." }));
      return;
    }

    if (!body.targetUrl || body.targetUrl.trim() === "") {
      res.statusCode = 400;
      res.end(
        JSON.stringify({
          error: "Target Git Repository URL is strictly required.",
        }),
      );
      return;
    }

    if (!/^https?:\/\//i.test(body.targetUrl)) {
      body.targetUrl = `https://${body.targetUrl.trim()}`;
    }

    try {
      const parsedUrl = new URL(body.targetUrl);
      if (parsedUrl.protocol !== "http:" && parsedUrl.protocol !== "https:") {
        res.statusCode = 400;
        res.end(
          JSON.stringify({
            error: "Invalid protocol. Only HTTP and HTTPS are supported.",
          }),
        );
        return;
      }

      const hostLower = parsedUrl.hostname.toLowerCase();
      if (hostLower !== "github.com" && hostLower !== "www.github.com") {
        res.statusCode = 400;
        res.end(
          JSON.stringify({ error: "Must be a valid GitHub repository URL." }),
        );
        return;
      }
    } catch (err: any) {
      process.stderr.write(
        `[HTTP_REJECT] Malformed URL ${JSON.stringify(body.targetUrl)}: ${inspect(err, { depth: null })}\n`,
      );
      res.statusCode = 400;
      res.end(
        JSON.stringify({ error: "Malformed URL provided. Cannot scan." }),
      );
      return;
    }

    let keyType: "global" | "personal" = "global";

    try {
      const keyCheckSql = `
        SELECT
          u.role,
          u.claude_api_key,
          u.has_system_ai_access,
          u.prefer_system_ai_key,
          (SELECT allow_global_claude FROM system_settings WHERE id = 1) AS allow_global_claude
        FROM users u
        WHERE u.id = $1
      `;
      const keyRes = await pool.query(keyCheckSql, [decoded.id]);

      if (keyRes.rows.length === 0) {
        process.stderr.write(
          `[HTTP_SHIELD] Rejected: User ID ${decoded.id} not found in database.\n`,
        );
        res.statusCode = 404;
        res.end(JSON.stringify({ error: "User record not found." }));
        return;
      }

      const userData = keyRes.rows[0];
      const hasPersonalKey =
        userData.claude_api_key && userData.claude_api_key.trim() !== "";
      const hasGlobalAccess = userData.allow_global_claude === true;
      const hasIndividualAiAccess = userData.has_system_ai_access === true;
      const isAdmin =
        userData.role === "admin" || userData.role === "super_admin";
      const isSystemAllowed =
        isAdmin || hasGlobalAccess || hasIndividualAiAccess;

      if (
        !isAdmin &&
        !hasPersonalKey &&
        !hasGlobalAccess &&
        !hasIndividualAiAccess
      ) {
        process.stderr.write(
          `[HTTP_SHIELD] Rejected standard user ${decoded.id}: No BYOK Claude key configured and global/individual access is denied.\n`,
        );
        res.statusCode = 403;
        res.end(
          JSON.stringify({
            error:
              "Access Denied: You do not have permission to use the system AI engine. You must configure a valid Claude API key in your Account Settings.",
          }),
        );
        return;
      }

      if (userData.prefer_system_ai_key === true && isSystemAllowed) {
        keyType = "global";
      } else if (hasPersonalKey) {
        keyType = "personal";
      } else if (isAdmin) {
        keyType = "global";
      } else if (hasGlobalAccess || hasIndividualAiAccess) {
        keyType = "global";
      }
    } catch (dbErr: any) {
      process.stderr.write(
        `[HTTP_CRASH] Failed to check user API key status: ${inspect(dbErr, { depth: null })}\n`,
      );
      res.statusCode = 500;
      res.end(
        JSON.stringify({ error: "Database error during key validation." }),
      );
      return;
    }

    const claudeActiveCounts = getActiveClaudeScanCounts(decoded.id);
    const geminiActiveCounts = getActiveGeminiScanCounts(decoded.id);
    const combinedUserActive =
      claudeActiveCounts.userActive + geminiActiveCounts.userActive;
    const combinedGlobalActive =
      claudeActiveCounts.globalActive + geminiActiveCounts.globalActive;

    if (combinedUserActive >= MAX_CONCURRENT_SCANS_PER_USER) {
      process.stderr.write(
        `[HTTP_SHIELD] Rejected user ${decoded.id}: already has ${combinedUserActive} combined in-process scans running (max ${MAX_CONCURRENT_SCANS_PER_USER}).\n`,
      );
      res.statusCode = 429;
      res.end(
        JSON.stringify({
          error: `You already have ${combinedUserActive} scan(s) in progress. Wait for one to finish before starting another.`,
        }),
      );
      return;
    }

    if (combinedGlobalActive >= MAX_GLOBAL_CONCURRENT_SCANS) {
      process.stderr.write(
        `[HTTP_SHIELD] Rejected user ${decoded.id}: server already running ${combinedGlobalActive} combined in-process scans (max ${MAX_GLOBAL_CONCURRENT_SCANS}).\n`,
      );
      res.statusCode = 503;
      res.end(
        JSON.stringify({
          error:
            "The scan engine is at capacity. Please try again in a few minutes.",
        }),
      );
      return;
    }

    try {
      const concurrentUserScansSql = `SELECT COUNT(*) FROM scan_reports WHERE scanned_by = $1 AND status IN ('pending', 'processing');`;
      const concurrentUserScansRes = await pool.query(concurrentUserScansSql, [
        decoded.id,
      ]);
      const concurrentUserScansCount = parseInt(
        concurrentUserScansRes.rows[0].count,
        10,
      );

      if (concurrentUserScansCount >= MAX_CONCURRENT_SCANS_PER_USER) {
        process.stderr.write(
          `[HTTP_SHIELD] Rejected user ${decoded.id}: already has ${concurrentUserScansCount} scans running (max ${MAX_CONCURRENT_SCANS_PER_USER}).\n`,
        );
        res.statusCode = 429;
        res.end(
          JSON.stringify({
            error: `You already have ${concurrentUserScansCount} scan(s) in progress. Wait for one to finish before starting another.`,
          }),
        );
        return;
      }

      const concurrentGlobalScansSql = `SELECT COUNT(*) FROM scan_reports WHERE status IN ('pending', 'processing');`;
      const concurrentGlobalScansRes = await pool.query(
        concurrentGlobalScansSql,
      );
      const concurrentGlobalScansCount = parseInt(
        concurrentGlobalScansRes.rows[0].count,
        10,
      );

      if (concurrentGlobalScansCount >= MAX_GLOBAL_CONCURRENT_SCANS) {
        process.stderr.write(
          `[HTTP_SHIELD] Rejected user ${decoded.id}: server already running ${concurrentGlobalScansCount} scans (max ${MAX_GLOBAL_CONCURRENT_SCANS}).\n`,
        );
        res.statusCode = 503;
        res.end(
          JSON.stringify({
            error:
              "The scan engine is at capacity. Please try again in a few minutes.",
          }),
        );
        return;
      }
    } catch (concurrencyErr: any) {
      process.stderr.write(
        `[HTTP_CRASH] Failed to check scan concurrency limits: ${inspect(concurrencyErr, { depth: null })}\n`,
      );
      res.statusCode = 500;
      res.end(
        JSON.stringify({ error: "Database error during scan limit check." }),
      );
      return;
    }

    try {
      const dailyScanKey = `ratelimit:scan:user:${decoded.id}`;
      await redisClient.set(dailyScanKey, 0, { nx: true, ex: 86400 });
      const dailyScanCount = await redisClient.incr(dailyScanKey);

      if (dailyScanCount > SCAN_LIMIT_PER_USER_PER_DAY) {
        process.stderr.write(
          `[HTTP_SHIELD] Rejected user ${decoded.id}: exceeded ${SCAN_LIMIT_PER_USER_PER_DAY} scans/day limit.\n`,
        );
        res.statusCode = 429;
        res.end(
          JSON.stringify({
            error: `You have started too many scans today. Limit is ${SCAN_LIMIT_PER_USER_PER_DAY} per day. Try again tomorrow.`,
          }),
        );
        return;
      }
    } catch (rateLimitErr: any) {
      process.stderr.write(
        `[HTTP_RATE_LIMIT_WARN] Scan rate limiter failed, allowing request through: ${inspect(rateLimitErr, { depth: null })}\n`,
      );
    }

    let resolvedModel: ClaudeModelId = DEFAULT_CLAUDE_MODEL;
    if (body.model && VALID_CLAUDE_MODELS.includes(body.model as any)) {
      resolvedModel = body.model;
    }

    try {
      const report = await claudeService.initializeReport(
        body.targetUrl,
        "repo",
        decoded.id,
        resolvedModel,
        keyType,
      );

      res.statusCode = 202;
      res.end(
        JSON.stringify({
          message: "Git Repository Scan initialized. Processing in background.",
          reportId: report.id,
        }),
      );

      claudeService
        .runBackgroundRepoScan(
          report.id,
          body.targetUrl,
          decoded.id,
          resolvedModel,
        )
        .catch((workerErr: any) => {
          process.stderr.write(
            `[FATAL_WORKER_ESCAPE] Git Worker failed to contain error: ${inspect(workerErr, { depth: null })}\n`,
          );
        });
    } catch (err: any) {
      process.stderr.write(
        `[HTTP_CRASH] Failed to initialize DB report: ${inspect(err, { depth: null })}\n`,
      );
      res.statusCode = 500;
      res.end(
        JSON.stringify({
          error: "Failed to initialize scan engine database row.",
        }),
      );
    }
  },

  async getHistory(req: IncomingMessage, res: ServerResponse): Promise<void> {
    res.setHeader("Content-Type", "application/json");

    let parsedUrl: URL;
    try {
      parsedUrl = new URL(
        req.url || "",
        `http://${req.headers.host || "localhost"}`,
      );
    } catch (urlErr) {
      process.stderr.write(
        `[CLAUDE_URL_PARSE] Failed to parse the request URL ${JSON.stringify(req.url)} in getHistory: ${inspect(urlErr, { depth: null })}\n`,
      );
      throw urlErr;
    }
    const rawPage = parseInt(parsedUrl.searchParams.get("page") || "1", 10);
    const page = Number.isNaN(rawPage) || rawPage < 1 ? 1 : rawPage;
    const rawLimit = parseInt(parsedUrl.searchParams.get("limit") || "10", 10);
    const limit =
      Number.isNaN(rawLimit) || rawLimit < 1 ? 10 : Math.min(rawLimit, 50);
    const type = parsedUrl.searchParams.get("type") || "all";
    const timeframe = parsedUrl.searchParams.get("timeframe") || "all";

    process.stdout.write(
      `\n[HTTP] GET ${JSON.stringify(req.url)} initialized (Page: ${page}, Type: ${JSON.stringify(type)}, Time: ${JSON.stringify(timeframe)})\n`,
    );

    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith("Bearer ")) {
      res.statusCode = 401;
      res.end(JSON.stringify({ error: "Unauthorized." }));
      return;
    }

    let decoded: JWTPayload;
    try {
      decoded = jwt.verify(
        authHeader.split(" ")[1] as string,
        ACCESS_TOKEN_SECRET as string,
        { algorithms: ["HS256"] },
      ) as JWTPayload;
      if (decoded.token_use !== "access") throw new Error("Invalid token type");
    } catch (err: any) {
      process.stderr.write(
        `[HTTP_REJECT] Invalid JWT: ${inspect(err, { depth: null })}\n`,
      );
      res.statusCode = 401;
      res.end(JSON.stringify({ error: "Unauthorized token." }));
      return;
    }

    try {
      const history = await claudeService.getReportsHistory(
        decoded.id,
        page,
        limit,
        type,
        timeframe,
      );
      res.statusCode = 200;
      res.end(
        JSON.stringify({
          message: "History retrieved",
          data: history.data,
          meta: history.meta,
        }),
      );
    } catch (err: any) {
      process.stderr.write(
        `[HTTP_CRASH] Failed fetching history: ${inspect(err, { depth: null })}\n`,
      );
      res.statusCode = 500;
      res.end(
        JSON.stringify({ error: "Internal error retrieving report history." }),
      );
    }
  },

  async getReport(
    req: IncomingMessage,
    res: ServerResponse,
    reportId: string,
  ): Promise<void> {
    res.setHeader("Content-Type", "application/json");

    let parsedUrl: URL;
    try {
      parsedUrl = new URL(
        req.url || "",
        `http://${req.headers.host || "localhost"}`,
      );
    } catch (urlErr) {
      process.stderr.write(
        `[CLAUDE_URL_PARSE] Failed to parse the request URL ${JSON.stringify(req.url)} in getReport: ${inspect(urlErr, { depth: null })}\n`,
      );
      throw urlErr;
    }
    const rawPage = parseInt(parsedUrl.searchParams.get("page") || "1", 10);
    const page = Number.isNaN(rawPage) || rawPage < 1 ? 1 : rawPage;
    const rawLimit = parseInt(parsedUrl.searchParams.get("limit") || "10", 10);
    const limit =
      Number.isNaN(rawLimit) || rawLimit < 1 ? 10 : Math.min(rawLimit, 50);

    process.stdout.write(
      `\n[HTTP] GET ${JSON.stringify(req.url)} initialized (Report: ${JSON.stringify(reportId)}, Page: ${page})\n`,
    );

    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith("Bearer ")) {
      res.statusCode = 401;
      res.end(JSON.stringify({ error: "Unauthorized." }));
      return;
    }

    let decoded: JWTPayload;
    try {
      decoded = jwt.verify(
        authHeader.split(" ")[1] as string,
        ACCESS_TOKEN_SECRET as string,
        { algorithms: ["HS256"] },
      ) as JWTPayload;
      if (decoded.token_use !== "access") throw new Error("Invalid token type");
    } catch (err: any) {
      process.stderr.write(
        `[HTTP_REJECT] Invalid JWT: ${inspect(err, { depth: null })}\n`,
      );
      res.statusCode = 401;
      res.end(JSON.stringify({ error: "Unauthorized token." }));
      return;
    }

    try {
      const payload = await claudeService.getSingleReportData(
        reportId,
        decoded.id,
        page,
        limit,
      );
      if (!payload.report) {
        res.statusCode = 404;
        res.end(
          JSON.stringify({ error: "Report not found or access denied." }),
        );
        return;
      }

      res.statusCode = 200;
      res.end(
        JSON.stringify({ message: "Report details retrieved", data: payload }),
      );
    } catch (err: any) {
      process.stderr.write(
        `[HTTP_CRASH] Failed fetching report details: ${inspect(err, { depth: null })}\n`,
      );
      res.statusCode = 500;
      res.end(
        JSON.stringify({
          error: "Internal error retrieving specific report details.",
        }),
      );
    }
  },

  async testConnection(
    req: IncomingMessage,
    res: ServerResponse,
  ): Promise<void> {
    res.setHeader("Content-Type", "application/json");

    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith("Bearer ")) {
      res.statusCode = 401;
      res.end(JSON.stringify({ error: "Unauthorized: Missing token." }));
      return;
    }

    let decoded: JWTPayload;
    try {
      decoded = jwt.verify(
        authHeader.split(" ")[1] as string,
        ACCESS_TOKEN_SECRET as string,
        { algorithms: ["HS256"] },
      ) as JWTPayload;
      if (decoded.token_use !== "access") throw new Error("Invalid token type");
    } catch (err: any) {
      process.stderr.write(
        `[HTTP_REJECT] Invalid JWT: ${inspect(err, { depth: null })}\n`,
      );
      res.statusCode = 401;
      res.end(JSON.stringify({ error: "Unauthorized token." }));
      return;
    }

    try {
      const testConnectionKey = `ratelimit:test-connection:user:${decoded.id}`;
      await redisClient.set(testConnectionKey, 0, { nx: true, ex: 3600 });
      const testConnectionCount = await redisClient.incr(testConnectionKey);

      if (testConnectionCount > TEST_CONNECTION_LIMIT_PER_USER_PER_HOUR) {
        process.stderr.write(
          `[HTTP_SHIELD] Rejected user ${decoded.id}: exceeded ${TEST_CONNECTION_LIMIT_PER_USER_PER_HOUR} connection tests/hour limit.\n`,
        );
        res.statusCode = 429;
        res.end(
          JSON.stringify({
            success: false,
            error: `Too many connection tests. Limit is ${TEST_CONNECTION_LIMIT_PER_USER_PER_HOUR} per hour.`,
          }),
        );
        return;
      }
    } catch (rateLimitErr: any) {
      process.stderr.write(
        `[HTTP_RATE_LIMIT_WARN] Test-connection rate limiter failed, allowing request through: ${inspect(rateLimitErr, { depth: null })}\n`,
      );
    }

    try {
      const telemetryData = await claudeService.testConnection(decoded.id);
      res.statusCode = 200;
      res.end(JSON.stringify(telemetryData));
    } catch (err: any) {
      process.stderr.write(
        `[HTTP_REJECT] Connection test failed: ${inspect(err, { depth: null })}\n`,
      );

      let providerReason = "";
      try {
        if (
          typeof err?.providerReason === "string" &&
          err.providerReason !== ""
        ) {
          providerReason = err.providerReason;
        } else if (typeof err?.status === "number") {
          if (
            typeof err?.error?.error?.message === "string" &&
            err.error.error.message !== ""
          ) {
            providerReason = err.error.error.message;
          } else if (
            typeof err?.error?.message === "string" &&
            err.error.message !== ""
          ) {
            providerReason = err.error.message;
          } else if (
            typeof err?.apiMessage === "string" &&
            err.apiMessage !== ""
          ) {
            providerReason = err.apiMessage;
          } else {
            providerReason = String(err?.message ?? "");
          }
        }
      } catch (reasonErr) {
        process.stderr.write(
          `[CLAUDE_TEST_REASON_ERR] Could not read the provider reason from the connection test error, continuing without it: ${inspect(reasonErr, { depth: null })}\n`,
        );
        providerReason = "";
      }
      providerReason = providerReason.trim().substring(0, 300);

      const connectionFailureDetails =
        providerReason !== ""
          ? "Could not verify the AI connection. The AI provider said: " +
            providerReason
          : "Could not verify the AI connection. Check that your API key is valid, or contact an administrator if you are relying on the system key.";

      res.statusCode = 400;
      res.end(
        JSON.stringify({
          success: false,
          error: "Connection failed.",
          details: connectionFailureDetails,
        }),
      );
    }
  },

  async cancelScan(
    req: IncomingMessage,
    res: ServerResponse,
    reportId: string,
  ): Promise<void> {
    res.setHeader("Content-Type", "application/json");
    process.stdout.write(
      `\n[HTTP] POST /api/v1/ai/claude/report/${JSON.stringify(reportId)}/cancel initialized\n`,
    );

    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith("Bearer ")) {
      process.stderr.write(`[HTTP_REJECT] Missing Bearer token.\n`);
      res.statusCode = 401;
      res.end(JSON.stringify({ error: "Unauthorized: Missing token." }));
      return;
    }

    let decoded: JWTPayload;
    try {
      decoded = jwt.verify(
        authHeader.split(" ")[1] as string,
        ACCESS_TOKEN_SECRET as string,
        { algorithms: ["HS256"] },
      ) as JWTPayload;
      if (decoded.token_use !== "access") throw new Error("Invalid token type");
    } catch (err: any) {
      process.stderr.write(
        `[HTTP_REJECT] Invalid JWT: ${inspect(err, { depth: null })}\n`,
      );
      res.statusCode = 401;
      res.end(
        JSON.stringify({ error: "Unauthorized: Invalid or expired token." }),
      );
      return;
    }

    try {
      const updateSql = `
        UPDATE scan_reports
        SET status = 'cancelled', status_message = 'Scan aborted by user.', updated_at = CURRENT_TIMESTAMP
        WHERE id = $1 AND scanned_by = $2 AND status IN ('pending', 'processing')
        RETURNING id;
      `;
      const updateRes = await pool.query(updateSql, [reportId, decoded.id]);

      if (updateRes.rows.length === 0) {
        process.stderr.write(
          `[HTTP_SHIELD] Cancel rejected: Report ${JSON.stringify(reportId)} not found, not owned by user ${decoded.id}, or already finished (not pending/processing).\n`,
        );
        res.statusCode = 409;
        res.end(
          JSON.stringify({
            error:
              "Report not found, not yours, or it already finished and can no longer be cancelled.",
          }),
        );
        return;
      }

      abortClaudeScan(reportId);

      process.stdout.write(
        `[HTTP_SUCCESS] Report ${JSON.stringify(reportId)} cancelled by user ${decoded.id}.\n`,
      );
      res.statusCode = 200;
      res.end(JSON.stringify({ message: "Scan cancelled successfully." }));
    } catch (err: any) {
      process.stderr.write(
        `[HTTP_CRASH] Failed to cancel report in database: ${inspect(err, { depth: null })}\n`,
      );
      res.statusCode = 500;
      res.end(
        JSON.stringify({ error: "Internal error while cancelling scan." }),
      );
    }
  },
};
