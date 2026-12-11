//src/app.ts
import type { IncomingMessage, ServerResponse } from "node:http";
import { inspect } from "node:util";
import { apiRoutes } from "./features/api.routes.js";
import { redisClient } from "./db/redis.js";
import { pool } from "./db/psql.js";
import jwt from "jsonwebtoken";
import type { JWTPayload } from "./features/auth/auth.types.js";
import {
  ACCESS_TOKEN_SECRET,
  CLIENT_URL,
  ALLOWED_ORIGINS,
  TRUSTED_PROXY_HOPS,
  IS_DEV,
} from "./config/env.js";
let hasWarnedForwardedHeaderIgnored = false;
let hasWarnedForwardedHeaderTooShort = false;

export const app = async (
  req: IncomingMessage,
  res: ServerResponse,
): Promise<void> => {
  const startTime = process.hrtime();
  let ip = req.socket.remoteAddress || "unknown_ip";
  const forwardedHeader = String(req.headers["x-forwarded-for"] || "");
  const forwardedEntries = forwardedHeader
    .split(",")
    .map((entry) => entry.trim())
    .filter((entry) => entry !== "");
  if (
    TRUSTED_PROXY_HOPS === 0 &&
    forwardedEntries.length > 0 &&
    !hasWarnedForwardedHeaderIgnored
  ) {
    hasWarnedForwardedHeaderIgnored = true;
    process.stderr.write(
      `[PROXY_CONFIG_WARN] Received X-Forwarded-For ${JSON.stringify(forwardedHeader)} but TRUSTED_PROXY_HOPS=0, so the header is ignored. If a reverse proxy is in front of Node, every user currently looks like the proxy IP (${ip}). Set TRUSTED_PROXY_HOPS to the number of proxies in front of Node.\n`,
    );
  }
  if (TRUSTED_PROXY_HOPS > 0) {
    const clientEntry =
      forwardedEntries[forwardedEntries.length - TRUSTED_PROXY_HOPS];
    if (clientEntry) {
      ip = clientEntry;
    } else if (!hasWarnedForwardedHeaderTooShort) {
      hasWarnedForwardedHeaderTooShort = true;
      process.stderr.write(
        `[PROXY_CONFIG_WARN] TRUSTED_PROXY_HOPS=${TRUSTED_PROXY_HOPS} but X-Forwarded-For has ${forwardedEntries.length} entries (${JSON.stringify(forwardedHeader)}). Falling back to the socket address ${ip}. Lower TRUSTED_PROXY_HOPS or check that the proxy forwards the header.\n`,
      );
    }
  }

  res.setHeader("Vary", "Origin");
  const origin = req.headers.origin || "";
  if (ALLOWED_ORIGINS.includes(origin)) {
    res.setHeader("Access-Control-Allow-Origin", origin);
  }
  res.setHeader("Access-Control-Allow-Credentials", "true");
  res.setHeader(
    "Access-Control-Allow-Methods",
    "POST, GET, PUT, DELETE, OPTIONS, PATCH",
  );
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
  res.setHeader(
    "Strict-Transport-Security",
    "max-age=63072000; includeSubDomains; preload",
  );

  res.setHeader(
    "Content-Security-Policy",
    `default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; connect-src 'self' ${CLIENT_URL.replace(/,/g, " ")}`,
  );

  res.on("finish", () => {
    try {
      const [seconds, nanoseconds] = process.hrtime(startTime);
      const durationInMs = (seconds * 1000 + nanoseconds / 1e6).toFixed(2);
      const log = {
        timestamp: new Date().toISOString(),
        method: req.method,
        url: req.url,
        status: res.statusCode,
        duration: `${durationInMs}ms`,
        ip: ip,
        userAgent: req.headers["user-agent"],
      };
      process.stdout.write(JSON.stringify(log) + "\n");
    } catch (logErr) {
      process.stderr.write(
        `[ACCESS_LOG_ERROR] Failed writing HTTP access log: ${inspect(logErr, { depth: null })}\n`,
      );
    }
  });

  if (req.method === "OPTIONS") {
    res.statusCode = 204;
    res.end();
    return;
  }

  const redisKey = `ratelimit:global:${ip}`;

  if (!IS_DEV) {
    try {
      await redisClient.set(redisKey, 0, { nx: true, ex: 60 });
      const currentCount = await redisClient.incr(redisKey);

      if (currentCount > 500) {
        res.statusCode = 429;
        res.setHeader("Content-Type", "application/json");
        res.end(JSON.stringify({ error: "Too many requests. Slow down bro." }));
        return;
      }
    } catch (err) {
      process.stderr.write(
        `[REDIS_NETWORK_WARN] Rate limiter bypassed due to offline status: ${inspect(err, { depth: null })}\n`,
      );
    }
  }

  const protocol = (req.socket as any).encrypted ? "https" : "http";
  const baseURL = `${protocol}://${req.headers.host || "localhost"}`;
  let parseURL: URL;
  try {
    parseURL = new URL(req.url || "/", baseURL);
  } catch (urlErr) {
    process.stderr.write(
      `[APP_URL_PARSE] Failed to parse request URL ${JSON.stringify(req.url)} against base ${JSON.stringify(baseURL)}: ${inspect(urlErr, { depth: null })}\n`,
    );
    throw urlErr;
  }
  const { pathname } = parseURL;

  let isMaintenance = "false";
  try {
    const maintenanceRes = await redisClient.get<string>("maintenance:status");
    isMaintenance = maintenanceRes || "false";
  } catch (err) {
    process.stderr.write(
      `[REDIS_NETWORK_WARN] Maintenance check bypassed due to offline status: ${inspect(err, { depth: null })}\n`,
    );
  }

  const isMaintenanceExempt =
    (pathname === "/api/v1/auth/login" && req.method === "POST") ||
    (pathname === "/api/v1/auth/refresh" && req.method === "POST") ||
    (pathname === "/api/v1/auth/logout" && req.method === "POST") ||
    (pathname === "/api/v1/auth/ban-check" && req.method === "GET") ||
    (pathname === "/api/v1/admin/maintenance" && req.method === "GET") ||
    (pathname === "/api/v1/health" && req.method === "GET");

  if (isMaintenance === "true" && !isMaintenanceExempt) {
    const authHeader = req.headers.authorization;
    let isSuperAdmin = false;

    if (authHeader?.startsWith("Bearer ")) {
      try {
        const token = authHeader.split(" ")[1];

        if (!token) throw new Error("Missing token string");

        const decoded = jwt.verify(token, ACCESS_TOKEN_SECRET as string, {
          algorithms: ["HS256"],
        }) as unknown as JWTPayload;

        if (decoded.token_use === "access" && decoded.id) {
          const roleRes = await pool.query(
            "SELECT role FROM users WHERE id = $1;",
            [decoded.id],
          );
          if (roleRes.rows[0]?.role === "super_admin") {
            isSuperAdmin = true;
          }
        }
      } catch (err) {
        process.stderr.write(
          `[MAINTENANCE] Token/Role Verify Error: ${inspect(err, { depth: null })}\n`,
        );
      }
    }

    if (!isSuperAdmin) {
      let message = "The Lab is undergoing critical updates.";

      try {
        const customMessage = await redisClient.get<string>(
          "maintenance:message",
        );
        if (customMessage) message = customMessage;
      } catch (err) {
        process.stderr.write(
          `[MAINTENANCE] Failed fetching custom maintenance message from Redis: ${inspect(err, { depth: null })}\n`,
        );
      }

      res.statusCode = 503;
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ error: "Maintenance Mode Active", message }));
      return;
    }
  }

  if (["POST", "PATCH", "PUT"].includes(req.method || "")) {
    const isAvatarUpload = pathname === "/api/v1/auth/upload-avatar";
    const maxBodyBytes = isAvatarUpload ? 1024 * 1024 + 65536 : 1024 * 1024;
    const contentLength = parseInt(req.headers["content-length"] || "0", 10);

    if (contentLength > maxBodyBytes) {
      res.statusCode = 413;
      res.setHeader("Content-Type", "application/json");
      res.end(
        JSON.stringify({
          error: isAvatarUpload
            ? "Payload too large. Max 1MB image allowed."
            : "Payload too large. Max 1MB allowed for JSON.",
        }),
      );
      return;
    }

    let receivedBytes = 0;
    let payloadLimitExceeded = false;
    req.on("data", (chunk: Buffer) => {
      receivedBytes += chunk.length;
      if (receivedBytes > maxBodyBytes && !payloadLimitExceeded) {
        payloadLimitExceeded = true;
        process.stderr.write(
          `[PAYLOAD_LIMIT] Rejected oversized stream on ${JSON.stringify(pathname)} (${receivedBytes} bytes > ${maxBodyBytes} bytes)\n`,
        );
        if (!res.headersSent) {
          res.statusCode = 413;
          res.setHeader("Content-Type", "application/json");
          res.end(
            JSON.stringify({
              error: isAvatarUpload
                ? "Payload too large. Max 1MB image allowed."
                : "Payload too large. Max 1MB allowed for JSON.",
            }),
          );
        }
        req.destroy();
      }
    });
    req.pause();
  }

  if (pathname === "/") {
    res.statusCode = 200;
    res.setHeader("Content-Type", "application/json");
    res.end(JSON.stringify({ message: "Rotten Lab API is Online" }));
    return;
  }

  try {
    const handled = await apiRoutes({ req, res, pathname, parseURL });
    if (!handled && !res.headersSent) {
      res.statusCode = 404;
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ error: "Route not found" }));
    }
  } catch (err) {
    process.stderr.write(
      JSON.stringify({
        level: "FATAL",
        context: "Request Handling Error",
        error: inspect(err, { depth: null }),
      }) + "\n",
    );
    if (!res.headersSent) {
      res.statusCode = 500;
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ error: "Internal Server Error" }));
    }
  }
};
