//src/features/api.routes.ts

import type { IncomingMessage, ServerResponse } from "node:http";
import { inspect } from "node:util";
import { pool } from "../db/psql.js";
import { redisClient } from "../db/redis.js";
import { authRoutes } from "./auth/auth.routes.js";
import { adminRoutes } from "./admin/admin.routes.js";
import { geminiRoutes } from "./ai/gemini/gemini.routes.js";
import { claudeRoutes } from "./ai/claude/claude.routes.js";
import { reportsRoutes } from "./ai/reports/reports.routes.js";

export const apiRoutes = async ({
  req,
  res,
  pathname,
  parseURL,
}: {
  req: IncomingMessage;
  res: ServerResponse;
  pathname: string;
  parseURL: URL;
}): Promise<boolean> => {
  if (pathname === "/api/v1/health" && req.method === "GET") {
    try {
      await Promise.all([pool.query("SELECT 1"), redisClient.ping()]);

      res.statusCode = 200;
      res.setHeader("Content-Type", "application/json");
      res.end(
        JSON.stringify({
          status: "healthy",
          timestamp: new Date().toISOString(),
        }),
      );
    } catch (err: any) {
      process.stderr.write(
        `[HEALTH_CHECK_FAILURE] ${inspect(err, { depth: null })}\n`,
      );

      res.statusCode = 503;
      res.setHeader("Content-Type", "application/json");
      res.end(
        JSON.stringify({
          status: "unhealthy",
          error: "Core dependency failure",
        }),
      );
    }
    return true;
  }

  let authHandled = false;
  try {
    authHandled = await authRoutes({ req, res, pathname });
  } catch (err) {
    process.stderr.write(
      `[API_ROUTER_AUTH_ROUTES] authRoutes failed while handling ${req.method} ${pathname}: ${inspect(err, { depth: null })}\n`,
    );
    throw err;
  }
  if (authHandled) return true;

  let adminHandled = false;
  try {
    adminHandled = await adminRoutes({ req, res, pathname, parseURL });
  } catch (err) {
    process.stderr.write(
      `[API_ROUTER_ADMIN_ROUTES] adminRoutes failed while handling ${req.method} ${pathname}: ${inspect(err, { depth: null })}\n`,
    );
    throw err;
  }
  if (adminHandled) return true;

  let geminiHandled = false;
  try {
    geminiHandled = await geminiRoutes({ req, res, pathname });
  } catch (err) {
    process.stderr.write(
      `[API_ROUTER_GEMINI_ROUTES] geminiRoutes failed while handling ${req.method} ${pathname}: ${inspect(err, { depth: null })}\n`,
    );
    throw err;
  }
  if (geminiHandled) return true;
  let claudeHandled = false;
  try {
    claudeHandled = await claudeRoutes({ req, res, pathname });
  } catch (err) {
    process.stderr.write(
      `[API_ROUTER_CLAUDE_ROUTES] claudeRoutes failed while handling ${req.method} ${pathname}: ${inspect(err, { depth: null })}\n`,
    );
    throw err;
  }
  if (claudeHandled) return true;

  let reportsHandled = false;
  try {
    reportsHandled = await reportsRoutes({ req, res, pathname });
  } catch (err) {
    process.stderr.write(
      `[API_ROUTER_REPORTS_ROUTES] reportsRoutes failed while handling ${req.method} ${pathname}: ${inspect(err, { depth: null })}\n`,
    );
    throw err;
  }
  if (reportsHandled) return true;

  return false;
};
