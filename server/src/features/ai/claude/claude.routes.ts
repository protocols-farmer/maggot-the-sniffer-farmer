//src/features/ai/claude/claude.routes.ts
import type { IncomingMessage, ServerResponse } from "node:http";
import { inspect } from "node:util";
import { claudeController } from "./claude.controller.js";

export const claudeRoutes = async ({
  req,
  res,
  pathname,
}: {
  req: IncomingMessage;
  res: ServerResponse;
  pathname: string;
}): Promise<boolean> => {
  if (!pathname.startsWith("/api/v1/ai/claude")) return false;

  if (
    pathname === "/api/v1/ai/claude/test-connection" &&
    req.method === "GET"
  ) {
    try {
      await claudeController.testConnection(req, res);
    } catch (err) {
      process.stderr.write(
        `[CLAUDE_ROUTE_TEST_CONNECTION] claudeController.testConnection failed while handling ${req.method} ${pathname}: ${inspect(err, { depth: null })}\n`,
      );
      throw err;
    }
    return true;
  }

  if (pathname === "/api/v1/ai/claude/scan-url" && req.method === "POST") {
    try {
      await claudeController.scanUrl(req, res);
    } catch (err) {
      process.stderr.write(
        `[CLAUDE_ROUTE_SCAN_URL] claudeController.scanUrl failed while handling ${req.method} ${pathname}: ${inspect(err, { depth: null })}\n`,
      );
      throw err;
    }
    return true;
  }

  if (pathname === "/api/v1/ai/claude/scan-repo" && req.method === "POST") {
    try {
      await claudeController.scanRepo(req, res);
    } catch (err) {
      process.stderr.write(
        `[CLAUDE_ROUTE_SCAN_REPO] claudeController.scanRepo failed while handling ${req.method} ${pathname}: ${inspect(err, { depth: null })}\n`,
      );
      throw err;
    }
    return true;
  }

  if (pathname === "/api/v1/ai/claude/history" && req.method === "GET") {
    try {
      await claudeController.getHistory(req, res);
    } catch (err) {
      process.stderr.write(
        `[CLAUDE_ROUTE_GET_HISTORY] claudeController.getHistory failed while handling ${req.method} ${pathname}: ${inspect(err, { depth: null })}\n`,
      );
      throw err;
    }
    return true;
  }

  if (
    pathname.startsWith("/api/v1/ai/claude/report/") &&
    pathname.endsWith("/cancel") &&
    req.method === "POST"
  ) {
    const reportId = pathname
      .replace("/api/v1/ai/claude/report/", "")
      .replace("/cancel", "");

    const uuidRegex =
      /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
    if (!uuidRegex.test(reportId)) {
      process.stderr.write(
        `[HTTP_REJECT] Invalid Report ID format in Claude Router (Cancel): ${reportId}\n`,
      );
      res.setHeader("Content-Type", "application/json");
      res.statusCode = 400;
      res.end(JSON.stringify({ error: "Invalid report ID format requested." }));
      return true;
    }

    try {
      await claudeController.cancelScan(req, res, reportId);
    } catch (err) {
      process.stderr.write(
        `[CLAUDE_ROUTE_CANCEL_SCAN] claudeController.cancelScan failed while handling ${req.method} ${pathname}: ${inspect(err, { depth: null })}\n`,
      );
      throw err;
    }
    return true;
  }

  if (
    pathname.startsWith("/api/v1/ai/claude/report/") &&
    req.method === "GET"
  ) {
    const reportId = pathname.replace("/api/v1/ai/claude/report/", "");

    const uuidRegex =
      /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
    if (!uuidRegex.test(reportId)) {
      process.stderr.write(
        `[HTTP_REJECT] Invalid Report ID format in Claude Router: ${reportId}\n`,
      );
      res.setHeader("Content-Type", "application/json");
      res.statusCode = 400;
      res.end(JSON.stringify({ error: "Invalid report ID format requested." }));
      return true;
    }

    try {
      await claudeController.getReport(req, res, reportId);
    } catch (err) {
      process.stderr.write(
        `[CLAUDE_ROUTE_GET_REPORT] claudeController.getReport failed while handling ${req.method} ${pathname}: ${inspect(err, { depth: null })}\n`,
      );
      throw err;
    }
    return true;
  }

  return false;
};
