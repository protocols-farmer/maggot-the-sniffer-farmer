//src/features/ai/claude/claude.routes.ts
import type { IncomingMessage, ServerResponse } from "node:http";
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
    await claudeController.testConnection(req, res);
    return true;
  }

  if (pathname === "/api/v1/ai/claude/scan-url" && req.method === "POST") {
    await claudeController.scanUrl(req, res);
    return true;
  }

  if (pathname === "/api/v1/ai/claude/scan-repo" && req.method === "POST") {
    await claudeController.scanRepo(req, res);
    return true;
  }

  if (pathname === "/api/v1/ai/claude/history" && req.method === "GET") {
    await claudeController.getHistory(req, res);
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

    await claudeController.getReport(req, res, reportId);
    return true;
  }

  return false;
};
