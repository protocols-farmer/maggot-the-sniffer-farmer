//src/features/ai/gemini/gemini.routes.ts
import type { IncomingMessage, ServerResponse } from "node:http";
import { geminiController } from "./gemini.controller.js";

export const geminiRoutes = async ({
  req,
  res,
  pathname,
}: {
  req: IncomingMessage;
  res: ServerResponse;
  pathname: string;
}): Promise<boolean> => {
  if (!pathname.startsWith("/api/v1/ai/gemini")) return false;

  if (
    pathname === "/api/v1/ai/gemini/test-connection" &&
    req.method === "GET"
  ) {
    await geminiController.testConnection(req, res);
    return true;
  }

  if (pathname === "/api/v1/ai/gemini/scan-url" && req.method === "POST") {
    await geminiController.scanUrl(req, res);
    return true;
  }

  if (pathname === "/api/v1/ai/gemini/scan-repo" && req.method === "POST") {
    await geminiController.scanRepo(req, res);
    return true;
  }

  if (pathname === "/api/v1/ai/gemini/history" && req.method === "GET") {
    await geminiController.getHistory(req, res);
    return true;
  }

  if (
    pathname.startsWith("/api/v1/ai/gemini/report/") &&
    pathname.endsWith("/cancel") &&
    req.method === "POST"
  ) {
    const reportId = pathname
      .replace("/api/v1/ai/gemini/report/", "")
      .replace("/cancel", "");

    const uuidRegex =
      /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
    if (!uuidRegex.test(reportId)) {
      process.stderr.write(
        `[HTTP_REJECT] Invalid Report ID format in Gemini Router (Cancel): ${reportId}\n`,
      );
      res.setHeader("Content-Type", "application/json");
      res.statusCode = 400;
      res.end(JSON.stringify({ error: "Invalid report ID format requested." }));
      return true;
    }

    await geminiController.cancelScan(req, res, reportId);
    return true;
  }

  if (
    pathname.startsWith("/api/v1/ai/gemini/report/") &&
    req.method === "GET"
  ) {
    const reportId = pathname.replace("/api/v1/ai/gemini/report/", "");

    const uuidRegex =
      /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
    if (!uuidRegex.test(reportId)) {
      process.stderr.write(
        `[HTTP_REJECT] Invalid Report ID format in Gemini Router: ${reportId}\n`,
      );
      res.setHeader("Content-Type", "application/json");
      res.statusCode = 400;
      res.end(JSON.stringify({ error: "Invalid report ID format requested." }));
      return true;
    }

    await geminiController.getReport(req, res, reportId);
    return true;
  }

  return false;
};
