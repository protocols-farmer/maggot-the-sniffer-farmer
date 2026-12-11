//src/features/ai/reports/reports.controller.ts
import type { IncomingMessage, ServerResponse } from "node:http";
import { inspect } from "node:util";
import jwt from "jsonwebtoken";
import { reportsService } from "./reports.service.js";
import type { JWTPayload } from "../../auth/auth.types.js";
import type { ChatMessageRequestDTO } from "./reports.types.js";
import {
  ACCESS_TOKEN_SECRET,
  CHAT_LIMIT_PER_USER_PER_HOUR,
} from "../../../config/env.js";
import { redisClient } from "../../../db/redis.js";

const UUID_REGEX =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export const reportsController = {
  async downloadPdf(
    req: IncomingMessage,
    res: ServerResponse,
    reportId: string,
  ): Promise<void> {
    process.stdout.write(
      `\n[HTTP] GET /api/v1/reports/${JSON.stringify(reportId)}/pdf initialized\n`,
    );

    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith("Bearer ")) {
      process.stderr.write(`[HTTP_REJECT] Missing Bearer token.\n`);
      res.setHeader("Content-Type", "application/json");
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
      res.setHeader("Content-Type", "application/json");
      res.statusCode = 401;
      res.end(
        JSON.stringify({ error: "Unauthorized: Invalid or expired token." }),
      );
      return;
    }

    try {
      const pdfBuffer = await reportsService.generateReportPdf(
        reportId,
        decoded.id,
      );

      if (!pdfBuffer) {
        res.setHeader("Content-Type", "application/json");
        res.statusCode = 404;
        res.end(
          JSON.stringify({ error: "Report not found or access denied." }),
        );
        return;
      }

      process.stdout.write(
        `[HTTP_SUCCESS] Streaming binary PDF Buffer (${pdfBuffer.length} bytes) to client network pipe.\n`,
      );

      res.setHeader("Content-Type", "application/pdf");
      res.setHeader(
        "Content-Disposition",
        `attachment; filename="Security_Audit_Report_${reportId.substring(0, 8)}.pdf"`,
      );
      res.setHeader("Content-Length", pdfBuffer.length);
      res.statusCode = 200;

      res.end(pdfBuffer);
    } catch (err: any) {
      process.stderr.write(
        `[HTTP_CRASH] Failed to generate PDF in controller: ${inspect(err, { depth: null })}\n`,
      );
      res.setHeader("Content-Type", "application/json");
      res.statusCode = 500;
      res.end(
        JSON.stringify({
          error:
            "Internal server error occurred while rendering the PDF document.",
        }),
      );
    }
  },

  async getChatHistory(
    req: IncomingMessage,
    res: ServerResponse,
    reportId: string,
  ): Promise<void> {
    process.stdout.write(
      `\n[HTTP] GET /api/v1/reports/${JSON.stringify(reportId)}/chat initialized\n`,
    );
    res.setHeader("Content-Type", "application/json");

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
      res.end(JSON.stringify({ error: "Unauthorized token." }));
      return;
    }

    let url: URL;
    try {
      url = new URL(
        req.url || "",
        `http://${req.headers.host || "localhost"}`,
      );
    } catch (urlErr) {
      process.stderr.write(
        `[REPORTS_URL_PARSE] Failed to parse the request URL ${JSON.stringify(req.url)} in getChatHistory: ${inspect(urlErr, { depth: null })}\n`,
      );
      throw urlErr;
    }
    const findingId = url.searchParams.get("findingId");

    if (!findingId || findingId.trim() === "") {
      process.stderr.write(
        `[HTTP_REJECT] Missing findingId query parameter.\n`,
      );
      res.statusCode = 400;
      res.end(
        JSON.stringify({
          error: "findingId query parameter is strictly required for chat.",
        }),
      );
      return;
    }

    if (!UUID_REGEX.test(findingId.trim())) {
      process.stderr.write(
        `[HTTP_REJECT] Invalid findingId UUID format in query: ${JSON.stringify(findingId)}\n`,
      );
      res.statusCode = 400;
      res.end(
        JSON.stringify({
          error: "Invalid findingId format. Must be a valid UUID.",
        }),
      );
      return;
    }

    try {
      const history = await reportsService.getChatHistory(
        reportId,
        decoded.id,
        findingId.trim(),
      );
      res.statusCode = 200;
      res.end(JSON.stringify({ history }));
    } catch (err: any) {
      process.stderr.write(
        `[HTTP_CRASH] Failed fetching chat history in controller: ${inspect(err, { depth: null })}\n`,
      );
      res.statusCode = 500;
      res.end(JSON.stringify({ error: "Internal server error." }));
    }
  },

  async sendMessage(
    req: IncomingMessage,
    res: ServerResponse,
    reportId: string,
  ): Promise<void> {
    process.stdout.write(
      `\n[HTTP] POST /api/v1/reports/${JSON.stringify(reportId)}/chat initialized\n`,
    );
    res.setHeader("Content-Type", "application/json");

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
      res.end(JSON.stringify({ error: "Unauthorized token." }));
      return;
    }

    let body: ChatMessageRequestDTO;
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
              `[HTTP_REJECT] Failed converting a request body chunk to a Buffer in reports sendMessage: ${inspect(bufErr, { depth: null })}\n`,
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
      body = JSON.parse(rawBody) as ChatMessageRequestDTO;
    } catch (err: any) {
      process.stderr.write(
        `[HTTP_REJECT] Body Read / Invalid JSON body: ${inspect(err, { depth: null })}\n`,
      );
      if (res.headersSent) return;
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

    if (typeof body.message !== "string" || body.message.trim() === "") {
      process.stderr.write(`[HTTP_REJECT] Empty message payload.\n`);
      res.statusCode = 400;
      res.end(JSON.stringify({ error: "Message cannot be empty." }));
      return;
    }

    if (body.message.length > 4000) {
      process.stderr.write(
        `[HTTP_REJECT] Chat message exceeded 4000 chars (${body.message.length} chars) from user ${decoded.id}.\n`,
      );
      res.statusCode = 400;
      res.end(
        JSON.stringify({
          error:
            "Message is too long. Maximum allowed length is 4000 characters.",
        }),
      );
      return;
    }

    if (typeof body.findingId !== "string" || body.findingId.trim() === "") {
      process.stderr.write(`[HTTP_REJECT] Missing findingId in payload.\n`);
      res.statusCode = 400;
      res.end(
        JSON.stringify({
          error: "findingId payload is strictly required for chat.",
        }),
      );
      return;
    }

    if (!UUID_REGEX.test(body.findingId.trim())) {
      process.stderr.write(
        `[HTTP_REJECT] Invalid findingId UUID format in payload: ${JSON.stringify(body.findingId)}\n`,
      );
      res.statusCode = 400;
      res.end(
        JSON.stringify({
          error: "Invalid findingId format. Must be a valid UUID.",
        }),
      );
      return;
    }

    if (
      body.selectedModel !== undefined &&
      body.selectedModel !== null &&
      typeof body.selectedModel !== "string"
    ) {
      res.statusCode = 400;
      res.end(JSON.stringify({ error: "selectedModel must be a string." }));
      return;
    }

    try {
      const chatKey = `ratelimit:chat:user:${decoded.id}`;
      await redisClient.set(chatKey, 0, { nx: true, ex: 3600 });
      const chatCount = await redisClient.incr(chatKey);

      if (chatCount > CHAT_LIMIT_PER_USER_PER_HOUR) {
        process.stderr.write(
          `[HTTP_SHIELD] Rejected user ${decoded.id}: exceeded ${CHAT_LIMIT_PER_USER_PER_HOUR} chat messages/hour limit.\n`,
        );
        res.statusCode = 429;
        res.end(
          JSON.stringify({
            error: `Too many chat messages. Limit is ${CHAT_LIMIT_PER_USER_PER_HOUR} per hour.`,
          }),
        );
        return;
      }
    } catch (rateLimitErr: any) {
      process.stderr.write(
        `[HTTP_RATE_LIMIT_WARN] Chat rate limiter failed, allowing request through: ${inspect(rateLimitErr, { depth: null })}\n`,
      );
    }

    try {
      const aiResponse = await reportsService.processChatMessage(
        reportId,
        decoded.id,
        body.message,
        body.findingId.trim(),
        body.selectedModel,
      );

      res.statusCode = 200;
      res.end(JSON.stringify(aiResponse));
    } catch (err: any) {
      if (err.message === "NOT_FOUND") {
        process.stderr.write(
          `[HTTP_REJECT] Chat report not found or unauthorized access: ${JSON.stringify(reportId)}: ${inspect(err, { depth: null })}\n`,
        );
        res.statusCode = 404;
        res.end(
          JSON.stringify({ error: "Report not found or access denied." }),
        );
        return;
      }

      if (err.message === "FINDING_NOT_FOUND") {
        process.stderr.write(
          `[HTTP_REJECT] Vulnerability context ID not found in report: ${inspect(err, { depth: null })}\n`,
        );
        res.statusCode = 404;
        res.end(
          JSON.stringify({ error: "Vulnerability finding context not found." }),
        );
        return;
      }

      if (err.message === "MODEL_MISMATCH") {
        process.stderr.write(
          `[HTTP_REJECT] Attempted to use conflicting or disallowed AI model: ${inspect(err, { depth: null })}\n`,
        );
        res.statusCode = 400;
        res.end(
          JSON.stringify({
            error:
              "Selected model is not allowed or does not match the AI provider used for this report.",
          }),
        );
        return;
      }

      if (err.message === "AI_API_FAILURE") {
        process.stderr.write(
          `[HTTP_REJECT] AI provider API failed to respond properly: ${inspect(err, { depth: null })}\n`,
        );
        res.statusCode = 502;
        if (typeof err.userMessage === "string" && err.userMessage !== "") {
          res.end(
            JSON.stringify({
              error: err.userMessage,
            }),
          );
        } else {
          res.end(
            JSON.stringify({
              error:
                "The AI provider (Gemini/Claude) failed to process the request. They might be experiencing downtime or rate limiting.",
            }),
          );
        }
        return;
      }

      if (err.message && err.message.includes("AI_CLIENT_NOT_CONFIGURED")) {
        process.stderr.write(
          `[HTTP_REJECT] AI client configuration missing in environment: ${inspect(err, { depth: null })}\n`,
        );
        res.statusCode = 500;
        res.end(
          JSON.stringify({
            error: "Server configuration error: AI provider keys are missing.",
          }),
        );
        return;
      }

      if (err.message && err.message.includes("MISSING_BYOK")) {
        process.stderr.write(
          `[HTTP_SHIELD] Rejected standard user chat message: ${inspect(err, { depth: null })}\n`,
        );
        res.statusCode = 403;
        res.end(
          JSON.stringify({
            error:
              "Access Denied: You do not have permission to use the system AI engine. You must configure a valid API key in your Account Settings to perform chats.",
          }),
        );
        return;
      }

      process.stderr.write(
        `[HTTP_CRASH] Unhandled exception processing AI chat message: ${inspect(err, { depth: null })}\n`,
      );
      res.statusCode = 500;
      res.end(
        JSON.stringify({
          error: "Internal server error communicating with AI.",
        }),
      );
    }
  },
};
