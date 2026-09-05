//src/features/ai/reports/reports.service.ts
import PDFDocument from "pdfkit";
import { pool } from "../../../db/psql.js";
import { GoogleGenAI } from "@google/genai";
import Anthropic from "@anthropic-ai/sdk";
import { setTimeout } from "node:timers/promises";
import type {
  DatabaseReportContext,
  DatabaseFindingContext,
  ReportChatSession,
} from "./reports.types.js";

const GEMINI_API_KEY = process.env["GEMINI_API_KEY"];
const ANTHROPIC_API_KEY = process.env["ANTHROPIC_API_KEY"];

if (!GEMINI_API_KEY) {
  process.stderr.write(
    "[WARNING] GEMINI_API_KEY environment variable is not assigned. Default admin Gemini chats will fail unless a BYOK key is provided.\n",
  );
}
if (!ANTHROPIC_API_KEY) {
  process.stderr.write(
    "[WARNING] ANTHROPIC_API_KEY environment variable is not assigned. Default admin Claude chats will fail unless a BYOK key is provided.\n",
  );
}

const globalGeminiClient = GEMINI_API_KEY
  ? new GoogleGenAI({ apiKey: GEMINI_API_KEY })
  : null;
const globalAnthropicClient = ANTHROPIC_API_KEY
  ? new Anthropic({ apiKey: ANTHROPIC_API_KEY })
  : null;

export const reportsService = {
  async generateReportPdf(
    reportId: string,
    adminId: string,
  ): Promise<Buffer | null> {
    process.stdout.write(
      `[REPORTS_DB] Fetching scan report details for PDF Generation. ID: ${reportId}\n`,
    );

    let reportRes;
    try {
      const reportSql = `SELECT id, target_url, scan_type, ai_provider, ai_model, status, scanned_by, created_at FROM scan_reports WHERE id = $1 AND scanned_by = $2;`;
      reportRes = await pool.query(reportSql, [reportId, adminId]);
    } catch (dbErr: any) {
      process.stderr.write(
        `[FATAL_DB_ERROR] Failed fetching report details for PDF. Report ID: ${reportId}, Admin ID: ${adminId}. Error: ${dbErr.message}\nStack: ${dbErr.stack}\n`,
      );
      process.stderr.write(
        `[RAW_ERROR_DUMP] ${JSON.stringify(dbErr, Object.getOwnPropertyNames(dbErr), 2)}\n`,
      );
      throw dbErr;
    }

    if (reportRes.rows.length === 0) {
      process.stderr.write(
        `[REPORTS_DB_MISS] Report not found or unauthorized for PDF generation.\n`,
      );
      return null;
    }
    const report = reportRes.rows[0] as DatabaseReportContext;

    let findingsRes;
    try {
      const findingsSql = `
        SELECT vulnerability_name, severity, file_path, code_snippet, ai_explanation, how_to_trigger, ai_fix_suggestion 
        FROM scan_findings 
        WHERE report_id = $1 
        ORDER BY CASE severity 
          WHEN 'Critical' THEN 1 
          WHEN 'High' THEN 2 
          WHEN 'Medium' THEN 3 
          WHEN 'Low' THEN 4 
          ELSE 5 
        END;
      `;
      findingsRes = await pool.query(findingsSql, [reportId]);
    } catch (dbErr: any) {
      process.stderr.write(
        `[FATAL_DB_ERROR] Failed fetching findings for PDF. Report ID: ${reportId}. Error: ${dbErr.message}\nStack: ${dbErr.stack}\n`,
      );
      process.stderr.write(
        `[RAW_ERROR_DUMP] ${JSON.stringify(dbErr, Object.getOwnPropertyNames(dbErr), 2)}\n`,
      );
      throw dbErr;
    }
    const findings = findingsRes.rows as DatabaseFindingContext[];

    return new Promise((resolve, reject) => {
      try {
        process.stdout.write(
          `[PDF_ENGINE] Initializing PDFKit Document engine...\n`,
        );

        const doc = new PDFDocument({ margin: 50, size: "A4" });
        const buffers: Buffer[] = [];

        doc.on("data", (chunk) => buffers.push(chunk));
        doc.on("end", () => {
          process.stdout.write(
            `[PDF_ENGINE_SUCCESS] Document finalized into memory.\n`,
          );
          resolve(Buffer.concat(buffers));
        });
        doc.on("error", (err) => {
          process.stderr.write(
            `[PDF_STREAM_ERROR] Chunk compilation failed during PDF generation: ${err.message}\n`,
          );
          reject(err);
        });

        const stripMarkdown = (text: string | null) => {
          if (!text) return "N/A";
          return text
            .replace(/\*\*/g, "")
            .replace(/\*/g, "")
            .replace(/```[\w]*\n/g, "")
            .replace(/```/g, "")
            .replace(/`/g, "")
            .trim();
        };

        doc
          .fontSize(22)
          .font("Helvetica-Bold")
          .text("Application Security Audit", { align: "center" });
        doc.moveDown(0.5);

        doc
          .fontSize(12)
          .font("Helvetica")
          .text(`Target Root: ${report.target_url}`, { align: "center" });
        doc.text(`Engine Vector: ${report.scan_type.toUpperCase()}`, {
          align: "center",
        });
        doc.text(`LLM Analyst: ${report.ai_provider} (${report.ai_model})`, {
          align: "center",
        });
        doc.text(`Timestamp: ${new Date(report.created_at).toLocaleString()}`, {
          align: "center",
        });
        doc.moveDown(2);

        doc.fontSize(16).font("Helvetica-Bold").text("Executive Summary");
        doc.moveTo(50, doc.y).lineTo(545, doc.y).stroke();
        doc.moveDown(1);

        doc
          .fontSize(12)
          .font("Helvetica")
          .text(`Total Vulnerabilities Identified: ${findings.length}`);
        doc.moveDown(2);

        if (findings.length === 0) {
          doc
            .fontSize(12)
            .font("Helvetica-Oblique")
            .text("No security anomalies detected during this sweep.");
        }

        for (let i = 0; i < findings.length; i++) {
          const f = findings[i]!;

          if (doc.y > 680) doc.addPage();

          doc
            .fontSize(14)
            .font("Helvetica-Bold")
            .text(`${i + 1}. ${f.vulnerability_name}`);

          let severityColor = "black";
          if (f.severity === "Critical") severityColor = "darkred";
          if (f.severity === "High") severityColor = "red";
          if (f.severity === "Medium") severityColor = "orange";
          if (f.severity === "Low") severityColor = "green";

          doc
            .fontSize(12)
            .font("Helvetica-Bold")
            .fillColor(severityColor)
            .text(`Severity: ${f.severity}`);
          doc.fillColor("black");
          doc.moveDown(0.5);

          doc
            .fontSize(10)
            .font("Helvetica-Bold")
            .text("File Path / Location: ");
          doc.font("Helvetica").text(f.file_path || "Unknown vector path");
          doc.moveDown(0.5);

          doc
            .fontSize(10)
            .font("Helvetica-Bold")
            .text("Root Cause Explanation: ");
          doc
            .font("Helvetica")
            .text(stripMarkdown(f.ai_explanation), { align: "justify" });
          doc.moveDown(0.5);

          doc
            .fontSize(10)
            .font("Helvetica-Bold")
            .text("Exploitation Concept: ");
          doc
            .font("Helvetica")
            .text(stripMarkdown(f.how_to_trigger), { align: "justify" });
          doc.moveDown(0.5);

          doc
            .fontSize(10)
            .font("Helvetica-Bold")
            .text("Remediation Strategy: ");
          doc
            .font("Helvetica")
            .text(stripMarkdown(f.ai_fix_suggestion), { align: "justify" });
          doc.moveDown(1.5);

          doc
            .moveTo(50, doc.y)
            .lineTo(545, doc.y)
            .strokeColor("#e0e0e0")
            .stroke();
          doc.strokeColor("black");
          doc.moveDown(1);
        }

        doc.end();
      } catch (pdfErr: any) {
        process.stderr.write(
          `[PDF_ENGINE_CRASH] Failed to compile document layout: ${pdfErr.message}\nStack: ${pdfErr.stack}\n`,
        );
        process.stderr.write(
          `[RAW_ERROR_DUMP] ${JSON.stringify(pdfErr, Object.getOwnPropertyNames(pdfErr), 2)}\n`,
        );
        reject(pdfErr);
      }
    });
  },

  async getChatHistory(
    reportId: string,
    userId: string,
    findingId: string,
  ): Promise<ReportChatSession[]> {
    process.stdout.write(
      `[CHAT_DB] Fetching isolated chat history for report: ${reportId}, finding: ${findingId}\n`,
    );
    try {
      const sql = `
        SELECT id, report_id, finding_id, user_id, role, message, created_at 
        FROM report_chats 
        WHERE report_id = $1 AND user_id = $2 AND finding_id = $3
        ORDER BY created_at ASC;
      `;
      const result = await pool.query(sql, [reportId, userId, findingId]);
      return result.rows as ReportChatSession[];
    } catch (err: any) {
      process.stderr.write(
        `[FATAL_DB_ERROR] Failed fetching chat history for report: ${reportId}, finding: ${findingId}. Error: ${err.message}\nStack: ${err.stack}\n`,
      );
      process.stderr.write(
        `[RAW_ERROR_DUMP] ${JSON.stringify(err, Object.getOwnPropertyNames(err), 2)}\n`,
      );
      throw err;
    }
  },

  async processChatMessage(
    reportId: string,
    userId: string,
    userMessage: string,
    findingId: string,
    selectedModel?: string,
  ): Promise<ReportChatSession> {
    process.stdout.write(
      `[CHAT_ENGINE] Processing new message for isolated finding: ${findingId} (RequestedModel: ${selectedModel || "Default"})\n`,
    );

    let reportRes;
    try {
      const reportSql = `SELECT target_url, ai_provider, scanned_by FROM scan_reports WHERE id = $1;`;
      reportRes = await pool.query(reportSql, [reportId]);
    } catch (err: any) {
      process.stderr.write(
        `[FATAL_DB_ERROR] Failed resolving report for report: ${reportId}. Error: ${err.message}\nStack: ${err.stack}\n`,
      );
      process.stderr.write(
        `[RAW_ERROR_DUMP] ${JSON.stringify(err, Object.getOwnPropertyNames(err), 2)}\n`,
      );
      throw err;
    }

    if (
      reportRes.rows.length === 0 ||
      reportRes.rows[0].scanned_by !== userId
    ) {
      process.stderr.write(
        `[CHAT_AUTH_ERROR] Report ${reportId} not found or user ${userId} does not own it.\n`,
      );
      throw new Error("NOT_FOUND");
    }

    const { target_url, ai_provider } = reportRes.rows[0];

    let activeClient: any;
    try {
      const encryptionKey = process.env["DB_ENCRYPTION_KEY"] as string;

      const userKeySql = `
        SELECT 
          u.role,
          u.has_system_ai_access,
          u.prefer_system_ai_key,
          CASE 
            WHEN ($3 = 'claude' AND u.claude_api_key IS NOT NULL AND u.claude_api_key <> '') 
            THEN pgp_sym_decrypt(dearmor(u.claude_api_key), $2) 
            WHEN ($3 = 'gemini' AND u.gemini_api_key IS NOT NULL AND u.gemini_api_key <> '') 
            THEN pgp_sym_decrypt(dearmor(u.gemini_api_key), $2) 
            ELSE NULL 
          END AS decrypted_key,
          (SELECT allow_global_claude FROM system_settings WHERE id = 1) AS allow_global_claude,
          (SELECT allow_global_gemini FROM system_settings WHERE id = 1) AS allow_global_gemini
        FROM users u
        WHERE u.id = $1;
      `;
      const keyRes = await pool.query(userKeySql, [
        userId,
        encryptionKey,
        ai_provider,
      ]);

      if (keyRes.rows.length === 0) {
        throw new Error(
          `User with ID ${userId} not found during API key resolution.`,
        );
      }

      const userRow = keyRes.rows[0];

      const isAdmin =
        userRow.role === "admin" || userRow.role === "super_admin";
      const hasSystemAccessClaude =
        userRow.allow_global_claude === true ||
        userRow.has_system_ai_access === true;
      const hasSystemAccessGemini =
        userRow.allow_global_gemini === true ||
        userRow.has_system_ai_access === true;

      let isSystemAllowed = false;
      if (ai_provider === "claude") {
        isSystemAllowed = isAdmin || hasSystemAccessClaude;
      } else if (ai_provider === "gemini") {
        isSystemAllowed = isAdmin || hasSystemAccessGemini;
      }

      if (userRow.prefer_system_ai_key === true && isSystemAllowed) {
        process.stdout.write(
          `[CHAT_AUTH] User ${userId} prefers system key and is authorized. Routing to global environment AI client for ${ai_provider}.\n`,
        );
        activeClient =
          ai_provider === "claude" ? globalAnthropicClient : globalGeminiClient;
        if (!activeClient) {
          throw new Error(
            `AI_CLIENT_NOT_CONFIGURED: User prefers system key, but server lacks .env key for ${ai_provider}.`,
          );
        }
      } else if (userRow.decrypted_key) {
        process.stdout.write(
          `[CHAT_AUTH] Spawning dynamic AI client using custom BYOK for user ${userId}.\n`,
        );
        activeClient =
          ai_provider === "claude"
            ? new Anthropic({ apiKey: userRow.decrypted_key })
            : new GoogleGenAI({ apiKey: userRow.decrypted_key });
      } else if (isAdmin) {
        process.stdout.write(
          `[CHAT_AUTH] Routing to global environment AI client for admin ${userId} as fallback.\n`,
        );
        activeClient =
          ai_provider === "claude" ? globalAnthropicClient : globalGeminiClient;
        if (!activeClient) {
          throw new Error(
            "AI_CLIENT_NOT_CONFIGURED: Admin lacks BYOK and server lacks .env key.",
          );
        }
      } else if (ai_provider === "claude" && hasSystemAccessClaude) {
        process.stdout.write(
          `[CHAT_AUTH] Routing to global environment AI client for standard user ${userId} via system_settings & individual permissions (Claude) as fallback.\n`,
        );
        activeClient = globalAnthropicClient;
        if (!activeClient) {
          throw new Error(
            "AI_CLIENT_NOT_CONFIGURED: System allows global Claude, but server lacks .env key.",
          );
        }
      } else if (ai_provider === "gemini" && hasSystemAccessGemini) {
        process.stdout.write(
          `[CHAT_AUTH] Routing to global environment AI client for standard user ${userId} via system_settings & individual permissions (Gemini) as fallback.\n`,
        );
        activeClient = globalGeminiClient;
        if (!activeClient) {
          throw new Error(
            "AI_CLIENT_NOT_CONFIGURED: System allows global Gemini, but server lacks .env key.",
          );
        }
      } else {
        throw new Error(
          `MISSING_BYOK: Standard user lacks personal key and individual/global access for ${ai_provider} is disabled.`,
        );
      }
    } catch (err: any) {
      process.stderr.write(
        `[CHAT_AUTH_FATAL] Failed to resolve API key: ${err.message}\nStack: ${err.stack}\n`,
      );
      process.stderr.write(
        `[RAW_ERROR_DUMP] ${JSON.stringify(err, Object.getOwnPropertyNames(err), 2)}\n`,
      );
      throw err;
    }

    let finalModel = "";
    if (ai_provider === "claude") {
      if (selectedModel && !selectedModel.toLowerCase().includes("claude")) {
        process.stderr.write(
          `[CHAT_VALIDATION_ERROR] Model mismatch. Provider is claude, requested: ${selectedModel}\n`,
        );
        throw new Error("MODEL_MISMATCH");
      }
      finalModel = selectedModel || "claude-3-haiku-20240307";
    } else if (ai_provider === "gemini") {
      if (selectedModel && !selectedModel.toLowerCase().includes("gemini")) {
        process.stderr.write(
          `[CHAT_VALIDATION_ERROR] Model mismatch. Provider is gemini, requested: ${selectedModel}\n`,
        );
        throw new Error("MODEL_MISMATCH");
      }
      finalModel = selectedModel || "gemini-2.5-flash";
    } else {
      process.stderr.write(
        `[CHAT_CRASH] Unknown AI Provider registered in DB: ${ai_provider}\n`,
      );
      throw new Error(`Unknown AI Provider registered: ${ai_provider}`);
    }

    let systemContext = `You are a Senior Application Security Engineer assisting a developer with a security audit for the target: ${target_url}.\n`;

    let findingRes;
    try {
      const findingSql = `SELECT vulnerability_name, severity, file_path, code_snippet, ai_explanation, how_to_trigger, ai_fix_suggestion FROM scan_findings WHERE id = $1 AND report_id = $2;`;
      findingRes = await pool.query(findingSql, [findingId, reportId]);
    } catch (err: any) {
      process.stderr.write(
        `[FATAL_DB_ERROR] Failed resolving finding context for finding ID: ${findingId}. Error: ${err.message}\nStack: ${err.stack}\n`,
      );
      process.stderr.write(
        `[RAW_ERROR_DUMP] ${JSON.stringify(err, Object.getOwnPropertyNames(err), 2)}\n`,
      );
      throw err;
    }

    if (findingRes.rows.length === 0) {
      process.stderr.write(
        `[CHAT_DATA_ERROR] Finding ID ${findingId} does not exist in Report ${reportId}.\n`,
      );
      throw new Error("FINDING_NOT_FOUND");
    }

    const f = findingRes.rows[0];
    systemContext += `\nThe user is asking specifically about THIS vulnerability finding from the audit:\n`;
    systemContext += `Rule: ${f.vulnerability_name} (${f.severity} severity)\n`;
    systemContext += `File Path: ${f.file_path}\n`;
    systemContext += `Code Snippet:\n${f.code_snippet}\n`;
    systemContext += `Explanation given by scanner: ${f.ai_explanation}\n`;
    systemContext += `Suggested Fix: ${f.ai_fix_suggestion}\n`;

    try {
      await pool.query(
        `INSERT INTO report_chats (report_id, finding_id, user_id, role, message) VALUES ($1, $2, $3, 'user', $4)`,
        [reportId, findingId, userId, userMessage],
      );
    } catch (err: any) {
      process.stderr.write(
        `[FATAL_DB_ERROR] Failed inserting user message into DB. Payload size: ${userMessage.length}. Error: ${err.message}\nStack: ${err.stack}\n`,
      );
      process.stderr.write(
        `[RAW_ERROR_DUMP] ${JSON.stringify(err, Object.getOwnPropertyNames(err), 2)}\n`,
      );
      throw err;
    }

    let history: ReportChatSession[] = [];
    try {
      history = await this.getChatHistory(reportId, userId, findingId);
    } catch (err: any) {
      process.stderr.write(
        `[CHAT_HISTORY_WARN] Failed to load chat history for context window. Proceeding with empty history. Error: ${err.message}\n`,
      );
      process.stderr.write(
        `[RAW_ERROR_DUMP] ${JSON.stringify(err, Object.getOwnPropertyNames(err), 2)}\n`,
      );
    }
    const recentHistory = history.slice(-6);

    let aiReplyText = "";
    process.stdout.write(
      `[CHAT_API] Dispatching prompt to ${ai_provider} (Model: ${finalModel})\n`,
    );

    let attempt = 0;
    const MAX_RETRIES = 2;
    const BASE_DELAY_MS = 2000;

    while (attempt <= MAX_RETRIES) {
      try {
        if (ai_provider === "claude") {
          const messages = recentHistory.map((msg) => ({
            role: msg.role === "user" ? "user" : "assistant",
            content: msg.message,
          })) as { role: "user" | "assistant"; content: string }[];

          const response = await activeClient.messages.create({
            model: finalModel,
            max_tokens: 1024,
            system: systemContext,
            messages: messages,
          });

          const textBlock = response.content.find(
            (block: any) => block.type === "text",
          );
          aiReplyText =
            textBlock && "text" in textBlock
              ? textBlock.text
              : "I could not generate a response.";
        } else {
          const contents = recentHistory.map((msg) => ({
            role: msg.role === "user" ? "user" : "model",
            parts: [{ text: msg.message }],
          }));

          const response = await activeClient.models.generateContent({
            model: finalModel,
            contents: contents,
            config: {
              systemInstruction: systemContext,
            },
          });

          aiReplyText = response.text || "I could not generate a response.";
        }

        break;
      } catch (aiErr: any) {
        attempt++;
        const httpStatus = aiErr?.status ?? aiErr?.response?.status ?? null;
        const googleStatus = aiErr?.error?.status ?? aiErr?.code ?? null;
        const anthropicErrorType =
          aiErr?.error?.type ?? aiErr?.error?.error?.type ?? null;
        const errMsgLower = String(aiErr?.message || "").toLowerCase();

        const isAuthError =
          httpStatus === 401 ||
          httpStatus === 403 ||
          errMsgLower.includes("api_key") ||
          errMsgLower.includes("unauthorized") ||
          errMsgLower.includes("forbidden");

        if (isAuthError) {
          process.stderr.write(
            `[CHAT_AUTH_FATAL] Invalid API Key detected during chat generation for ${ai_provider}. Message: ${aiErr?.message}\n`,
          );
          process.stderr.write(
            `[RAW_ERROR_DUMP] ${JSON.stringify(aiErr, Object.getOwnPropertyNames(aiErr), 2)}\n`,
          );
          throw new Error("AI_API_FAILURE");
        }

        const isRateLimit =
          httpStatus === 429 ||
          googleStatus === "RESOURCE_EXHAUSTED" ||
          anthropicErrorType === "rate_limit_error" ||
          errMsgLower.includes("quota");

        const isOverloaded =
          httpStatus === 529 || anthropicErrorType === "overloaded_error";

        const isServerError =
          (typeof httpStatus === "number" && httpStatus >= 500) ||
          errMsgLower.includes("5xx") ||
          googleStatus === "UNAVAILABLE" ||
          anthropicErrorType === "api_error";

        const isNetworkError = [
          "ECONNREFUSED",
          "ENOTFOUND",
          "ETIMEDOUT",
          "AbortError",
        ].includes(aiErr?.code || aiErr?.name);

        if (
          (isRateLimit || isOverloaded || isServerError || isNetworkError) &&
          attempt <= MAX_RETRIES
        ) {
          const backoffMs = BASE_DELAY_MS * attempt;
          process.stdout.write(
            `[CHAT_RETRY_WARNING] AI Chat failed (${isRateLimit ? "429 Rate Limit" : "Server/Network Error"}). Retrying in ${backoffMs / 1000}s... (Attempt ${attempt}/${MAX_RETRIES})\n`,
          );
          await setTimeout(backoffMs);
          continue;
        }

        process.stderr.write(
          `[FATAL_AI_ERROR] External API request to ${ai_provider} failed after ${attempt} attempts. Model: ${finalModel}. Error: ${aiErr?.message}\nStack: ${aiErr?.stack}\n`,
        );
        process.stderr.write(
          `[RAW_ERROR_DUMP] ${JSON.stringify(aiErr, Object.getOwnPropertyNames(aiErr), 2)}\n`,
        );
        throw new Error("AI_API_FAILURE");
      }
    }

    if (aiReplyText.length > 99950) {
      process.stdout.write(
        `[CHAT_WARN] AI response generated ${aiReplyText.length} characters. Truncating payload to protect database check constraint.\n`,
      );
      aiReplyText =
        aiReplyText.substring(0, 99900) +
        "\n\n... [SYSTEM MESSAGE: AI output truncated for exceeding database character limits.]";
    }

    let aiInsertRes;
    try {
      aiInsertRes = await pool.query(
        `INSERT INTO report_chats (report_id, finding_id, user_id, role, message) VALUES ($1, $2, $3, 'ai', $4) RETURNING *;`,
        [reportId, findingId, userId, aiReplyText],
      );
    } catch (err: any) {
      process.stderr.write(
        `[FATAL_DB_ERROR] Failed inserting AI response into DB. Truncated Payload Size: ${aiReplyText.length}. Error: ${err.message}\nStack: ${err.stack}\n`,
      );
      process.stderr.write(
        `[RAW_ERROR_DUMP] ${JSON.stringify(err, Object.getOwnPropertyNames(err), 2)}\n`,
      );
      throw err;
    }

    process.stdout.write(
      `[CHAT_SUCCESS] Successfully generated and stored isolated AI reply for finding: ${findingId}\n`,
    );
    return aiInsertRes.rows[0] as ReportChatSession;
  },
};
