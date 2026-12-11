//src/features/admin/admin.controller.ts
import type { IncomingMessage, ServerResponse } from "node:http";
import { inspect } from "node:util";
import jwt from "jsonwebtoken";
import { adminService } from "./admin.service.js";
import type { JWTPayload } from "../auth/auth.types.js";
import type {
  UpdateSystemSettingsDTO,
  UpdateRoleDTO,
  SystemSettingsDTO,
  AdminUserDTO,
  RevokeSessionsDTO,
  UpdateAiAccessDTO,
} from "./admin.types.js";
import { ACCESS_TOKEN_SECRET } from "../../config/env.js";

export const adminController = {
  async listUsers(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith("Bearer ")) {
      res.statusCode = 401;
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ error: "Unauthorized" }));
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
    } catch (err) {
      process.stderr.write(
        `[listUsers] JWT Verify Error: ${inspect(err, { depth: null })}\n`,
      );
      res.statusCode = 401;
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ error: "Unauthorized" }));
      return;
    }

    let callerRole: string | undefined;
    try {
      const callerRes = await adminService.getUserById(decoded.id);
      callerRole = callerRes.rows[0]?.role;
    } catch (err) {
      process.stderr.write(
        `[listUsers] Caller Role DB Error: ${inspect(err, { depth: null })}\n`,
      );
      res.statusCode = 500;
      res.setHeader("Content-Type", "application/json");
      res.end(
        JSON.stringify({ error: "Failed to verify administrative privileges" }),
      );
      return;
    }

    if (callerRole !== "super_admin") {
      res.statusCode = 403;
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ error: "Forbidden: Super Admin only." }));
      return;
    }

    try {
      const results = await adminService.getAllUsers();
      res.statusCode = 200;
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ users: results.rows as AdminUserDTO[] }));
    } catch (err) {
      process.stderr.write(
        `[listUsers] DB Error: ${inspect(err, { depth: null })}\n`,
      );
      res.statusCode = 500;
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ error: "Failed to fetch users" }));
    }
  },

  async changeUserRole(
    req: IncomingMessage,
    res: ServerResponse,
  ): Promise<void> {
    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith("Bearer ")) {
      res.statusCode = 401;
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ error: "Unauthorized" }));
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
    } catch (err) {
      process.stderr.write(
        `[changeUserRole] JWT Verify Error: ${inspect(err, { depth: null })}\n`,
      );
      res.statusCode = 401;
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ error: "Unauthorized" }));
      return;
    }

    let callerRole: string | undefined;
    try {
      const callerRes = await adminService.getUserById(decoded.id);
      callerRole = callerRes.rows[0]?.role;
    } catch (err) {
      process.stderr.write(
        `[changeUserRole] Caller Role DB Error: ${inspect(err, { depth: null })}\n`,
      );
      res.statusCode = 500;
      res.setHeader("Content-Type", "application/json");
      res.end(
        JSON.stringify({ error: "Failed to verify administrative privileges" }),
      );
      return;
    }

    if (callerRole !== "super_admin") {
      res.statusCode = 403;
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ error: "Forbidden: Super Admin only." }));
      return;
    }

    let body: UpdateRoleDTO;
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
              `[HTTP_REJECT] Failed converting a request body chunk to a Buffer in admin changeUserRole: ${inspect(bufErr, { depth: null })}\n`,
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
      body = JSON.parse(rawBody) as UpdateRoleDTO;
    } catch (err) {
      process.stderr.write(
        `[changeUserRole] Body Read / JSON Parse Error: ${inspect(err, { depth: null })}\n`,
      );
      if (res.headersSent) return;
      if ((err as Error)?.message === "PAYLOAD_TOO_LARGE") {
        res.statusCode = 413;
        res.setHeader("Content-Type", "application/json");
        res.end(
          JSON.stringify({
            error: "Payload too large. Max 1MB allowed for JSON.",
          }),
        );
        return;
      }
      res.statusCode = 400;
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ error: "Invalid JSON format." }));
      return;
    }

    try {
      const validRoles = ["user", "admin"];

      if (!body.targetUserId || !validRoles.includes(body.newRole)) {
        res.statusCode = 400;
        res.setHeader("Content-Type", "application/json");
        res.end(JSON.stringify({ error: "Invalid input" }));
        return;
      }

      if (decoded.id === body.targetUserId) {
        res.statusCode = 400;
        res.setHeader("Content-Type", "application/json");
        res.end(
          JSON.stringify({
            error: "Administrative self-mutation protocol is blocked.",
          }),
        );
        return;
      }

      const targetQuery = await adminService.getUserById(body.targetUserId);
      if (targetQuery.rowCount === 0) {
        res.statusCode = 404;
        res.setHeader("Content-Type", "application/json");
        res.end(JSON.stringify({ error: "Target account not located." }));
        return;
      }

      const targetUser = targetQuery.rows[0];

      if (targetUser.role === "super_admin") {
        res.statusCode = 403;
        res.setHeader("Content-Type", "application/json");
        res.end(
          JSON.stringify({
            error:
              "Clearance Level: Super Admin credentials are immutable once established.",
          }),
        );
        return;
      }

      const result = await adminService.updateUserRole(
        body.targetUserId,
        body.newRole,
        decoded.id,
      );

      res.statusCode = 200;
      res.setHeader("Content-Type", "application/json");
      res.end(
        JSON.stringify({
          message: "Role updated",
          user: result.rows[0] as AdminUserDTO,
        }),
      );
    } catch (err) {
      process.stderr.write(
        `[changeUserRole] DB/Logic Error: ${inspect(err, { depth: null })}\n`,
      );
      res.statusCode = 500;
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ error: "Failed to update role" }));
    }
  },

  async changeUserAiAccess(
    req: IncomingMessage,
    res: ServerResponse,
  ): Promise<void> {
    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith("Bearer ")) {
      res.statusCode = 401;
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ error: "Unauthorized" }));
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
        `[changeUserAiAccess] JWT Verify Error: ${inspect(err, { depth: null })}\n`,
      );
      res.statusCode = 401;
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ error: "Unauthorized" }));
      return;
    }

    let callerRole: string | undefined;
    try {
      const callerRes = await adminService.getUserById(decoded.id);
      callerRole = callerRes.rows[0]?.role;
    } catch (err) {
      process.stderr.write(
        `[changeUserAiAccess] Caller Role DB Error: ${inspect(err, { depth: null })}\n`,
      );
      res.statusCode = 500;
      res.setHeader("Content-Type", "application/json");
      res.end(
        JSON.stringify({ error: "Failed to verify administrative privileges" }),
      );
      return;
    }

    if (callerRole !== "super_admin") {
      res.statusCode = 403;
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ error: "Forbidden: Super Admin only." }));
      return;
    }

    let body: UpdateAiAccessDTO;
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
              `[HTTP_REJECT] Failed converting a request body chunk to a Buffer in admin changeUserAiAccess: ${inspect(bufErr, { depth: null })}\n`,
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
      body = JSON.parse(rawBody) as UpdateAiAccessDTO;
    } catch (err: any) {
      process.stderr.write(
        `[changeUserAiAccess] Body Read / JSON Parse Error: ${inspect(err, { depth: null })}\n`,
      );
      if (res.headersSent) return;
      if ((err as Error)?.message === "PAYLOAD_TOO_LARGE") {
        res.statusCode = 413;
        res.setHeader("Content-Type", "application/json");
        res.end(
          JSON.stringify({
            error: "Payload too large. Max 1MB allowed for JSON.",
          }),
        );
        return;
      }
      res.statusCode = 400;
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ error: "Invalid JSON format." }));
      return;
    }

    try {
      if (!body.targetUserId || typeof body.hasAccess !== "boolean") {
        res.statusCode = 400;
        res.setHeader("Content-Type", "application/json");
        res.end(JSON.stringify({ error: "Invalid input" }));
        return;
      }

      if (decoded.id === body.targetUserId) {
        res.statusCode = 400;
        res.setHeader("Content-Type", "application/json");
        res.end(
          JSON.stringify({
            error: "Administrative self-mutation protocol is blocked.",
          }),
        );
        return;
      }

      const targetQuery = await adminService.getUserById(body.targetUserId);
      if (targetQuery.rowCount === 0) {
        res.statusCode = 404;
        res.setHeader("Content-Type", "application/json");
        res.end(JSON.stringify({ error: "Target account not located." }));
        return;
      }

      const targetUser = targetQuery.rows[0];

      if (targetUser.role === "super_admin") {
        res.statusCode = 403;
        res.setHeader("Content-Type", "application/json");
        res.end(
          JSON.stringify({
            error:
              "Clearance Level: Super Admin credentials are immutable once established.",
          }),
        );
        return;
      }

      const result = await adminService.updateUserAiAccess(
        body.targetUserId,
        body.hasAccess,
        decoded.id,
      );

      res.statusCode = 200;
      res.setHeader("Content-Type", "application/json");
      res.end(
        JSON.stringify({
          message: "System AI Access updated successfully.",
          user: result.rows[0] as AdminUserDTO,
        }),
      );
    } catch (err: any) {
      process.stderr.write(
        `[changeUserAiAccess] DB/Logic Error: ${inspect(err, { depth: null })}\n`,
      );
      res.statusCode = 500;
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ error: "Failed to update AI access" }));
    }
  },

  async removeUser(
    req: IncomingMessage,
    res: ServerResponse,
    targetId: string,
  ): Promise<void> {
    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith("Bearer ")) {
      res.statusCode = 401;
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ error: "Unauthorized" }));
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
    } catch (err) {
      process.stderr.write(
        `[removeUser] JWT Verify Error: ${inspect(err, { depth: null })}\n`,
      );
      res.statusCode = 401;
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ error: "Unauthorized" }));
      return;
    }

    let callerRole: string | undefined;
    try {
      const callerRes = await adminService.getUserById(decoded.id);
      callerRole = callerRes.rows[0]?.role;
    } catch (err) {
      process.stderr.write(
        `[removeUser] Caller Role DB Error: ${inspect(err, { depth: null })}\n`,
      );
      res.statusCode = 500;
      res.setHeader("Content-Type", "application/json");
      res.end(
        JSON.stringify({ error: "Failed to verify administrative privileges" }),
      );
      return;
    }

    if (callerRole !== "super_admin") {
      res.statusCode = 403;
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ error: "Forbidden: Super Admin only." }));
      return;
    }

    try {
      if (!targetId) {
        res.statusCode = 400;
        res.setHeader("Content-Type", "application/json");
        res.end(JSON.stringify({ error: "Target User ID required" }));
        return;
      }

      if (decoded.id === targetId) {
        res.statusCode = 400;
        res.setHeader("Content-Type", "application/json");
        res.end(
          JSON.stringify({
            error: "Self-deletion protocol is rejected by system core.",
          }),
        );
        return;
      }

      const targetQuery = await adminService.getUserById(targetId);
      if (targetQuery.rowCount === 0) {
        res.statusCode = 404;
        res.setHeader("Content-Type", "application/json");
        res.end(JSON.stringify({ error: "User not found" }));
        return;
      }

      const targetUser = targetQuery.rows[0];

      if (targetUser.role === "super_admin") {
        res.statusCode = 403;
        res.setHeader("Content-Type", "application/json");
        res.end(
          JSON.stringify({
            error:
              "Purge Rejected: Cannot overwrite concurrent Super Admin node.",
          }),
        );
        return;
      }

      const result = await adminService.deleteUser(targetId, decoded.id);
      if (result.rowCount === 0) {
        res.statusCode = 404;
        res.setHeader("Content-Type", "application/json");
        res.end(JSON.stringify({ error: "User not found" }));
        return;
      }

      res.statusCode = 200;
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ message: "User account deleted permanently" }));
    } catch (err) {
      process.stderr.write(
        `[removeUser] DB/Logic Error: ${inspect(err, { depth: null })}\n`,
      );
      res.statusCode = 500;
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ error: "Deletion failed" }));
    }
  },

  async getSettings(_req: IncomingMessage, res: ServerResponse): Promise<void> {
    try {
      const result = await adminService.getSystemSettings();
      res.statusCode = 200;
      res.setHeader("Content-Type", "application/json");
      res.end(
        JSON.stringify({ settings: result.rows[0] as SystemSettingsDTO }),
      );
    } catch (err) {
      process.stderr.write(
        `[getSettings] DB Error: ${inspect(err, { depth: null })}\n`,
      );
      res.statusCode = 500;
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ error: "Failed to fetch system settings" }));
    }
  },

  async updateSettings(
    req: IncomingMessage,
    res: ServerResponse,
  ): Promise<void> {
    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith("Bearer ")) {
      res.statusCode = 401;
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ error: "Unauthorized" }));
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
    } catch (err) {
      process.stderr.write(
        `[updateSettings] JWT Verify Error: ${inspect(err, { depth: null })}\n`,
      );
      res.statusCode = 401;
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ error: "Unauthorized" }));
      return;
    }

    let callerRole: string | undefined;
    try {
      const callerRes = await adminService.getUserById(decoded.id);
      callerRole = callerRes.rows[0]?.role;
    } catch (err) {
      process.stderr.write(
        `[updateSettings] Caller Role DB Error: ${inspect(err, { depth: null })}\n`,
      );
      res.statusCode = 500;
      res.setHeader("Content-Type", "application/json");
      res.end(
        JSON.stringify({ error: "Failed to verify administrative privileges" }),
      );
      return;
    }

    if (callerRole !== "super_admin") {
      res.statusCode = 403;
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ error: "Forbidden: Super Admin only." }));
      return;
    }

    let body: UpdateSystemSettingsDTO;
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
              `[HTTP_REJECT] Failed converting a request body chunk to a Buffer in admin updateSettings: ${inspect(bufErr, { depth: null })}\n`,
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
      body = JSON.parse(rawBody) as UpdateSystemSettingsDTO;
    } catch (err) {
      process.stderr.write(
        `[updateSettings] Body Read / JSON Parse Error: ${inspect(err, { depth: null })}\n`,
      );
      if (res.headersSent) return;
      if ((err as Error)?.message === "PAYLOAD_TOO_LARGE") {
        res.statusCode = 413;
        res.setHeader("Content-Type", "application/json");
        res.end(
          JSON.stringify({
            error: "Payload too large. Max 1MB allowed for JSON.",
          }),
        );
        return;
      }
      res.statusCode = 400;
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ error: "Invalid JSON format." }));
      return;
    }

    try {
      if (typeof body.is_maintenance !== "boolean") {
        res.statusCode = 400;
        res.setHeader("Content-Type", "application/json");
        res.end(JSON.stringify({ error: "is_maintenance must be a boolean" }));
        return;
      }

      if (typeof body.allow_global_gemini !== "boolean") {
        res.statusCode = 400;
        res.setHeader("Content-Type", "application/json");
        res.end(
          JSON.stringify({ error: "allow_global_gemini must be a boolean" }),
        );
        return;
      }

      if (typeof body.allow_global_claude !== "boolean") {
        res.statusCode = 400;
        res.setHeader("Content-Type", "application/json");
        res.end(
          JSON.stringify({ error: "allow_global_claude must be a boolean" }),
        );
        return;
      }

      if (
        !body.maintenance_message ||
        body.maintenance_message.length < 10 ||
        body.maintenance_message.length > 500
      ) {
        res.statusCode = 400;
        res.setHeader("Content-Type", "application/json");
        res.end(
          JSON.stringify({ error: "Message must be 10-500 characters." }),
        );
        return;
      }

      const result = await adminService.updateSystemSettings(
        body.is_maintenance,
        body.maintenance_message,
        body.allow_global_gemini,
        body.allow_global_claude,
        decoded.id,
      );

      res.statusCode = 200;
      res.setHeader("Content-Type", "application/json");
      res.end(
        JSON.stringify({
          message: "System protocols updated successfully.",
          settings: result.rows[0] as SystemSettingsDTO,
        }),
      );
    } catch (err) {
      process.stderr.write(
        `[updateSettings] DB/Logic Error: ${inspect(err, { depth: null })}\n`,
      );
      res.statusCode = 500;
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ error: "Failed to update maintenance state." }));
    }
  },

  async getLogs(
    req: IncomingMessage,
    res: ServerResponse,
    url: URL,
  ): Promise<void> {
    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith("Bearer ")) {
      res.statusCode = 401;
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ error: "Unauthorized" }));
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
    } catch (err) {
      process.stderr.write(
        `[getLogs] JWT Verify Error: ${inspect(err, { depth: null })}\n`,
      );
      res.statusCode = 401;
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ error: "Unauthorized" }));
      return;
    }

    let callerRole: string | undefined;
    try {
      const callerRes = await adminService.getUserById(decoded.id);
      callerRole = callerRes.rows[0]?.role;
    } catch (err) {
      process.stderr.write(
        `[getLogs] Caller Role DB Error: ${inspect(err, { depth: null })}\n`,
      );
      res.statusCode = 500;
      res.setHeader("Content-Type", "application/json");
      res.end(
        JSON.stringify({ error: "Failed to verify administrative privileges" }),
      );
      return;
    }

    if (callerRole !== "super_admin") {
      res.statusCode = 403;
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ error: "Forbidden: Super Admin only." }));
      return;
    }

    try {
      const searchQuery = url.searchParams.get("q") || undefined;
      const rawPage = parseInt(url.searchParams.get("page") || "1", 10);
      const page = Number.isNaN(rawPage) || rawPage < 1 ? 1 : rawPage;
      const limit = 20;

      const results = await adminService.getAuditLogs(searchQuery, page, limit);

      const totalCount =
        results.rows.length > 0 ? parseInt(results.rows[0].full_count, 10) : 0;

      res.statusCode = 200;
      res.setHeader("Content-Type", "application/json");
      res.end(
        JSON.stringify({
          logs: results.rows,
          total: totalCount,
          page: page,
          totalPages: Math.ceil(totalCount / limit),
        }),
      );
    } catch (err) {
      process.stderr.write(
        `[getLogs] DB Error: ${inspect(err, { depth: null })}\n`,
      );
      res.statusCode = 500;
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ error: "Failed to fetch audit logs" }));
    }
  },

  async revokeSessions(
    req: IncomingMessage,
    res: ServerResponse,
  ): Promise<void> {
    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith("Bearer ")) {
      res.statusCode = 401;
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ error: "Unauthorized" }));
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
    } catch (err) {
      process.stderr.write(
        `[revokeSessions] JWT Verify Error: ${inspect(err, { depth: null })}\n`,
      );
      res.statusCode = 401;
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ error: "Unauthorized" }));
      return;
    }

    let callerRole: string | undefined;
    try {
      const callerRes = await adminService.getUserById(decoded.id);
      callerRole = callerRes.rows[0]?.role;
    } catch (err) {
      process.stderr.write(
        `[revokeSessions] Caller Role DB Error: ${inspect(err, { depth: null })}\n`,
      );
      res.statusCode = 500;
      res.setHeader("Content-Type", "application/json");
      res.end(
        JSON.stringify({ error: "Failed to verify administrative privileges" }),
      );
      return;
    }

    if (callerRole !== "super_admin") {
      res.statusCode = 403;
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ error: "Forbidden: Super Admin only." }));
      return;
    }

    let body: RevokeSessionsDTO;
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
              `[HTTP_REJECT] Failed converting a request body chunk to a Buffer in admin revokeSessions: ${inspect(bufErr, { depth: null })}\n`,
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
      body = JSON.parse(rawBody) as RevokeSessionsDTO;
    } catch (err) {
      process.stderr.write(
        `[revokeSessions] Body Read / JSON Parse Error: ${inspect(err, { depth: null })}\n`,
      );
      if (res.headersSent) return;
      if ((err as Error)?.message === "PAYLOAD_TOO_LARGE") {
        res.statusCode = 413;
        res.setHeader("Content-Type", "application/json");
        res.end(
          JSON.stringify({
            error: "Payload too large. Max 1MB allowed for JSON.",
          }),
        );
        return;
      }
      res.statusCode = 400;
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ error: "Invalid JSON format." }));
      return;
    }

    try {
      if (!body.targetUserId) {
        res.statusCode = 400;
        res.setHeader("Content-Type", "application/json");
        res.end(JSON.stringify({ error: "Target User ID is required." }));
        return;
      }

      if (decoded.id === body.targetUserId) {
        res.statusCode = 400;
        res.setHeader("Content-Type", "application/json");
        res.end(
          JSON.stringify({
            error:
              "Self-termination protocol is blocked. Cannot revoke own sessions.",
          }),
        );
        return;
      }

      const targetQuery = await adminService.getUserById(body.targetUserId);
      if (targetQuery.rowCount === 0) {
        res.statusCode = 404;
        res.setHeader("Content-Type", "application/json");
        res.end(JSON.stringify({ error: "Target account not located." }));
        return;
      }

      const targetUser = targetQuery.rows[0];

      if (targetUser.role === "super_admin") {
        res.statusCode = 403;
        res.setHeader("Content-Type", "application/json");
        res.end(
          JSON.stringify({
            error:
              "Clearance Level: Super Admin sessions are immutable to external termination.",
          }),
        );
        return;
      }

      const sessionsTerminated = await adminService.revokeAllUserSessions(
        body.targetUserId,
        decoded.id,
      );

      res.statusCode = 200;
      res.setHeader("Content-Type", "application/json");
      res.end(
        JSON.stringify({
          message: `Command executed. ${sessionsTerminated} active sessions terminated for target user.`,
        }),
      );
    } catch (err) {
      process.stderr.write(
        `[revokeSessions] DB/Logic Error: ${inspect(err, { depth: null })}\n`,
      );
      res.statusCode = 500;
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ error: "Failed to revoke sessions." }));
    }
  },

  async getActiveBans(
    req: IncomingMessage,
    res: ServerResponse,
  ): Promise<void> {
    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith("Bearer ")) {
      res.statusCode = 401;
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ error: "Unauthorized" }));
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
    } catch (err) {
      process.stderr.write(
        `[getActiveBans] JWT Verify Error: ${inspect(err, { depth: null })}\n`,
      );
      res.statusCode = 401;
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ error: "Unauthorized" }));
      return;
    }

    let callerRole: string | undefined;
    try {
      const callerRes = await adminService.getUserById(decoded.id);
      callerRole = callerRes.rows[0]?.role;
    } catch (err) {
      process.stderr.write(
        `[getActiveBans] Caller Role DB Error: ${inspect(err, { depth: null })}\n`,
      );
      res.statusCode = 500;
      res.setHeader("Content-Type", "application/json");
      res.end(
        JSON.stringify({ error: "Failed to verify administrative privileges" }),
      );
      return;
    }

    if (callerRole !== "super_admin") {
      res.statusCode = 403;
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ error: "Forbidden: Super Admin only." }));
      return;
    }

    try {
      const bans = await adminService.getActiveSecurityBans();

      res.statusCode = 200;
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ bans }));
    } catch (err) {
      process.stderr.write(
        `[getActiveBans] Redis/Logic Error: ${inspect(err, { depth: null })}\n`,
      );
      res.statusCode = 500;
      res.setHeader("Content-Type", "application/json");
      res.end(
        JSON.stringify({ error: "Failed to fetch security bans from Redis." }),
      );
    }
  },

  async liftBan(
    req: IncomingMessage,
    res: ServerResponse,
    url: URL,
  ): Promise<void> {
    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith("Bearer ")) {
      res.statusCode = 401;
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ error: "Unauthorized" }));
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
    } catch (err) {
      process.stderr.write(
        `[liftBan] JWT Verify Error: ${inspect(err, { depth: null })}\n`,
      );
      res.statusCode = 401;
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ error: "Unauthorized" }));
      return;
    }

    let callerRole: string | undefined;
    try {
      const callerRes = await adminService.getUserById(decoded.id);
      callerRole = callerRes.rows[0]?.role;
    } catch (err) {
      process.stderr.write(
        `[liftBan] Caller Role DB Error: ${inspect(err, { depth: null })}\n`,
      );
      res.statusCode = 500;
      res.setHeader("Content-Type", "application/json");
      res.end(
        JSON.stringify({ error: "Failed to verify administrative privileges" }),
      );
      return;
    }

    if (callerRole !== "super_admin") {
      res.statusCode = 403;
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ error: "Forbidden: Super Admin only." }));
      return;
    }

    try {
      const targetKey = url.searchParams.get("key");

      if (!targetKey) {
        res.statusCode = 400;
        res.setHeader("Content-Type", "application/json");
        res.end(JSON.stringify({ error: "Missing target key parameter." }));
        return;
      }

      const success = await adminService.liftSecurityBan(targetKey, decoded.id);

      if (!success) {
        res.statusCode = 404;
        res.setHeader("Content-Type", "application/json");
        res.end(
          JSON.stringify({ error: "Ban key not found or already expired." }),
        );
        return;
      }

      res.statusCode = 200;
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ message: "Security ban successfully lifted." }));
    } catch (err) {
      process.stderr.write(
        `[liftBan] DB/Redis Error: ${inspect(err, { depth: null })}\n`,
      );
      res.statusCode = 500;
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ error: "Failed to lift security ban." }));
    }
  },
};
