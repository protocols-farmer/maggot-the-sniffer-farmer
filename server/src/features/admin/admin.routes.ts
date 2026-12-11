//src/features/admin/admin.routes.ts
import type { IncomingMessage, ServerResponse } from "node:http";
import { inspect } from "node:util";
import { adminController } from "./admin.controller.js";

export const adminRoutes = async ({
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
  if (!pathname.startsWith("/api/v1/admin")) return false;

  const parts = pathname.split("/");
  const action = parts[4] || "";
  const targetId = parts[5] || "";

  if (action === "users" && req.method === "GET") {
    try {
      await adminController.listUsers(req, res);
    } catch (err) {
      process.stderr.write(
        `[ADMIN_ROUTE_LIST_USERS] adminController.listUsers failed while handling ${req.method} ${pathname}: ${inspect(err, { depth: null })}\n`,
      );
      throw err;
    }
    return true;
  }

  if (action === "role" && req.method === "PATCH") {
    try {
      await adminController.changeUserRole(req, res);
    } catch (err) {
      process.stderr.write(
        `[ADMIN_ROUTE_CHANGE_USER_ROLE] adminController.changeUserRole failed while handling ${req.method} ${pathname}: ${inspect(err, { depth: null })}\n`,
      );
      throw err;
    }
    return true;
  }

  if (action === "ai-access" && req.method === "PATCH") {
    try {
      await adminController.changeUserAiAccess(req, res);
    } catch (err) {
      process.stderr.write(
        `[ADMIN_ROUTE_CHANGE_USER_AI_ACCESS] adminController.changeUserAiAccess failed while handling ${req.method} ${pathname}: ${inspect(err, { depth: null })}\n`,
      );
      throw err;
    }
    return true;
  }

  if (action === "delete" && req.method === "DELETE" && targetId) {
    try {
      await adminController.removeUser(req, res, targetId);
    } catch (err) {
      process.stderr.write(
        `[ADMIN_ROUTE_REMOVE_USER] adminController.removeUser failed while handling ${req.method} ${pathname}: ${inspect(err, { depth: null })}\n`,
      );
      throw err;
    }
    return true;
  }

  if (action === "maintenance" && req.method === "GET") {
    try {
      await adminController.getSettings(req, res);
    } catch (err) {
      process.stderr.write(
        `[ADMIN_ROUTE_GET_SETTINGS] adminController.getSettings failed while handling ${req.method} ${pathname}: ${inspect(err, { depth: null })}\n`,
      );
      throw err;
    }
    return true;
  }

  if (action === "maintenance" && req.method === "PATCH") {
    try {
      await adminController.updateSettings(req, res);
    } catch (err) {
      process.stderr.write(
        `[ADMIN_ROUTE_UPDATE_SETTINGS] adminController.updateSettings failed while handling ${req.method} ${pathname}: ${inspect(err, { depth: null })}\n`,
      );
      throw err;
    }
    return true;
  }

  if (action === "logs" && req.method === "GET") {
    try {
      await adminController.getLogs(req, res, parseURL);
    } catch (err) {
      process.stderr.write(
        `[ADMIN_ROUTE_GET_LOGS] adminController.getLogs failed while handling ${req.method} ${pathname}: ${inspect(err, { depth: null })}\n`,
      );
      throw err;
    }
    return true;
  }

  if (action === "revoke-sessions" && req.method === "POST") {
    try {
      await adminController.revokeSessions(req, res);
    } catch (err) {
      process.stderr.write(
        `[ADMIN_ROUTE_REVOKE_SESSIONS] adminController.revokeSessions failed while handling ${req.method} ${pathname}: ${inspect(err, { depth: null })}\n`,
      );
      throw err;
    }
    return true;
  }

  if (action === "bans" && req.method === "GET") {
    try {
      await adminController.getActiveBans(req, res);
    } catch (err) {
      process.stderr.write(
        `[ADMIN_ROUTE_GET_ACTIVE_BANS] adminController.getActiveBans failed while handling ${req.method} ${pathname}: ${inspect(err, { depth: null })}\n`,
      );
      throw err;
    }
    return true;
  }

  if (action === "bans" && req.method === "DELETE") {
    try {
      await adminController.liftBan(req, res, parseURL);
    } catch (err) {
      process.stderr.write(
        `[ADMIN_ROUTE_LIFT_BAN] adminController.liftBan failed while handling ${req.method} ${pathname}: ${inspect(err, { depth: null })}\n`,
      );
      throw err;
    }
    return true;
  }

  return false;
};
