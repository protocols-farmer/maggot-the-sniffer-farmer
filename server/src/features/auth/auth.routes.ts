//src/features/auth/auth.routes.ts
import type { IncomingMessage, ServerResponse } from "node:http";
import { inspect } from "node:util";
import { authController } from "./auth.controller.js";

export const authRoutes = async ({
  req,
  res,
  pathname,
}: {
  req: IncomingMessage;
  res: ServerResponse;
  pathname: string;
}): Promise<boolean> => {
  if (pathname === "/api/v1/auth/ban-check" && req.method === "GET") {
    try {
      await authController.banCheck(req, res);
    } catch (err) {
      process.stderr.write(
        `[AUTH_ROUTE_BAN_CHECK] authController.banCheck failed while handling ${req.method} ${pathname}: ${inspect(err, { depth: null })}\n`,
      );
      throw err;
    }
    return true;
  }
  if (pathname === "/api/v1/auth/signup" && req.method === "POST") {
    try {
      await authController.signup(req, res);
    } catch (err) {
      process.stderr.write(
        `[AUTH_ROUTE_SIGNUP] authController.signup failed while handling ${req.method} ${pathname}: ${inspect(err, { depth: null })}\n`,
      );
      throw err;
    }
    return true;
  }
  if (pathname === "/api/v1/auth/login" && req.method === "POST") {
    try {
      await authController.login(req, res);
    } catch (err) {
      process.stderr.write(
        `[AUTH_ROUTE_LOGIN] authController.login failed while handling ${req.method} ${pathname}: ${inspect(err, { depth: null })}\n`,
      );
      throw err;
    }
    return true;
  }

  if (pathname === "/api/v1/auth/refresh" && req.method === "POST") {
    try {
      await authController.refresh(req, res);
    } catch (err) {
      process.stderr.write(
        `[AUTH_ROUTE_REFRESH] authController.refresh failed while handling ${req.method} ${pathname}: ${inspect(err, { depth: null })}\n`,
      );
      throw err;
    }
    return true;
  }

  if (pathname === "/api/v1/auth/logout" && req.method === "POST") {
    try {
      await authController.logout(req, res);
    } catch (err) {
      process.stderr.write(
        `[AUTH_ROUTE_LOGOUT] authController.logout failed while handling ${req.method} ${pathname}: ${inspect(err, { depth: null })}\n`,
      );
      throw err;
    }
    return true;
  }
  if (pathname === "/api/v1/auth/change-password" && req.method === "PATCH") {
    try {
      await authController.changePassword(req, res);
    } catch (err) {
      process.stderr.write(
        `[AUTH_ROUTE_CHANGE_PASSWORD] authController.changePassword failed while handling ${req.method} ${pathname}: ${inspect(err, { depth: null })}\n`,
      );
      throw err;
    }
    return true;
  }
  if (pathname === "/api/v1/auth/update" && req.method === "PATCH") {
    try {
      await authController.updateAccount(req, res);
    } catch (err) {
      process.stderr.write(
        `[AUTH_ROUTE_UPDATE_ACCOUNT] authController.updateAccount failed while handling ${req.method} ${pathname}: ${inspect(err, { depth: null })}\n`,
      );
      throw err;
    }
    return true;
  }
  if (pathname === "/api/v1/auth/upload-avatar" && req.method === "POST") {
    try {
      await authController.uploadAvatar(req, res);
    } catch (err) {
      process.stderr.write(
        `[AUTH_ROUTE_UPLOAD_AVATAR] authController.uploadAvatar failed while handling ${req.method} ${pathname}: ${inspect(err, { depth: null })}\n`,
      );
      throw err;
    }
    return true;
  }
  if (pathname === "/api/v1/auth/delete" && req.method === "DELETE") {
    try {
      await authController.deleteAccount(req, res);
    } catch (err) {
      process.stderr.write(
        `[AUTH_ROUTE_DELETE_ACCOUNT] authController.deleteAccount failed while handling ${req.method} ${pathname}: ${inspect(err, { depth: null })}\n`,
      );
      throw err;
    }
    return true;
  }

  return false;
};
