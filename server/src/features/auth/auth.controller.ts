//src/features/auth/auth.controller.ts
import type { IncomingMessage, ServerResponse } from "node:http";
import { inspect } from "node:util";
import crypto from "node:crypto";
import argon2 from "argon2";
import jwt from "jsonwebtoken";
import { authService } from "./auth.service.js";
import { redisClient } from "../../db/redis.js";
import type {
  SignupDTO,
  LoginDTO,
  ChangePasswordDTO,
  UpdateAccountDTO,
  User,
  JWTPayload,
} from "./auth.types.js";
import { mediaStorage } from "../../db/cloudinary.js";
import busboy from "busboy";
import {
  ACCESS_TOKEN_SECRET,
  ACCESS_TOKEN_EXPIRY_MINUTES,
  REFRESH_TOKEN_EXPIRY_MINUTES,
  COOKIE_SAME_SITE,
  ALLOWED_ORIGINS,
  TRUSTED_PROXY_HOPS,
  REFRESH_REUSE_GRACE_SECONDS,
  SIGNUP_LIMIT_PER_HOUR,
  LOGIN_PAIR_FAIL_LIMIT,
  LOGIN_IP_FAIL_LIMIT,
  IS_DEV,
} from "../../config/env.js";

export const authController = {
  async banCheck(req: IncomingMessage, res: ServerResponse): Promise<void> {
    let ip = req.socket.remoteAddress || "unknown_ip";
    if (TRUSTED_PROXY_HOPS > 0) {
      const forwardedEntries = String(req.headers["x-forwarded-for"] || "")
        .split(",")
        .map((entry) => entry.trim())
        .filter((entry) => entry !== "");
      const clientEntry =
        forwardedEntries[forwardedEntries.length - TRUSTED_PROXY_HOPS];
      if (clientEntry) {
        ip = clientEntry;
      }
    }

    res.setHeader("Content-Type", "application/json");
    if (IS_DEV) {
      res.statusCode = 200;
      res.end(JSON.stringify({ banned: false, remainingSeconds: 0 }));
      return;
    }

    try {
      const parsedUrl = new URL(
        req.url || "/",
        `http://${req.headers.host || "localhost"}`,
      );
      const queryUsername = parsedUrl.searchParams.get("username");
      const username = queryUsername
        ? queryUsername.trim().toLowerCase().substring(0, 50)
        : "";

      const ipBan =
        ip !== "unknown_ip"
          ? await redisClient.ttl(`ratelimit:login:ban:ip:${ip}`)
          : 0;
      const pairBan = username
        ? await redisClient.ttl(`ratelimit:login:ban:pair:${ip}:${username}`)
        : 0;
      const remainingSeconds = Math.max(ipBan, pairBan);

      if (remainingSeconds > 0) {
        res.statusCode = 200;
        res.end(JSON.stringify({ banned: true, remainingSeconds }));
        return;
      }
      res.statusCode = 200;
      res.end(JSON.stringify({ banned: false, remainingSeconds: 0 }));
    } catch (err) {
      process.stderr.write(
        `[banCheck] Error: ${inspect(err, { depth: null })}\n`,
      );
      res.statusCode = 500;
      res.end(JSON.stringify({ error: "Failed to check ban status" }));
    }
  },

  async signup(req: IncomingMessage, res: ServerResponse): Promise<void> {
    let ip = req.socket.remoteAddress || "unknown_ip";
    if (TRUSTED_PROXY_HOPS > 0) {
      const forwardedEntries = String(req.headers["x-forwarded-for"] || "")
        .split(",")
        .map((entry) => entry.trim())
        .filter((entry) => entry !== "");
      const clientEntry =
        forwardedEntries[forwardedEntries.length - TRUSTED_PROXY_HOPS];
      if (clientEntry) {
        ip = clientEntry;
      }
    }

    if (!IS_DEV) {
      try {
        const signupKey = `ratelimit:signup:ip:${ip}`;
        await redisClient.set(signupKey, 0, { nx: true, ex: 3600 });
        const signupCount = await redisClient.incr(signupKey);

        if (signupCount > SIGNUP_LIMIT_PER_HOUR) {
          const remainingSeconds = await redisClient.ttl(signupKey);
          res.statusCode = 429;
          res.setHeader("Content-Type", "application/json");
          res.setHeader("Retry-After", String(remainingSeconds));
          res.end(
            JSON.stringify({
              error: "Too many signups from this network. Try again later.",
              remainingSeconds,
            }),
          );
          return;
        }
      } catch (err) {
        process.stderr.write(
          `[signup] Rate limiter error: ${inspect(err, { depth: null })}\n`,
        );
      }
    }

    let body: SignupDTO;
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
              `[HTTP_REJECT] Failed converting a request body chunk to a Buffer in auth signup: ${inspect(bufErr, { depth: null })}\n`,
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
      body = JSON.parse(rawBody) as SignupDTO;
    } catch (err) {
      process.stderr.write(
        `[signup] Body Read / JSON Parse Error: ${inspect(err, { depth: null })}\n`,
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
      const username =
        typeof body.username === "string" ? body.username.trim() : undefined;
      const password = body.password;
      const confirmPassword = body.confirmPassword;

      if (!username || !/^[a-zA-Z0-9_]{3,20}$/.test(username)) {
        res.statusCode = 400;
        res.setHeader("Content-Type", "application/json");
        res.end(
          JSON.stringify({
            error:
              "Username must be 3-20 characters using only letters, numbers, and underscores.",
          }),
        );
        return;
      }

      if (!password || password.length < 8 || password.length > 50) {
        res.statusCode = 400;
        res.setHeader("Content-Type", "application/json");
        res.end(JSON.stringify({ error: "Password must be 8-50 characters." }));
        return;
      }

      if (password !== confirmPassword) {
        res.statusCode = 400;
        res.setHeader("Content-Type", "application/json");
        res.end(JSON.stringify({ error: "Passwords do not match." }));
        return;
      }

      let passwordHash: string;
      try {
        passwordHash = await argon2.hash(password);
      } catch (hashErr) {
        process.stderr.write(
          `[signup] Argon2 hash failed for username=${JSON.stringify(username)}: ${inspect(hashErr, { depth: null })}\n`,
        );
        res.statusCode = 500;
        res.setHeader("Content-Type", "application/json");
        res.end(
          JSON.stringify({
            error:
              "Password hashing failed on the server. This is a server-side bug — please report it.",
          }),
        );
        return;
      }

      const result = await authService.signup(username, passwordHash);
      const newUser = result.rows[0] as User;

      const rawRefreshToken = crypto.randomBytes(64).toString("hex");
      const hashedRefreshToken = crypto
        .createHash("sha256")
        .update(rawRefreshToken)
        .digest("hex");

      const refreshExpiresAt = new Date(
        Date.now() + REFRESH_TOKEN_EXPIRY_MINUTES * 60 * 1000,
      );
      const userAgent = String(
        req.headers["user-agent"] || "unknown",
      ).substring(0, 1024);

      await authService.createRefreshToken(
        newUser.id,
        hashedRefreshToken,
        refreshExpiresAt,
        userAgent,
        ip,
        null,
      );

      const payload: JWTPayload = {
        id: newUser.id,
        username: newUser.username,
        role: newUser.role,
        token_use: "access",
      };
      const accessToken = jwt.sign(payload, ACCESS_TOKEN_SECRET as string, {
        expiresIn: `${ACCESS_TOKEN_EXPIRY_MINUTES}m`,
      });
      const isProd = !IS_DEV;
      const maxAgeSeconds = REFRESH_TOKEN_EXPIRY_MINUTES * 60;
      const cookieSecureFlag =
        isProd || COOKIE_SAME_SITE === "None" ? "Secure;" : "";
      const cookieHeader = `refreshToken=${rawRefreshToken}; HttpOnly; ${cookieSecureFlag} SameSite=${COOKIE_SAME_SITE}; Path=/; Max-Age=${maxAgeSeconds}`;

      res.statusCode = 201;
      res.setHeader("Set-Cookie", cookieHeader);
      res.setHeader("Content-Type", "application/json");
      res.end(
        JSON.stringify({
          message: "User created",

          user: {
            id: newUser.id,
            username: newUser.username,
            role: newUser.role,
            profile_title: null,
            avatar_url: null,
            hasGeminiKey: false,
            hasClaudeKey: false,
            preferSystemAiKey: false,
            has_system_ai_access: false,
          },
          accessToken,
        }),
      );
      return;
    } catch (err) {
      const pgCode = (err as any)?.code;
      const pgConstraint = (err as any)?.constraint || "";
      if (pgCode === "23505") {
        process.stderr.write(
          `[signup] Duplicate username rejected (23505) constraint=${pgConstraint} username=${JSON.stringify((err as any)?.detail || "n/a")}\n`,
        );
        res.statusCode = 409;
        res.setHeader("Content-Type", "application/json");
        res.end(
          JSON.stringify({
            error: "Username already taken. Pick a different one.",
            field: "username",
            code: "USERNAME_TAKEN",
          }),
        );
        return;
      }

      process.stderr.write(
        `[signup] DB/Logic Error code=${pgCode || "n/a"} constraint=${pgConstraint || "n/a"}: ${inspect(err, { depth: null })}\n`,
      );
      res.statusCode = 500;
      res.setHeader("Content-Type", "application/json");
      res.end(
        JSON.stringify({
          error:
            "Signup failed due to a server error. Please try again — if it keeps happening, contact the administrator.",
        }),
      );
      return;
    }
  },

  async login(req: IncomingMessage, res: ServerResponse): Promise<void> {
    let ip = req.socket.remoteAddress || "unknown_ip";
    if (TRUSTED_PROXY_HOPS > 0) {
      const forwardedEntries = String(req.headers["x-forwarded-for"] || "")
        .split(",")
        .map((entry) => entry.trim())
        .filter((entry) => entry !== "");
      const clientEntry =
        forwardedEntries[forwardedEntries.length - TRUSTED_PROXY_HOPS];
      if (clientEntry) {
        ip = clientEntry;
      }
    }

    let body: LoginDTO;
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
              `[HTTP_REJECT] Failed converting a request body chunk to a Buffer in auth login: ${inspect(bufErr, { depth: null })}\n`,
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
      body = JSON.parse(rawBody) as LoginDTO;
    } catch (err) {
      process.stderr.write(
        `[login] Body Read / JSON Parse Error: ${inspect(err, { depth: null })}\n`,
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

    const username =
      typeof body.username === "string"
        ? body.username.trim().toLowerCase().substring(0, 50)
        : "";

    if (!IS_DEV) {
      try {
        const ipBan =
          ip !== "unknown_ip"
            ? await redisClient.ttl(`ratelimit:login:ban:ip:${ip}`)
            : 0;
        const pairBan = await redisClient.ttl(
          `ratelimit:login:ban:pair:${ip}:${username}`,
        );
        const highestBan = Math.max(ipBan, pairBan);

        if (highestBan > 0) {
          res.statusCode = 429;
          res.setHeader("Content-Type", "application/json");
          res.setHeader("Retry-After", String(highestBan));
          res.end(
            JSON.stringify({
              error: "Too many attempts. You are temporarily banned.",
              remainingSeconds: highestBan,
            }),
          );
          return;
        }
      } catch (err) {
        process.stderr.write(
          `[login] Redis ban pre-check failed (failing closed with 503): ${inspect(err, { depth: null })}\n`,
        );
        res.statusCode = 503;
        res.setHeader("Content-Type", "application/json");
        res.end(
          JSON.stringify({
            error:
              "Authentication service temporarily unavailable. Try again shortly.",
          }),
        );
        return;
      }
    }

    const recordFailure = async () => {
      let isBanned = false;
      let maxBanTime = 0;

      if (IS_DEV) return { isBanned, maxBanTime };
      try {
        // Layer 1 (strict): this IP + this username only.
        // Other users behind the same IP are never affected by this ban.
        const pairFailKey = `ratelimit:login:fail:pair:${ip}:${username}`;
        await redisClient.set(pairFailKey, 0, { nx: true, ex: 86400 });
        const pairFailCount = await redisClient.incr(pairFailKey);
        if (pairFailCount >= LOGIN_PAIR_FAIL_LIMIT) {
          let banTime = 900;
          if (pairFailCount === LOGIN_PAIR_FAIL_LIMIT + 1) banTime = 1800;
          if (pairFailCount >= LOGIN_PAIR_FAIL_LIMIT + 2) banTime = 3600;
          await redisClient.set(
            `ratelimit:login:ban:pair:${ip}:${username}`,
            "true",
            { ex: banTime },
          );
          isBanned = true;
          maxBanTime = Math.max(maxBanTime, banTime);
        }

        // Layer 2 (loose): this IP across all usernames (password spraying).
        // 1 hour window and a high limit so shared IPs (offices, campuses) are not caught by normal typos.
        if (ip !== "unknown_ip") {
          const ipFailKey = `ratelimit:login:fail:ip:${ip}`;
          await redisClient.set(ipFailKey, 0, { nx: true, ex: 3600 });
          const ipFailCount = await redisClient.incr(ipFailKey);
          if (ipFailCount >= LOGIN_IP_FAIL_LIMIT) {
            let banTime = 900;
            if (ipFailCount === LOGIN_IP_FAIL_LIMIT + 1) banTime = 1800;
            if (ipFailCount >= LOGIN_IP_FAIL_LIMIT + 2) banTime = 3600;
            await redisClient.set(`ratelimit:login:ban:ip:${ip}`, "true", {
              ex: banTime,
            });
            isBanned = true;
            maxBanTime = Math.max(maxBanTime, banTime);
          }
        }

        // There is deliberately no counter that follows a username across IPs.
        // A ban there would let a stranger lock the real owner out from anywhere.
        // Distributed guessing is slowed by argon2 cost, the global limit and the password minimum.
      } catch (e) {
        process.stderr.write(
          `[login] Rate limiter strike error: ${inspect(e, { depth: null })}\n`,
        );
      }
      return { isBanned, maxBanTime };
    };

    if (!username || !/^[a-zA-Z0-9_]{3,20}$/.test(username)) {
      let failure: { isBanned: boolean; maxBanTime: number };
      try {
        failure = await recordFailure();
      } catch (recordErr) {
        process.stderr.write(
          `[login] Recording a failed login attempt (invalid username format) failed: ${inspect(recordErr, { depth: null })}\n`,
        );
        throw recordErr;
      }
      if (failure.isBanned) {
        res.statusCode = 429;
        res.setHeader("Content-Type", "application/json");
        res.setHeader("Retry-After", String(failure.maxBanTime));
        res.end(
          JSON.stringify({
            error: "Too many attempts. You are temporarily banned.",
            remainingSeconds: failure.maxBanTime,
          }),
        );
        return;
      }
      res.statusCode = 400;
      res.setHeader("Content-Type", "application/json");
      res.end(
        JSON.stringify({
          error:
            "Username must be 3-20 characters using only letters, numbers, and underscores.",
        }),
      );
      return;
    }

    const password = typeof body.password === "string" ? body.password : "";
    if (!password || password.length < 8 || password.length > 50) {
      let failure: { isBanned: boolean; maxBanTime: number };
      try {
        failure = await recordFailure();
      } catch (recordErr) {
        process.stderr.write(
          `[login] Recording a failed login attempt (invalid password length) failed: ${inspect(recordErr, { depth: null })}\n`,
        );
        throw recordErr;
      }
      if (failure.isBanned) {
        res.statusCode = 429;
        res.setHeader("Content-Type", "application/json");
        res.setHeader("Retry-After", String(failure.maxBanTime));
        res.end(
          JSON.stringify({
            error: "Too many attempts. You are temporarily banned.",
            remainingSeconds: failure.maxBanTime,
          }),
        );
        return;
      }
      res.statusCode = 400;
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ error: "Password must be 8-50 characters." }));
      return;
    }

    try {
      const result = await authService.findUserByUsername(username);
      const user = result.rows[0] as User;

      const DUMMY_HASH =
        "$argon2id$v=19$m=65536,t=3,p=4$Wsc9jUU9AZRrUF7kN36guw$s8vga3AT4etuy5qcnJF/C8JWVfozcmBo12NhhGnCEMM";
      const hashToVerifyAgainst = user ? user.password_hash : DUMMY_HASH;
      const passwordMatches = await argon2.verify(
        hashToVerifyAgainst,
        password,
      );

      if (!user || !passwordMatches) {
        const failure = await recordFailure();
        if (failure.isBanned) {
          res.statusCode = 429;
          res.setHeader("Content-Type", "application/json");
          res.setHeader("Retry-After", String(failure.maxBanTime));
          res.end(
            JSON.stringify({
              error: "Too many attempts. You are temporarily banned.",
              remainingSeconds: failure.maxBanTime,
            }),
          );
          return;
        }
        res.statusCode = 401;
        res.setHeader("Content-Type", "application/json");
        res.end(JSON.stringify({ error: "Invalid credentials" }));
        return;
      }

      let fullUser = user;
      try {
        const fullUserResult = await authService.findUserProfileById(user.id);
        if (fullUserResult.rows.length > 0) {
          fullUser = fullUserResult.rows[0] as User;
        }
      } catch (fetchErr) {
        process.stderr.write(
          `[login] DB Error fetching full user profile for Redux state: ${inspect(fetchErr, { depth: null })}\n`,
        );
      }

      const rawRefreshToken = crypto.randomBytes(64).toString("hex");
      const hashedRefreshToken = crypto
        .createHash("sha256")
        .update(rawRefreshToken)
        .digest("hex");

      const refreshExpiresAt = new Date(
        Date.now() + REFRESH_TOKEN_EXPIRY_MINUTES * 60 * 1000,
      );
      const userAgent = String(
        req.headers["user-agent"] || "unknown",
      ).substring(0, 1024);

      await authService.createRefreshToken(
        user.id,
        hashedRefreshToken,
        refreshExpiresAt,
        userAgent,
        ip,
        null,
      );

      const payload: JWTPayload = {
        id: user.id,
        username: user.username,
        role: user.role,
        token_use: "access",
      };
      const accessToken = jwt.sign(payload, ACCESS_TOKEN_SECRET as string, {
        expiresIn: `${ACCESS_TOKEN_EXPIRY_MINUTES}m`,
      });

      if (!IS_DEV) {
        try {
          // The IP-wide counter is intentionally NOT cleared here, otherwise an attacker
          // with one valid account could reset it between guesses.
          await redisClient.del(`ratelimit:login:fail:pair:${ip}:${username}`);
          await redisClient.del(`ratelimit:login:ban:pair:${ip}:${username}`);
        } catch (e) {
          process.stderr.write(
            `[login] Rate limiter clear error: ${inspect(e, { depth: null })}\n`,
          );
        }
      }

      const isProd = !IS_DEV;
      const maxAgeSeconds = REFRESH_TOKEN_EXPIRY_MINUTES * 60;
      const cookieSecureFlag =
        isProd || COOKIE_SAME_SITE === "None" ? "Secure;" : "";
      const cookieHeader = `refreshToken=${rawRefreshToken}; HttpOnly; ${cookieSecureFlag} SameSite=${COOKIE_SAME_SITE}; Path=/; Max-Age=${maxAgeSeconds}`;

      res.statusCode = 200;
      res.setHeader("Set-Cookie", cookieHeader);
      res.setHeader("Content-Type", "application/json");
      res.end(
        JSON.stringify({
          accessToken,

          user: {
            id: fullUser.id,
            username: fullUser.username,
            role: fullUser.role,
            profile_title: fullUser.profile_title || null,
            avatar_url: fullUser.avatar_url || null,
            hasGeminiKey: fullUser.has_gemini_key === true,
            hasClaudeKey: fullUser.has_claude_key === true,
            preferSystemAiKey: fullUser.prefer_system_ai_key === true,
            has_system_ai_access: fullUser.has_system_ai_access === true,
          },
        }),
      );
      return;
    } catch (err) {
      process.stderr.write(
        `[login] DB/Logic Error: ${inspect(err, { depth: null })}\n`,
      );
      res.statusCode = 500;
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ error: "Login failed" }));
      return;
    }
  },

  async refresh(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const requestOrigin = req.headers.origin || "";
    if (!ALLOWED_ORIGINS.includes(requestOrigin)) {
      process.stderr.write(
        `[refresh] Rejected request with disallowed Origin header: ${JSON.stringify(requestOrigin)}\n`,
      );
      res.statusCode = 403;
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ error: "Forbidden origin." }));
      return;
    }

    let incomingRefreshToken = "";
    if (req.headers.cookie) {
      const cookies = req.headers.cookie.split(";");
      for (const c of cookies) {
        const [name, val] = c.trim().split("=");
        if (name === "refreshToken" && val !== undefined) {
          incomingRefreshToken = val;
          break;
        }
      }
    }

    if (!incomingRefreshToken) {
      process.stderr.write(
        `[refresh] No refreshToken cookie received. Origin=${JSON.stringify(requestOrigin)} hasCookieHeader=${!!req.headers.cookie} COOKIE_SAME_SITE=${COOKIE_SAME_SITE}. If login works but this keeps happening, the browser is not sending the cookie: use COOKIE_SAME_SITE=None (different domains, HTTPS on both) or Strict (shared parent domain).\n`,
      );
      res.statusCode = 401;
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ error: "No refresh token provided." }));
      return;
    }

    try {
      const hashedIncomingToken = crypto
        .createHash("sha256")
        .update(incomingRefreshToken)
        .digest("hex");
      const sessionResult =
        await authService.findRefreshTokenByHash(hashedIncomingToken);
      const session = sessionResult.rows[0];

      if (!session) {
        res.statusCode = 401;
        res.setHeader("Content-Type", "application/json");
        res.end(JSON.stringify({ error: "Invalid refresh token." }));
        return;
      }

      if (session.is_revoked) {
        const revokedAtMs = session.revoked_at
          ? new Date(session.revoked_at).getTime()
          : 0;
        const msSinceRevoked = Date.now() - revokedAtMs;

        if (
          session.revoked_at &&
          msSinceRevoked < REFRESH_REUSE_GRACE_SECONDS * 1000
        ) {
          process.stderr.write(
            `[refresh] Token was rotated ${msSinceRevoked}ms ago, treating as concurrent refresh and not as theft. userId=${session.user_id} sessionId=${session.id}\n`,
          );
          res.statusCode = 409;
          res.setHeader("Content-Type", "application/json");
          res.end(
            JSON.stringify({
              error: "Refresh already in progress. Retry once.",
              code: "REFRESH_RACE_RETRY",
            }),
          );
          return;
        }

        let ipForBreach = req.socket.remoteAddress || "unknown_ip";
        if (TRUSTED_PROXY_HOPS > 0) {
          const forwardedEntries = String(req.headers["x-forwarded-for"] || "")
            .split(",")
            .map((entry) => entry.trim())
            .filter((entry) => entry !== "");
          const clientEntry =
            forwardedEntries[forwardedEntries.length - TRUSTED_PROXY_HOPS];
          if (clientEntry) {
            ipForBreach = clientEntry;
          }
        }
        const uaForBreach = req.headers["user-agent"] || "unknown";

        process.stderr.write(
          `[SECURITY] Refresh-token reuse detected — burning entire family. userId=${session.user_id} sessionId=${session.id} tokenHashPrefix=${hashedIncomingToken.substring(0, 8)} ip=${ipForBreach} ua=${JSON.stringify(String(uaForBreach).substring(0, 120))}\n`,
        );
        await authService.revokeEntireTokenFamily(session.family_id);

        const isProd = !IS_DEV;
        const cookieSecureFlag =
          isProd || COOKIE_SAME_SITE === "None" ? "Secure;" : "";
        res.statusCode = 401;
        res.setHeader(
          "Set-Cookie",
          `refreshToken=; HttpOnly; ${cookieSecureFlag} SameSite=${COOKIE_SAME_SITE}; Path=/; Max-Age=0`,
        );
        res.setHeader("Content-Type", "application/json");
        res.end(
          JSON.stringify({
            error:
              "Security breach detected. This session was revoked. Please log in again.",
            code: "REFRESH_REUSE_DETECTED",
          }),
        );
        return;
      }

      if (new Date(session.expires_at).getTime() < Date.now()) {
        const isProd = !IS_DEV;
        const cookieSecureFlag =
          isProd || COOKIE_SAME_SITE === "None" ? "Secure;" : "";
        res.statusCode = 401;
        res.setHeader(
          "Set-Cookie",
          `refreshToken=; HttpOnly; ${cookieSecureFlag} SameSite=${COOKIE_SAME_SITE}; Path=/; Max-Age=0`,
        );
        res.setHeader("Content-Type", "application/json");
        res.end(
          JSON.stringify({
            error: "Refresh token expired. Please log in again.",
          }),
        );
        return;
      }

      const userResult = await authService.findUserProfileById(session.user_id);
      const user = userResult.rows[0] as User;

      if (!user) {
        const isProd = !IS_DEV;
        const cookieSecureFlag =
          isProd || COOKIE_SAME_SITE === "None" ? "Secure;" : "";
        res.statusCode = 401;
        res.setHeader(
          "Set-Cookie",
          `refreshToken=; HttpOnly; ${cookieSecureFlag} SameSite=${COOKIE_SAME_SITE}; Path=/; Max-Age=0`,
        );
        res.setHeader("Content-Type", "application/json");
        res.end(JSON.stringify({ error: "User no longer exists." }));
        return;
      }

      const revokeResult = await authService.revokeRefreshTokenById(session.id);
      if (revokeResult.rowCount === 0) {
        process.stderr.write(
          `[refresh] Token was already rotated by a concurrent request. userId=${session.user_id} sessionId=${session.id}\n`,
        );
        res.statusCode = 409;
        res.setHeader("Content-Type", "application/json");
        res.end(
          JSON.stringify({
            error: "Refresh already in progress. Retry once.",
            code: "REFRESH_RACE_RETRY",
          }),
        );
        return;
      }

      const newRawRefreshToken = crypto.randomBytes(64).toString("hex");
      const newHashedRefreshToken = crypto
        .createHash("sha256")
        .update(newRawRefreshToken)
        .digest("hex");

      const refreshExpiresAt = new Date(
        Date.now() + REFRESH_TOKEN_EXPIRY_MINUTES * 60 * 1000,
      );
      let ip = req.socket.remoteAddress || "unknown_ip";
      if (TRUSTED_PROXY_HOPS > 0) {
        const forwardedEntries = String(req.headers["x-forwarded-for"] || "")
          .split(",")
          .map((entry) => entry.trim())
          .filter((entry) => entry !== "");
        const clientEntry =
          forwardedEntries[forwardedEntries.length - TRUSTED_PROXY_HOPS];
        if (clientEntry) {
          ip = clientEntry;
        }
      }
      const userAgent = String(
        req.headers["user-agent"] || "unknown",
      ).substring(0, 1024);

      await authService.createRefreshToken(
        user.id,
        newHashedRefreshToken,
        refreshExpiresAt,
        userAgent,
        ip,
        session.id,
        session.family_id,
      );

      const payload: JWTPayload = {
        id: user.id,
        username: user.username,
        role: user.role,
        token_use: "access",
      };
      const accessToken = jwt.sign(payload, ACCESS_TOKEN_SECRET as string, {
        expiresIn: `${ACCESS_TOKEN_EXPIRY_MINUTES}m`,
      });

      const isProd = !IS_DEV;
      const maxAgeSeconds = REFRESH_TOKEN_EXPIRY_MINUTES * 60;
      const cookieSecureFlag =
        isProd || COOKIE_SAME_SITE === "None" ? "Secure;" : "";
      const cookieHeader = `refreshToken=${newRawRefreshToken}; HttpOnly; ${cookieSecureFlag} SameSite=${COOKIE_SAME_SITE}; Path=/; Max-Age=${maxAgeSeconds}`;
      res.statusCode = 200;
      res.setHeader("Set-Cookie", cookieHeader);
      res.setHeader("Content-Type", "application/json");
      res.end(
        JSON.stringify({
          accessToken,

          user: {
            id: user.id,
            username: user.username,
            role: user.role,
            profile_title: user.profile_title || null,
            avatar_url: user.avatar_url || null,
            hasGeminiKey: user.has_gemini_key === true,
            hasClaudeKey: user.has_claude_key === true,
            preferSystemAiKey: user.prefer_system_ai_key === true,
            has_system_ai_access: user.has_system_ai_access === true,
          },
        }),
      );
      return;
    } catch (err) {
      process.stderr.write(
        `[refresh] DB/Logic Error: ${inspect(err, { depth: null })}\n`,
      );
      res.statusCode = 500;
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ error: "Failed to refresh token." }));
      return;
    }
  },

  async logout(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const requestOrigin = req.headers.origin || "";
    if (!ALLOWED_ORIGINS.includes(requestOrigin)) {
      process.stderr.write(
        `[logout] Rejected request with disallowed Origin header: ${JSON.stringify(requestOrigin)}\n`,
      );
      res.statusCode = 403;
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ error: "Forbidden origin." }));
      return;
    }

    let incomingRefreshToken = "";
    if (req.headers.cookie) {
      const cookies = req.headers.cookie.split(";");
      for (const c of cookies) {
        const [name, val] = c.trim().split("=");
        if (name === "refreshToken" && val !== undefined) {
          incomingRefreshToken = val;
          break;
        }
      }
    }

    if (incomingRefreshToken) {
      try {
        const hashedIncomingToken = crypto
          .createHash("sha256")
          .update(incomingRefreshToken)
          .digest("hex");
        await authService.revokeRefreshTokenByHash(hashedIncomingToken);
      } catch (e) {
        process.stderr.write(
          `[logout] DB Error: ${inspect(e, { depth: null })}\n`,
        );
      }
    }

    const isProd = !IS_DEV;
    const cookieSecureFlag =
      isProd || COOKIE_SAME_SITE === "None" ? "Secure;" : "";
    res.statusCode = 200;
    res.setHeader(
      "Set-Cookie",
      `refreshToken=; HttpOnly; ${cookieSecureFlag} SameSite=${COOKIE_SAME_SITE}; Path=/; Max-Age=0`,
    );
    res.setHeader("Content-Type", "application/json");
    res.end(JSON.stringify({ message: "Logged out successfully" }));
  },

  async changePassword(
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

    const token = authHeader.split(" ")[1];
    let decoded: JWTPayload;
    try {
      decoded = jwt.verify(token as string, ACCESS_TOKEN_SECRET as string, {
        algorithms: ["HS256"],
      }) as JWTPayload;
      if (decoded.token_use !== "access") throw new Error("Invalid token type");
    } catch (err) {
      const jwtErrName = (err as Error)?.name;
      const jwtErrMsg = (err as Error)?.message || "";
      const isExpired = jwtErrName === "TokenExpiredError";
      const isInvalidSignature =
        jwtErrName === "JsonWebTokenError" ||
        jwtErrMsg === "Invalid token type";
      process.stderr.write(
        `[changePassword] JWT Verify Error name=${jwtErrName} expired=${isExpired} invalid=${isInvalidSignature}: ${inspect(err, { depth: null })}\n`,
      );
      res.statusCode = 401;
      res.setHeader("Content-Type", "application/json");
      res.end(
        JSON.stringify({
          error: isExpired
            ? "Access token expired. Please refresh and retry."
            : isInvalidSignature
              ? "Access token is invalid or tampered. Please log in again."
              : "Unauthorized.",
          code: isExpired
            ? "TOKEN_EXPIRED"
            : isInvalidSignature
              ? "TOKEN_INVALID"
              : "AUTH_UNKNOWN",
        }),
      );
      return;
    }

    let url: URL;
    try {
      url = new URL(req.url!, `http://${req.headers.host}`);
    } catch (urlErr) {
      process.stderr.write(
        `[AUTH_URL_PARSE] Failed to parse the request URL ${JSON.stringify(req.url)} in changePassword: ${inspect(urlErr, { depth: null })}\n`,
      );
      throw urlErr;
    }
    const targetId = url.searchParams.get("id") || decoded.id;

    let callerRole: string | undefined;
    try {
      const callerRes = await authService.findUserWithPasswordHashById(
        decoded.id,
      );
      callerRole = callerRes.rows[0]?.role;
    } catch (err) {
      process.stderr.write(
        `[changePassword] Caller Role DB Error: ${inspect(err, { depth: null })}\n`,
      );
      res.statusCode = 500;
      res.setHeader("Content-Type", "application/json");
      res.end(
        JSON.stringify({ error: "Failed to verify account privileges." }),
      );
      return;
    }

    if (decoded.id !== targetId && callerRole !== "super_admin") {
      res.statusCode = 403;
      res.setHeader("Content-Type", "application/json");
      res.end(
        JSON.stringify({
          error: "Forbidden: You can only change your own password.",
        }),
      );
      return;
    }

    let body: ChangePasswordDTO;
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
              `[HTTP_REJECT] Failed converting a request body chunk to a Buffer in auth changePassword: ${inspect(bufErr, { depth: null })}\n`,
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
      body = JSON.parse(rawBody) as ChangePasswordDTO;
    } catch (err) {
      process.stderr.write(
        `[changePassword] Body Read / JSON Parse Error: ${inspect(err, { depth: null })}\n`,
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
      const { currentPassword, newPassword, confirmPassword } = body;

      if (!newPassword || newPassword.length < 8 || newPassword.length > 50) {
        res.statusCode = 400;
        res.setHeader("Content-Type", "application/json");
        res.end(
          JSON.stringify({ error: "New password must be 8-50 characters." }),
        );
        return;
      }

      if (newPassword !== confirmPassword) {
        res.statusCode = 400;
        res.setHeader("Content-Type", "application/json");
        res.end(JSON.stringify({ error: "New passwords do not match." }));
        return;
      }

      const userResult =
        await authService.findUserWithPasswordHashById(targetId);
      const user = userResult.rows[0] as User;

      if (!user) {
        res.statusCode = 404;
        res.setHeader("Content-Type", "application/json");
        res.end(JSON.stringify({ error: "User not found." }));
        return;
      }

      if (decoded.id !== targetId && user.role === "super_admin") {
        res.statusCode = 403;
        res.setHeader("Content-Type", "application/json");
        res.end(
          JSON.stringify({
            error:
              "Clearance Level: Super Admin credentials cannot be modified by another Super Admin.",
          }),
        );
        return;
      }

      if (callerRole !== "super_admin" || decoded.id === targetId) {
        if (
          !currentPassword ||
          !(await argon2.verify(user.password_hash, currentPassword))
        ) {
          res.statusCode = 401;
          res.setHeader("Content-Type", "application/json");
          res.end(JSON.stringify({ error: "Current password incorrect" }));
          return;
        }
      }

      const newHash = await argon2.hash(newPassword);
      await authService.updatePassword(newHash, targetId);

      await authService.deleteAllUserRefreshTokens(targetId);

      if (decoded.id === targetId) {
        const isProd = !IS_DEV;
        const cookieSecureFlag =
          isProd || COOKIE_SAME_SITE === "None" ? "Secure;" : "";
        res.setHeader(
          "Set-Cookie",
          `refreshToken=; HttpOnly; ${cookieSecureFlag} SameSite=${COOKIE_SAME_SITE}; Path=/; Max-Age=0`,
        );
      }

      res.statusCode = 200;
      res.setHeader("Content-Type", "application/json");
      res.end(
        JSON.stringify({
          message:
            "Password updated successfully. All sessions were logged out, please log in again.",
          code: "PASSWORD_CHANGED_RELOGIN",
        }),
      );
    } catch (err) {
      process.stderr.write(
        `[changePassword] DB/Logic Error: ${inspect(err, { depth: null })}\n`,
      );
      res.statusCode = 500;
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ error: "Change password failed" }));
    }
  },

  async updateAccount(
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

    const token = authHeader.split(" ")[1];
    let decoded: JWTPayload;
    try {
      decoded = jwt.verify(token as string, ACCESS_TOKEN_SECRET as string, {
        algorithms: ["HS256"],
      }) as JWTPayload;
      if (decoded.token_use !== "access") throw new Error("Invalid token type");
    } catch (err) {
      const jwtErrName = (err as Error)?.name;
      const jwtErrMsg = (err as Error)?.message || "";
      const isExpired = jwtErrName === "TokenExpiredError";
      const isInvalidSignature =
        jwtErrName === "JsonWebTokenError" ||
        jwtErrMsg === "Invalid token type";
      process.stderr.write(
        `[updateAccount] JWT Verify Error name=${jwtErrName} expired=${isExpired} invalid=${isInvalidSignature}: ${inspect(err, { depth: null })}\n`,
      );
      res.statusCode = 401;
      res.setHeader("Content-Type", "application/json");
      res.end(
        JSON.stringify({
          error: isExpired
            ? "Access token expired. Please refresh and retry."
            : isInvalidSignature
              ? "Access token is invalid or tampered. Please log in again."
              : "Unauthorized.",
          code: isExpired
            ? "TOKEN_EXPIRED"
            : isInvalidSignature
              ? "TOKEN_INVALID"
              : "AUTH_UNKNOWN",
        }),
      );
      return;
    }

    let url: URL;
    try {
      url = new URL(req.url!, `http://${req.headers.host}`);
    } catch (urlErr) {
      process.stderr.write(
        `[AUTH_URL_PARSE] Failed to parse the request URL ${JSON.stringify(req.url)} in updateAccount: ${inspect(urlErr, { depth: null })}\n`,
      );
      throw urlErr;
    }
    const targetId = url.searchParams.get("id") || decoded.id;

    let callerRole: string | undefined;
    try {
      const callerRes = await authService.findUserWithPasswordHashById(
        decoded.id,
      );
      callerRole = callerRes.rows[0]?.role;
    } catch (err) {
      process.stderr.write(
        `[updateAccount] Caller Role DB Error: ${inspect(err, { depth: null })}\n`,
      );
      res.statusCode = 500;
      res.setHeader("Content-Type", "application/json");
      res.end(
        JSON.stringify({ error: "Failed to verify account privileges." }),
      );
      return;
    }

    if (decoded.id !== targetId && callerRole !== "super_admin") {
      res.statusCode = 403;
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ error: "Forbidden: Access denied." }));
      return;
    }

    if (decoded.id !== targetId) {
      try {
        const targetRes =
          await authService.findUserWithPasswordHashById(targetId);
        if (targetRes.rows.length === 0) {
          res.statusCode = 404;
          res.setHeader("Content-Type", "application/json");
          res.end(JSON.stringify({ error: "Target user not found." }));
          return;
        }
        if (targetRes.rows[0]?.role === "super_admin") {
          res.statusCode = 403;
          res.setHeader("Content-Type", "application/json");
          res.end(
            JSON.stringify({
              error:
                "Clearance Level: Super Admin accounts cannot be modified by another Super Admin.",
            }),
          );
          return;
        }
      } catch (err) {
        process.stderr.write(
          `[updateAccount] Target Role DB Error: ${inspect(err, { depth: null })}\n`,
        );
        res.statusCode = 500;
        res.setHeader("Content-Type", "application/json");
        res.end(JSON.stringify({ error: "Failed to verify target account." }));
        return;
      }
    }

    let body: UpdateAccountDTO;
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
              `[HTTP_REJECT] Failed converting a request body chunk to a Buffer in auth updateAccount: ${inspect(bufErr, { depth: null })}\n`,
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
      body = JSON.parse(rawBody) as UpdateAccountDTO;
    } catch (err) {
      process.stderr.write(
        `[updateAccount] Body Read / JSON Parse Error: ${inspect(err, { depth: null })}\n`,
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
      const {
        username,
        profileTitle,
        avatarUrl,
        geminiApiKey,
        claudeApiKey,
        preferSystemAiKey,
      } = body;

      const imageExtensions = /\.(jpeg|jpg|gif|png|webp)(\?.*)?(#.*)?$/i;

      if (username !== undefined && username !== null) {
        const trimmedUser = username.trim();
        if (!/^[a-zA-Z0-9_]{3,20}$/.test(trimmedUser)) {
          res.statusCode = 400;
          res.setHeader("Content-Type", "application/json");
          res.end(
            JSON.stringify({
              error:
                "Username must be 3-20 characters using only letters, numbers, and underscores.",
            }),
          );
          return;
        }
      }

      if (profileTitle !== undefined && profileTitle !== null) {
        if (profileTitle.length > 100) {
          res.statusCode = 400;
          res.setHeader("Content-Type", "application/json");
          res.end(
            JSON.stringify({
              error: "Profile title cannot exceed 100 characters.",
            }),
          );
          return;
        }
      }

      if (avatarUrl !== undefined && avatarUrl !== null && avatarUrl !== "") {
        const trimmedUrl = avatarUrl.trim();

        if (trimmedUrl.length > 2048) {
          res.statusCode = 400;
          res.setHeader("Content-Type", "application/json");
          res.end(
            JSON.stringify({
              error: "Avatar URL cannot exceed 2048 characters.",
            }),
          );
          return;
        }

        let parsedAvatarUrl: URL;
        try {
          parsedAvatarUrl = new URL(trimmedUrl);
        } catch (err) {
          process.stderr.write(
            `[updateAccount] URL Parsing Error for string ${JSON.stringify(trimmedUrl)}: ${inspect(err, { depth: null })}\n`,
          );
          res.statusCode = 400;
          res.setHeader("Content-Type", "application/json");
          res.end(
            JSON.stringify({
              error: "Please enter a properly formatted URL.",
            }),
          );
          return;
        }

        if (parsedAvatarUrl.protocol !== "https:") {
          res.statusCode = 400;
          res.setHeader("Content-Type", "application/json");
          res.end(
            JSON.stringify({
              error: "Avatar URL must use HTTPS.",
            }),
          );
          return;
        }

        if (!imageExtensions.test(parsedAvatarUrl.pathname)) {
          res.statusCode = 400;
          res.setHeader("Content-Type", "application/json");
          res.end(
            JSON.stringify({
              error:
                "Please enter a valid image URL ending in .jpg, .jpeg, .png, .gif, or .webp.",
            }),
          );
          return;
        }
      }

      let finalAvatarUrl: string | null = null;
      if (avatarUrl) {
        finalAvatarUrl = avatarUrl.trim();
      }

      if (username || profileTitle !== undefined || finalAvatarUrl !== null) {
        try {
          await authService.updateUser(
            username ? username.trim() : null,
            profileTitle !== undefined
              ? profileTitle.trim() === ""
                ? "Member"
                : profileTitle.trim()
              : null,
            finalAvatarUrl,
            targetId,
          );
        } catch (err) {
          const pgCode = (err as any)?.code;
          const pgConstraint = (err as any)?.constraint || "";

          if (pgCode === "23505") {
            process.stderr.write(
              `[updateAccount] Duplicate username on rename rejected (23505) constraint=${pgConstraint} detail=${JSON.stringify((err as any)?.detail || "n/a")}\n`,
            );
            res.statusCode = 409;
            res.setHeader("Content-Type", "application/json");
            res.end(
              JSON.stringify({
                error: "Username already taken. Pick a different one.",
                field: "username",
                code: "USERNAME_TAKEN",
              }),
            );
            return;
          }

          process.stderr.write(
            `[updateAccount] DB/Logic Error updating user info code=${pgCode || "n/a"} constraint=${pgConstraint || "n/a"}: ${inspect(err, { depth: null })}\n`,
          );
          res.statusCode = 500;
          res.setHeader("Content-Type", "application/json");
          res.end(
            JSON.stringify({
              error:
                "Failed to update profile data due to a server error. Please retry.",
            }),
          );
          return;
        }
      }

      if (
        geminiApiKey !== undefined ||
        claudeApiKey !== undefined ||
        preferSystemAiKey !== undefined
      ) {
        try {
          await authService.updateApiKeys(
            targetId,
            geminiApiKey !== undefined ? geminiApiKey.trim() : null,
            claudeApiKey !== undefined ? claudeApiKey.trim() : null,
            preferSystemAiKey !== undefined ? preferSystemAiKey : null,
          );
        } catch (err) {
          process.stderr.write(
            `[updateAccount] DB/Logic Error updating API keys: ${inspect(err, { depth: null })}\n`,
          );
          res.statusCode = 500;
          res.setHeader("Content-Type", "application/json");
          res.end(
            JSON.stringify({
              error:
                "Failed to update API keys due to a server error. Please retry.",
            }),
          );
          return;
        }
      }

      try {
        const updatedUserResult =
          await authService.findUserProfileById(targetId);

        if (updatedUserResult.rows.length === 0) {
          res.statusCode = 404;
          res.setHeader("Content-Type", "application/json");
          res.end(JSON.stringify({ error: "User not found after update." }));
          return;
        }

        const user = updatedUserResult.rows[0];

        const safeUser = {
          id: user.id,
          username: user.username,
          profile_title: user.profile_title,
          avatar_url: user.avatar_url,
          role: user.role,
          hasGeminiKey: user.has_gemini_key === true,
          hasClaudeKey: user.has_claude_key === true,
          preferSystemAiKey: user.prefer_system_ai_key === true,
          has_system_ai_access: user.has_system_ai_access === true,
          created_at: user.created_at,
          updated_at: user.updated_at,
        };

        res.statusCode = 200;
        res.setHeader("Content-Type", "application/json");
        res.end(
          JSON.stringify({
            message: "Account updated successfully.",
            user: safeUser,
          }),
        );
      } catch (err) {
        process.stderr.write(
          `[updateAccount] DB/Logic Error fetching updated user: ${inspect(err, { depth: null })}\n`,
        );
        res.statusCode = 500;
        res.setHeader("Content-Type", "application/json");
        res.end(
          JSON.stringify({
            error: "Failed to retrieve updated user profile.",
          }),
        );
        return;
      }
    } catch (err) {
      process.stderr.write(
        `[updateAccount] Unexpected Error: ${inspect(err, { depth: null })}\n`,
      );
      res.statusCode = 500;
      res.setHeader("Content-Type", "application/json");
      res.end(
        JSON.stringify({
          error:
            "Account update failed due to an unexpected server error. Please retry.",
        }),
      );
    }
  },

  async uploadAvatar(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith("Bearer ")) {
      res.statusCode = 401;
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ error: "Unauthorized" }));
      return;
    }

    const token = authHeader.split(" ")[1];
    let decoded: JWTPayload;
    try {
      decoded = jwt.verify(token as string, ACCESS_TOKEN_SECRET as string, {
        algorithms: ["HS256"],
      }) as JWTPayload;
      if (decoded.token_use !== "access") throw new Error("Invalid token type");
    } catch (err) {
      const jwtErrName = (err as Error)?.name;
      const jwtErrMsg = (err as Error)?.message || "";
      const isExpired = jwtErrName === "TokenExpiredError";
      const isInvalidSignature =
        jwtErrName === "JsonWebTokenError" ||
        jwtErrMsg === "Invalid token type";
      process.stderr.write(
        `[uploadAvatar] JWT Verify Error name=${jwtErrName} expired=${isExpired} invalid=${isInvalidSignature}: ${inspect(err, { depth: null })}\n`,
      );
      res.statusCode = 401;
      res.setHeader("Content-Type", "application/json");
      res.end(
        JSON.stringify({
          error: isExpired
            ? "Access token expired. Please refresh and retry."
            : isInvalidSignature
              ? "Access token is invalid or tampered. Please log in again."
              : "Unauthorized.",
          code: isExpired
            ? "TOKEN_EXPIRED"
            : isInvalidSignature
              ? "TOKEN_INVALID"
              : "AUTH_UNKNOWN",
        }),
      );
      return;
    }

    let url: URL;
    try {
      url = new URL(req.url!, `http://${req.headers.host}`);
    } catch (urlErr) {
      process.stderr.write(
        `[AUTH_URL_PARSE] Failed to parse the request URL ${JSON.stringify(req.url)} in uploadAvatar: ${inspect(urlErr, { depth: null })}\n`,
      );
      throw urlErr;
    }
    const targetId = url.searchParams.get("id") || decoded.id;

    let callerRole: string | undefined;
    try {
      const callerRes = await authService.findUserWithPasswordHashById(
        decoded.id,
      );
      callerRole = callerRes.rows[0]?.role;
    } catch (err) {
      process.stderr.write(
        `[uploadAvatar] Caller Role DB Error: ${inspect(err, { depth: null })}\n`,
      );
      res.statusCode = 500;
      res.setHeader("Content-Type", "application/json");
      res.end(
        JSON.stringify({ error: "Failed to verify account privileges." }),
      );
      return;
    }

    if (decoded.id !== targetId && callerRole !== "super_admin") {
      res.statusCode = 403;
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ error: "Forbidden: Access denied." }));
      return;
    }

    if (decoded.id !== targetId) {
      try {
        const targetRes =
          await authService.findUserWithPasswordHashById(targetId);
        if (targetRes.rows.length === 0) {
          res.statusCode = 404;
          res.setHeader("Content-Type", "application/json");
          res.end(JSON.stringify({ error: "Target user not found." }));
          return;
        }
        if (targetRes.rows[0]?.role === "super_admin") {
          res.statusCode = 403;
          res.setHeader("Content-Type", "application/json");
          res.end(
            JSON.stringify({
              error:
                "Clearance Level: Super Admin accounts cannot be modified by another Super Admin.",
            }),
          );
          return;
        }
      } catch (err) {
        process.stderr.write(
          `[uploadAvatar] Target Role DB Error: ${inspect(err, { depth: null })}\n`,
        );
        res.statusCode = 500;
        res.setHeader("Content-Type", "application/json");
        res.end(JSON.stringify({ error: "Failed to verify target account." }));
        return;
      }
    }

    let bb;
    try {
      bb = busboy({
        headers: req.headers,
        limits: { files: 1, fileSize: 1024 * 1024 },
      });
    } catch (err) {
      process.stderr.write(
        `[uploadAvatar] Busboy Initialization Error: ${inspect(err, { depth: null })}\n`,
      );
      res.statusCode = 400;
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ error: "Invalid form data headers." }));
      return;
    }

    let fileFound = false;

    bb.on("file", (_name, file) => {
      fileFound = true;
      try {
        let headerBuf = Buffer.alloc(0);
        let magicVerified = false;
        let rejected = false;
        let uploadStream: ReturnType<
          typeof mediaStorage.uploader.upload_stream
        > | null = null;

        const onChunk = (chunk: Buffer) => {
          if (rejected) return;

          if (magicVerified) {
            if (uploadStream) {
              const canContinue = uploadStream.write(chunk);
              if (!canContinue) {
                file.pause();
                uploadStream.once("drain", () => {
                  file.resume();
                });
              }
            }
            return;
          }

          headerBuf = Buffer.concat([headerBuf, chunk]);
          if (headerBuf.length < 12 && !file.readableEnded) {
            return;
          }

          const isPng =
            headerBuf.length >= 8 &&
            headerBuf[0] === 0x89 &&
            headerBuf[1] === 0x50 &&
            headerBuf[2] === 0x4e &&
            headerBuf[3] === 0x47 &&
            headerBuf[4] === 0x0d &&
            headerBuf[5] === 0x0a &&
            headerBuf[6] === 0x1a &&
            headerBuf[7] === 0x0a;

          const isJpeg =
            headerBuf.length >= 3 &&
            headerBuf[0] === 0xff &&
            headerBuf[1] === 0xd8 &&
            headerBuf[2] === 0xff;

          const isGif =
            headerBuf.length >= 6 &&
            headerBuf[0] === 0x47 &&
            headerBuf[1] === 0x49 &&
            headerBuf[2] === 0x46 &&
            headerBuf[3] === 0x38 &&
            (headerBuf[4] === 0x37 || headerBuf[4] === 0x39) &&
            headerBuf[5] === 0x61;

          const isWebp =
            headerBuf.length >= 12 &&
            headerBuf[0] === 0x52 &&
            headerBuf[1] === 0x49 &&
            headerBuf[2] === 0x46 &&
            headerBuf[3] === 0x46 &&
            headerBuf[8] === 0x57 &&
            headerBuf[9] === 0x45 &&
            headerBuf[10] === 0x42 &&
            headerBuf[11] === 0x50;

          if (!isPng && !isJpeg && !isGif && !isWebp) {
            rejected = true;
            file.removeListener("data", onChunk);
            file.resume();
            if (!res.headersSent) {
              res.statusCode = 400;
              res.setHeader("Content-Type", "application/json");
              res.end(
                JSON.stringify({
                  error:
                    "Invalid image file. Only PNG, JPEG, GIF, and WebP images are allowed.",
                }),
              );
            }
            return;
          }

          magicVerified = true;
          try {
            uploadStream = mediaStorage.uploader.upload_stream(
              {
                folder: "maggot-the-sniffer",
                allowed_formats: ["png", "jpg", "jpeg", "gif", "webp"],
              },
              (error, result) => {
                if (error) {
                  process.stderr.write(
                    `[uploadAvatar] Cloudinary Upload Stream Error: ${inspect(error, { depth: null })}\n`,
                  );
                  if (!res.headersSent) {
                    res.statusCode = 500;
                    res.setHeader("Content-Type", "application/json");
                    res.end(
                      JSON.stringify({
                        error: "Failed to upload image to Cloudinary.",
                      }),
                    );
                  }
                  return;
                }

                if (result && result.secure_url) {
                  if (!res.headersSent) {
                    res.statusCode = 200;
                    res.setHeader("Content-Type", "application/json");
                    res.end(JSON.stringify({ url: result.secure_url }));
                  }
                }
              },
            );
          } catch (uploadInitErr) {
            process.stderr.write(
              `[uploadAvatar] Failed to start the Cloudinary upload stream: ${inspect(uploadInitErr, { depth: null })}\n`,
            );
            throw uploadInitErr;
          }

          uploadStream.on("error", (streamErr) => {
            process.stderr.write(
              `[uploadAvatar] Cloudinary Stream Event Error: ${inspect(streamErr, { depth: null })}\n`,
            );
          });

          const canContinue = uploadStream.write(headerBuf);
          headerBuf = Buffer.alloc(0);
          if (!canContinue) {
            file.pause();
            uploadStream.once("drain", () => {
              file.resume();
            });
          }
        };

        file.on("data", onChunk);

        file.on("end", () => {
          if (rejected) return;
          if (!magicVerified) {
            rejected = true;
            if (!res.headersSent) {
              res.statusCode = 400;
              res.setHeader("Content-Type", "application/json");
              res.end(
                JSON.stringify({
                  error:
                    "Invalid image file. Only PNG, JPEG, GIF, and WebP images are allowed.",
                }),
              );
            }
            return;
          }
          if (uploadStream) {
            uploadStream.end();
          }
        });

        file.on("error", (err) => {
          process.stderr.write(
            `[uploadAvatar] Busboy File Stream Error: ${inspect(err, { depth: null })}\n`,
          );
        });

        file.on("limit", () => {
          rejected = true;
          process.stderr.write(
            `[uploadAvatar] Avatar exceeded the 1MB limit, upload aborted. userId=${decoded.id}\n`,
          );
          if (uploadStream) {
            uploadStream.destroy();
          }
          if (!res.headersSent) {
            res.statusCode = 413;
            res.setHeader("Content-Type", "application/json");
            res.end(JSON.stringify({ error: "Image is too large. Max 1MB." }));
          }
        });
      } catch (err) {
        process.stderr.write(
          `[uploadAvatar] Busboy File Event Processing Error: ${inspect(err, { depth: null })}\n`,
        );
        if (!res.headersSent) {
          res.statusCode = 500;
          res.setHeader("Content-Type", "application/json");
          res.end(
            JSON.stringify({ error: "Server error during file processing." }),
          );
        }
      }
    });

    bb.on("error", (err) => {
      process.stderr.write(
        `[uploadAvatar] Busboy Parse Error: ${inspect(err, { depth: null })}\n`,
      );
      if (!res.headersSent) {
        res.statusCode = 500;
        res.setHeader("Content-Type", "application/json");
        res.end(JSON.stringify({ error: "Form parsing failed." }));
      }
    });

    bb.on("finish", () => {
      if (!fileFound && !res.headersSent) {
        res.statusCode = 400;
        res.setHeader("Content-Type", "application/json");
        res.end(
          JSON.stringify({ error: "No image file provided in the request." }),
        );
      }
    });

    try {
      req.pipe(bb);
    } catch (err) {
      process.stderr.write(
        `[uploadAvatar] Request Pipe Error: ${inspect(err, { depth: null })}\n`,
      );
      if (!res.headersSent) {
        res.statusCode = 500;
        res.setHeader("Content-Type", "application/json");
        res.end(JSON.stringify({ error: "Failed to read request body." }));
      }
    }
  },

  async deleteAccount(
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

    const token = authHeader.split(" ")[1];
    let decoded: JWTPayload;
    try {
      decoded = jwt.verify(token as string, ACCESS_TOKEN_SECRET as string, {
        algorithms: ["HS256"],
      }) as JWTPayload;
      if (decoded.token_use !== "access") throw new Error("Invalid token type");
    } catch (err) {
      const jwtErrName = (err as Error)?.name;
      const jwtErrMsg = (err as Error)?.message || "";
      const isExpired = jwtErrName === "TokenExpiredError";
      const isInvalidSignature =
        jwtErrName === "JsonWebTokenError" ||
        jwtErrMsg === "Invalid token type";
      process.stderr.write(
        `[deleteAccount] JWT Verify Error name=${jwtErrName} expired=${isExpired} invalid=${isInvalidSignature}: ${inspect(err, { depth: null })}\n`,
      );
      res.statusCode = 401;
      res.setHeader("Content-Type", "application/json");
      res.end(
        JSON.stringify({
          error: isExpired
            ? "Access token expired. Please refresh and retry."
            : isInvalidSignature
              ? "Access token is invalid or tampered. Please log in again."
              : "Unauthorized.",
          code: isExpired
            ? "TOKEN_EXPIRED"
            : isInvalidSignature
              ? "TOKEN_INVALID"
              : "AUTH_UNKNOWN",
        }),
      );
      return;
    }

    let url: URL;
    try {
      url = new URL(req.url!, `http://${req.headers.host}`);
    } catch (urlErr) {
      process.stderr.write(
        `[AUTH_URL_PARSE] Failed to parse the request URL ${JSON.stringify(req.url)} in deleteAccount: ${inspect(urlErr, { depth: null })}\n`,
      );
      throw urlErr;
    }
    const targetId = url.searchParams.get("id") || decoded.id;

    let callerRole: string | undefined;
    try {
      const callerRes = await authService.findUserWithPasswordHashById(
        decoded.id,
      );
      callerRole = callerRes.rows[0]?.role;
    } catch (err) {
      process.stderr.write(
        `[deleteAccount] Caller Role DB Error: ${inspect(err, { depth: null })}\n`,
      );
      res.statusCode = 500;
      res.setHeader("Content-Type", "application/json");
      res.end(
        JSON.stringify({ error: "Failed to verify account privileges." }),
      );
      return;
    }

    if (decoded.id !== targetId && callerRole !== "super_admin") {
      res.statusCode = 403;
      res.setHeader("Content-Type", "application/json");
      res.end(
        JSON.stringify({
          error:
            "Forbidden: Only the owner or a Super Admin can delete this account.",
        }),
      );
      return;
    }

    if (decoded.id !== targetId) {
      try {
        const targetRes =
          await authService.findUserWithPasswordHashById(targetId);
        if (targetRes.rows.length === 0) {
          res.statusCode = 404;
          res.setHeader("Content-Type", "application/json");
          res.end(JSON.stringify({ error: "User not found." }));
          return;
        }
        if (targetRes.rows[0]?.role === "super_admin") {
          res.statusCode = 403;
          res.setHeader("Content-Type", "application/json");
          res.end(
            JSON.stringify({
              error:
                "Purge Rejected: Cannot delete another Super Admin account.",
            }),
          );
          return;
        }
      } catch (err) {
        process.stderr.write(
          `[deleteAccount] Target Role DB Error: ${inspect(err, { depth: null })}\n`,
        );
        res.statusCode = 500;
        res.setHeader("Content-Type", "application/json");
        res.end(JSON.stringify({ error: "Failed to verify target account." }));
        return;
      }
    } else if (callerRole === "super_admin") {
      try {
        const countRes = await authService.countSuperAdmins();
        const superAdminCount = Number(countRes.rows[0]?.count ?? 0);
        if (superAdminCount <= 1) {
          res.statusCode = 403;
          res.setHeader("Content-Type", "application/json");
          res.end(
            JSON.stringify({
              error:
                "Purge Rejected: Cannot delete the last remaining Super Admin account.",
            }),
          );
          return;
        }
      } catch (err) {
        process.stderr.write(
          `[deleteAccount] Super Admin Count DB Error: ${inspect(err, { depth: null })}\n`,
        );
        res.statusCode = 500;
        res.setHeader("Content-Type", "application/json");
        res.end(
          JSON.stringify({ error: "Failed to verify Super Admin count." }),
        );
        return;
      }
    }

    try {
      await authService.deleteUser(targetId);

      res.statusCode = 200;

      if (decoded.id === targetId) {
        const isProd = !IS_DEV;
        const cookieSecureFlag =
          isProd || COOKIE_SAME_SITE === "None" ? "Secure;" : "";
        res.setHeader(
          "Set-Cookie",
          `refreshToken=; HttpOnly; ${cookieSecureFlag} SameSite=${COOKIE_SAME_SITE}; Path=/; Max-Age=0`,
        );
      }

      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ message: "Account deleted" }));
    } catch (err) {
      process.stderr.write(
        `[deleteAccount] DB/Logic Error: ${inspect(err, { depth: null })}\n`,
      );
      res.statusCode = 500;
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ error: "Deletion failed" }));
    }
  },
};
