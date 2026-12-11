//src/features/admin/admin.service.ts
import { inspect } from "node:util";
import { redisClient } from "../../db/redis.js";
import { pool } from "../../db/psql.js";
import type { PoolClient } from "pg";
import type { UserRole } from "../auth/auth.types.js";
import type { SecurityBanDTO } from "./admin.types.js";

export const adminService = {
  async getUserById(userId: string) {
    try {
      const sql = `
        SELECT id, username, role
        FROM users
        WHERE id = $1;
      `;
      return await pool.query(sql, [userId]);
    } catch (error) {
      process.stderr.write(
        `[adminService.getUserById] RAW ERROR: ${inspect(error, { depth: null })}\n`,
      );
      throw error;
    }
  },

  async getAllUsers() {
    try {
      const sql = `
        SELECT id, username, role, has_system_ai_access, prefer_system_ai_key, created_at, updated_at
        FROM users
        ORDER BY created_at DESC;
      `;
      return await pool.query(sql);
    } catch (error) {
      process.stderr.write(
        `[adminService.getAllUsers] RAW ERROR: ${inspect(error, { depth: null })}\n`,
      );
      throw error;
    }
  },

  async updateUserRole(userId: string, newRole: UserRole, adminId: string) {
    let client: PoolClient;
    try {
      client = await pool.connect();
    } catch (connectError) {
      process.stderr.write(
        `[adminService.updateUserRole] Failed to get a database connection. RAW ERROR: ${inspect(connectError, { depth: null })}\n`,
      );
      throw connectError;
    }
    try {
      await client.query("BEGIN");

      const updateSql = `
        UPDATE users
        SET role = $1, updated_at = CURRENT_TIMESTAMP
        WHERE id = $2
        RETURNING id, username, role;
      `;
      const result = await client.query(updateSql, [newRole, userId]);

      const logSql = `
        INSERT INTO audit_logs (admin_id, admin_username, action, details)
        SELECT $1, username, 'USER_ROLE_UPDATED', 'Updated role to ' || $2 || ' for User ID: ' || $3
        FROM users
        WHERE id = $1;
      `;
      await client.query(logSql, [adminId, newRole, userId]);

      await client.query("COMMIT");

      return result;
    } catch (error) {
      try {
        await client.query("ROLLBACK");
      } catch (rollbackError) {
        process.stderr.write(
          `[adminService.updateUserRole] ROLLBACK failed. ROLLBACK RAW ERROR: ${inspect(rollbackError, { depth: null })} | ORIGINAL RAW ERROR: ${inspect(error, { depth: null })}\n`,
        );
        throw rollbackError;
      }
      process.stderr.write(
        `[adminService.updateUserRole] RAW ERROR: ${inspect(error, { depth: null })}\n`,
      );
      throw error;
    } finally {
      client.release();
    }
  },

  async deleteUser(userId: string, adminId: string) {
    let client: PoolClient;
    try {
      client = await pool.connect();
    } catch (connectError) {
      process.stderr.write(
        `[adminService.deleteUser] Failed to get a database connection. RAW ERROR: ${inspect(connectError, { depth: null })}\n`,
      );
      throw connectError;
    }
    try {
      await client.query("BEGIN");

      // The log insert reads the username via a self-join on users BEFORE the delete,
      // so the audit log row order below (log first, delete second) matters: once the
      // user is deleted this SELECT WHERE id = $1 would find no username to log against.
      const logSql = `
        INSERT INTO audit_logs (admin_id, admin_username, action, details)
        SELECT $1, username, 'USER_DELETED', 'Permanently deleted User ID: ' || $2
        FROM users
        WHERE id = $1;
      `;
      await client.query(logSql, [adminId, userId]);

      const deleteResult = await client.query(
        "DELETE FROM users WHERE id = $1",
        [userId],
      );

      await client.query("COMMIT");

      return deleteResult;
    } catch (error) {
      try {
        await client.query("ROLLBACK");
      } catch (rollbackError) {
        process.stderr.write(
          `[adminService.deleteUser] ROLLBACK failed. ROLLBACK RAW ERROR: ${inspect(rollbackError, { depth: null })} | ORIGINAL RAW ERROR: ${inspect(error, { depth: null })}\n`,
        );
        throw rollbackError;
      }
      process.stderr.write(
        `[adminService.deleteUser] RAW ERROR: ${inspect(error, { depth: null })}\n`,
      );
      throw error;
    } finally {
      client.release();
    }
  },

  async getAuditLogs(
    searchQuery?: string,
    page: number = 1,
    limit: number = 20,
  ) {
    try {
      const offset = (page - 1) * limit;

      if (searchQuery) {
        const sql = `
          SELECT id, admin_id, admin_username, action, details, created_at,
                 count(*) OVER() AS full_count
          FROM audit_logs
          WHERE search_vector @@ plainto_tsquery('english', $1)
          ORDER BY created_at DESC
          LIMIT $2 OFFSET $3;
        `;
        return await pool.query(sql, [searchQuery, limit, offset]);
      }

      const sql = `
        SELECT id, admin_id, admin_username, action, details, created_at,
               count(*) OVER() AS full_count
        FROM audit_logs
        ORDER BY created_at DESC
        LIMIT $1 OFFSET $2;
      `;
      return await pool.query(sql, [limit, offset]);
    } catch (error) {
      process.stderr.write(
        `[adminService.getAuditLogs] RAW ERROR: ${inspect(error, { depth: null })}\n`,
      );
      throw error;
    }
  },

  async getSystemSettings() {
    try {
      const sql = `SELECT is_maintenance, maintenance_message, allow_global_gemini, allow_global_claude FROM system_settings WHERE id = 1;`;
      return await pool.query(sql);
    } catch (error) {
      process.stderr.write(
        `[adminService.getSystemSettings] RAW ERROR: ${inspect(error, { depth: null })}\n`,
      );
      throw error;
    }
  },

  async updateSystemSettings(
    isMaintenance: boolean,
    message: string,
    allowGemini: boolean,
    allowClaude: boolean,
    adminId: string,
  ) {
    let client: PoolClient;
    try {
      client = await pool.connect();
    } catch (connectError) {
      process.stderr.write(
        `[adminService.updateSystemSettings] Failed to get a database connection. RAW ERROR: ${inspect(connectError, { depth: null })}\n`,
      );
      throw connectError;
    }
    try {
      await client.query("BEGIN");

      const settingsSql = `
        UPDATE system_settings
        SET is_maintenance = $1, maintenance_message = $2, allow_global_gemini = $3, allow_global_claude = $4, updated_by = $5
        WHERE id = 1
        RETURNING is_maintenance, maintenance_message, allow_global_gemini, allow_global_claude, updated_at;
      `;
      const result = await client.query(settingsSql, [
        isMaintenance,
        message,
        allowGemini,
        allowClaude,
        adminId,
      ]);

      const logDetails = `Maintenance: ${isMaintenance}, Msg: ${message}, Global Gemini: ${allowGemini}, Global Claude: ${allowClaude}`;
      const logSql = `
        INSERT INTO audit_logs (admin_id, admin_username, action, details)
        SELECT $1, username, 'SYSTEM_SETTINGS_UPDATED', $2
        FROM users
        WHERE id = $1;
      `;
      await client.query(logSql, [adminId, logDetails]);

      await client.query("COMMIT");

      // Redis writes happen after the DB transaction has committed, so maintenance
      // mode is only flipped once the settings row and its audit log are durable.
      await redisClient.set(
        "maintenance:status",
        isMaintenance ? "true" : "false",
      );
      await redisClient.set("maintenance:message", message);

      return result;
    } catch (error) {
      try {
        await client.query("ROLLBACK");
      } catch (rollbackError) {
        process.stderr.write(
          `[adminService.updateSystemSettings] ROLLBACK failed. ROLLBACK RAW ERROR: ${inspect(rollbackError, { depth: null })} | ORIGINAL RAW ERROR: ${inspect(error, { depth: null })}\n`,
        );
        throw rollbackError;
      }
      process.stderr.write(
        `[adminService.updateSystemSettings] RAW ERROR: ${inspect(error, { depth: null })}\n`,
      );
      throw error;
    } finally {
      client.release();
    }
  },

  async revokeAllUserSessions(targetUserId: string, adminId: string) {
    let client: PoolClient;
    try {
      client = await pool.connect();
    } catch (connectError) {
      process.stderr.write(
        `[adminService.revokeAllUserSessions] Failed to get a database connection. RAW ERROR: ${inspect(connectError, { depth: null })}\n`,
      );
      throw connectError;
    }
    try {
      await client.query("BEGIN");

      const deleteSql = `DELETE FROM refresh_tokens WHERE user_id = $1 RETURNING id;`;
      const result = await client.query(deleteSql, [targetUserId]);

      const logSql = `
        INSERT INTO audit_logs (admin_id, admin_username, action, details)
        SELECT $1, username, 'SESSIONS_REVOKED', 'Terminated ' || $3 || ' active sessions for User ID: ' || $2
        FROM users
        WHERE id = $1;
      `;
      await client.query(logSql, [adminId, targetUserId, result.rowCount]);

      await client.query("COMMIT");

      return result.rowCount;
    } catch (error) {
      try {
        await client.query("ROLLBACK");
      } catch (rollbackError) {
        process.stderr.write(
          `[adminService.revokeAllUserSessions] ROLLBACK failed. ROLLBACK RAW ERROR: ${inspect(rollbackError, { depth: null })} | ORIGINAL RAW ERROR: ${inspect(error, { depth: null })}\n`,
        );
        throw rollbackError;
      }
      process.stderr.write(
        `[adminService.revokeAllUserSessions] RAW ERROR: ${inspect(error, { depth: null })}\n`,
      );
      throw error;
    } finally {
      client.release();
    }
  },

  async getActiveSecurityBans(): Promise<SecurityBanDTO[]> {
    try {
      const keySet = new Set<string>();
      let cursor = "0";
      do {
        const scanResult = await redisClient.scan(cursor, {
          match: "ratelimit:login:ban:*",
          count: 100,
        });
        cursor = String(scanResult[0]);
        for (const k of scanResult[1]) {
          keySet.add(k);
        }
      } while (cursor !== "0");

      const allKeys = Array.from(keySet);
      if (allKeys.length === 0) {
        return [];
      }

      const pipeline = redisClient.pipeline();
      for (const key of allKeys) {
        pipeline.ttl(key);
      }
      const ttls = await pipeline.exec<number[]>();

      const bans: SecurityBanDTO[] = [];

      for (let i = 0; i < allKeys.length; i++) {
        const key = allKeys[i]!;
        const ttl = Number(ttls[i] ?? -1);
        if (ttl > 0) {
          if (key.includes(":pair:")) {
            // Key shape: ratelimit:login:ban:pair:{ip}:{username}
            const afterPrefix = key.replace("ratelimit:login:ban:pair:", "");
            const separatorIndex = afterPrefix.lastIndexOf(":");
            const pairIp =
              separatorIndex >= 0
                ? afterPrefix.substring(0, separatorIndex)
                : "unknown";
            const pairUsername =
              separatorIndex >= 0
                ? afterPrefix.substring(separatorIndex + 1)
                : afterPrefix;
            bans.push({
              key,
              type: "PAIR",
              target: `${pairIp} + ${pairUsername}`,
              targetIp: pairIp,
              targetUsername: pairUsername,
              remainingSeconds: ttl,
            });
          } else {
            const isIp = key.includes(":ip:");
            bans.push({
              key,
              type: isIp ? "IP" : "USERNAME",
              target: key.split(":").pop() || "unknown",
              remainingSeconds: ttl,
            });
          }
        }
      }

      return bans.sort((a, b) => b.remainingSeconds - a.remainingSeconds);
    } catch (error) {
      process.stderr.write(
        `[adminService.getActiveSecurityBans] RAW ERROR: ${inspect(error, { depth: null })}\n`,
      );
      throw error;
    }
  },

  async liftSecurityBan(redisKey: string, adminId: string) {
    try {
      if (!redisKey.startsWith("ratelimit:login:ban:")) {
        throw new Error("Invalid key protocol. Only ban keys can be lifted.");
      }

      const deletedCount = await redisClient.del(redisKey);

      if (deletedCount > 0) {
        const target = redisKey.split(":").pop() || "unknown";
        const logSql = `
          INSERT INTO audit_logs (admin_id, admin_username, action, details)
          SELECT $1, username, 'BAN_LIFTED', 'Manually lifted security ban for target: ' || $2
          FROM users
          WHERE id = $1;
        `;
        await pool.query(logSql, [adminId, target]);
      }

      return deletedCount > 0;
    } catch (error) {
      process.stderr.write(
        `[adminService.liftSecurityBan] RAW ERROR: ${inspect(error, { depth: null })}\n`,
      );
      throw error;
    }
  },

  async updateUserAiAccess(
    userId: string,
    hasAccess: boolean,
    adminId: string,
  ) {
    let client: PoolClient;
    try {
      client = await pool.connect();
    } catch (connectError) {
      process.stderr.write(
        `[adminService.updateUserAiAccess] Failed to get a database connection. RAW ERROR: ${inspect(connectError, { depth: null })}\n`,
      );
      throw connectError;
    }
    try {
      await client.query("BEGIN");

      const updateSql = `
        UPDATE users
        SET has_system_ai_access = $1,
            prefer_system_ai_key = CASE WHEN $1 = false THEN false ELSE prefer_system_ai_key END,
            updated_at = CURRENT_TIMESTAMP
        WHERE id = $2
        RETURNING id, username, role, has_system_ai_access, prefer_system_ai_key;
      `;
      const result = await client.query(updateSql, [hasAccess, userId]);

      const logSql = `
        INSERT INTO audit_logs (admin_id, admin_username, action, details)
        SELECT $1, username, 'AI_ACCESS_UPDATED', 'Updated System AI Access to ' || $2 || ' for User ID: ' || $3
        FROM users
        WHERE id = $1;
      `;
      await client.query(logSql, [adminId, hasAccess, userId]);

      await client.query("COMMIT");

      return result;
    } catch (error) {
      try {
        await client.query("ROLLBACK");
      } catch (rollbackError) {
        process.stderr.write(
          `[adminService.updateUserAiAccess] ROLLBACK failed. ROLLBACK RAW ERROR: ${inspect(rollbackError, { depth: null })} | ORIGINAL RAW ERROR: ${inspect(error, { depth: null })}\n`,
        );
        throw rollbackError;
      }
      process.stderr.write(
        `[adminService.updateUserAiAccess] RAW ERROR: ${inspect(error, { depth: null })}\n`,
      );
      throw error;
    } finally {
      client.release();
    }
  },
};
