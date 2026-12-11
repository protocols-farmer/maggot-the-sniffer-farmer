//src/features/auth/auth.service.ts
import crypto from "node:crypto";
import { inspect } from "node:util";
import { pool } from "../../db/psql.js";
import { DB_ENCRYPTION_KEY } from "../../config/env.js";

export const authService = {
  async signup(username: string, hash: string) {
    try {
      const sql = `
        INSERT INTO users (username, password_hash)
        VALUES ($1, $2)
        RETURNING id, username, role, created_at;
      `;
      return await pool.query(sql, [username, hash]);
    } catch (error) {
      process.stderr.write(
        `[AUTH_SERVICE FATAL ERROR - signup]: ${inspect(error, { depth: null })}\n`,
      );
      throw error;
    }
  },

  async findUserByUsername(username: string) {
    try {
      const sql = `SELECT id, username, password_hash, role, created_at, updated_at FROM users WHERE lower(username) = lower($1);`;
      return await pool.query(sql, [username]);
    } catch (error) {
      process.stderr.write(
        `[AUTH_SERVICE FATAL ERROR - findUserByUsername]: ${inspect(error, { depth: null })}\n`,
      );
      throw error;
    }
  },

  async findUserById(id: string) {
    const sql = `
      SELECT
        id,
        username,
        profile_title,
        avatar_url,
        role,
        prefer_system_ai_key,
        has_system_ai_access,
        gemini_api_key,
        claude_api_key,
        created_at,
        updated_at
      FROM users
      WHERE id = $1;
    `;
    try {
      const result = await pool.query(sql, [id]);
      const userRow = result.rows[0];
      if (!userRow) {
        return result;
      }

      const derivedKey = Buffer.from(
        crypto.hkdfSync(
          "sha256",
          DB_ENCRYPTION_KEY,
          "rotten-lab-byok-v1",
          "aes-256-gcm-key",
          32,
        ),
      );

      if (
        typeof userRow.gemini_api_key === "string" &&
        userRow.gemini_api_key !== ""
      ) {
        try {
          const parts = userRow.gemini_api_key.split(":");
          if (
            parts.length !== 5 ||
            parts[0] !== "gcm" ||
            parts[1] !== "v1" ||
            !parts[2] ||
            !parts[3] ||
            !parts[4]
          ) {
            throw new Error(
              "Unsupported ciphertext format for gemini_api_key (expected gcm:v1).",
            );
          }
          const iv = Buffer.from(parts[2], "base64");
          const authTag = Buffer.from(parts[3], "base64");
          const ciphertext = Buffer.from(parts[4], "base64");
          const decipher = crypto.createDecipheriv(
            "aes-256-gcm",
            derivedKey,
            iv,
          );
          decipher.setAuthTag(authTag);
          const decrypted = Buffer.concat([
            decipher.update(ciphertext),
            decipher.final(),
          ]).toString("utf8");
          userRow.gemini_api_key = decrypted;
        } catch (decryptErr) {
          process.stderr.write(
            `[AUTH_SERVICE FATAL ERROR - findUserById decrypt gemini_api_key]: ${inspect(decryptErr, { depth: null })}\n`,
          );
          throw decryptErr;
        }
      } else {
        userRow.gemini_api_key = null;
      }

      if (
        typeof userRow.claude_api_key === "string" &&
        userRow.claude_api_key !== ""
      ) {
        try {
          const parts = userRow.claude_api_key.split(":");
          if (
            parts.length !== 5 ||
            parts[0] !== "gcm" ||
            parts[1] !== "v1" ||
            !parts[2] ||
            !parts[3] ||
            !parts[4]
          ) {
            throw new Error(
              "Unsupported ciphertext format for claude_api_key (expected gcm:v1).",
            );
          }
          const iv = Buffer.from(parts[2], "base64");
          const authTag = Buffer.from(parts[3], "base64");
          const ciphertext = Buffer.from(parts[4], "base64");
          const decipher = crypto.createDecipheriv(
            "aes-256-gcm",
            derivedKey,
            iv,
          );
          decipher.setAuthTag(authTag);
          const decrypted = Buffer.concat([
            decipher.update(ciphertext),
            decipher.final(),
          ]).toString("utf8");
          userRow.claude_api_key = decrypted;
        } catch (decryptErr) {
          process.stderr.write(
            `[AUTH_SERVICE FATAL ERROR - findUserById decrypt claude_api_key]: ${inspect(decryptErr, { depth: null })}\n`,
          );
          throw decryptErr;
        }
      } else {
        userRow.claude_api_key = null;
      }

      return result;
    } catch (error) {
      process.stderr.write(
        `[AUTH_SERVICE FATAL ERROR - findUserById]: ${inspect(error, { depth: null })}\n`,
      );
      throw error;
    }
  },

  async findUserWithPasswordHashById(id: string) {
    const sql = `SELECT id, username, password_hash, role FROM users WHERE id = $1;`;
    try {
      return await pool.query(sql, [id]);
    } catch (error) {
      process.stderr.write(
        `[AUTH_SERVICE FATAL ERROR - findUserWithPasswordHashById]: ${inspect(error, { depth: null })}\n`,
      );
      throw error;
    }
  },

  async findUserProfileById(id: string) {
    const sql = `
      SELECT
        id,
        username,
        profile_title,
        avatar_url,
        role,
        prefer_system_ai_key,
        has_system_ai_access,
        (gemini_api_key IS NOT NULL AND gemini_api_key <> '') AS has_gemini_key,
        (claude_api_key IS NOT NULL AND claude_api_key <> '') AS has_claude_key,
        created_at,
        updated_at
      FROM users
      WHERE id = $1;
    `;
    try {
      return await pool.query(sql, [id]);
    } catch (error) {
      process.stderr.write(
        `[AUTH_SERVICE FATAL ERROR - findUserProfileById]: ${inspect(error, { depth: null })}\n`,
      );
      throw error;
    }
  },

  async updateUser(
    username: string | null,
    profileTitle: string | null,
    avatarUrl: string | null,
    id: string,
  ) {
    try {
      const sql = `
        UPDATE users
        SET
          username = COALESCE($1, username),
          profile_title = COALESCE($2, profile_title),
          avatar_url = COALESCE($3, avatar_url),
          updated_at = CURRENT_TIMESTAMP
        WHERE id = $4
        RETURNING id, username, profile_title, avatar_url, role, updated_at;
      `;
      return await pool.query(sql, [username, profileTitle, avatarUrl, id]);
    } catch (error) {
      process.stderr.write(
        `[AUTH_SERVICE FATAL ERROR - updateUser]: ${inspect(error, { depth: null })}\n`,
      );
      throw error;
    }
  },

  async updateApiKeys(
    id: string,
    geminiApiKey: string | null,
    claudeApiKey: string | null,
    preferSystemAiKey: boolean | null = null,
  ) {
    try {
      const derivedKey = Buffer.from(
        crypto.hkdfSync(
          "sha256",
          DB_ENCRYPTION_KEY,
          "rotten-lab-byok-v1",
          "aes-256-gcm-key",
          32,
        ),
      );

      let shouldUpdateGemini = false;
      let encryptedGeminiValue: string | null = null;
      if (geminiApiKey !== null) {
        shouldUpdateGemini = true;
        if (geminiApiKey !== "") {
          const iv = crypto.randomBytes(12);
          const cipher = crypto.createCipheriv("aes-256-gcm", derivedKey, iv);
          const ciphertext = Buffer.concat([
            cipher.update(geminiApiKey, "utf8"),
            cipher.final(),
          ]);
          const authTag = cipher.getAuthTag();
          encryptedGeminiValue = `gcm:v1:${iv.toString("base64")}:${authTag.toString("base64")}:${ciphertext.toString("base64")}`;
        }
      }

      let shouldUpdateClaude = false;
      let encryptedClaudeValue: string | null = null;
      if (claudeApiKey !== null) {
        shouldUpdateClaude = true;
        if (claudeApiKey !== "") {
          const iv = crypto.randomBytes(12);
          const cipher = crypto.createCipheriv("aes-256-gcm", derivedKey, iv);
          const ciphertext = Buffer.concat([
            cipher.update(claudeApiKey, "utf8"),
            cipher.final(),
          ]);
          const authTag = cipher.getAuthTag();
          encryptedClaudeValue = `gcm:v1:${iv.toString("base64")}:${authTag.toString("base64")}:${ciphertext.toString("base64")}`;
        }
      }

      const sql = `
        UPDATE users
        SET
          gemini_api_key = CASE
            WHEN $2::boolean THEN $3::text
            ELSE gemini_api_key
          END,
          claude_api_key = CASE
            WHEN $4::boolean THEN $5::text
            ELSE claude_api_key
          END,
          prefer_system_ai_key = COALESCE($6, prefer_system_ai_key),
          updated_at = CURRENT_TIMESTAMP
        WHERE id = $1
        RETURNING id, username, role, updated_at;
      `;

      return await pool.query(sql, [
        id,
        shouldUpdateGemini,
        encryptedGeminiValue,
        shouldUpdateClaude,
        encryptedClaudeValue,
        preferSystemAiKey,
      ]);
    } catch (error) {
      process.stderr.write(
        `[AUTH_SERVICE FATAL ERROR - updateApiKeys]: ${inspect(error, { depth: null })}\n`,
      );
      throw error;
    }
  },

  async updatePassword(hash: string, id: string) {
    try {
      const sql = `
        UPDATE users
        SET password_hash = $1, updated_at = CURRENT_TIMESTAMP
        WHERE id = $2;
      `;
      return await pool.query(sql, [hash, id]);
    } catch (error) {
      process.stderr.write(
        `[AUTH_SERVICE FATAL ERROR - updatePassword]: ${inspect(error, { depth: null })}\n`,
      );
      throw error;
    }
  },

  async countSuperAdmins() {
    try {
      const sql = `SELECT COUNT(*)::int AS count FROM users WHERE role = 'super_admin';`;
      return await pool.query(sql);
    } catch (error) {
      process.stderr.write(
        `[AUTH_SERVICE FATAL ERROR - countSuperAdmins]: ${inspect(error, { depth: null })}\n`,
      );
      throw error;
    }
  },

  async deleteUser(id: string) {
    try {
      const sql = `DELETE FROM users WHERE id = $1 RETURNING id;`;
      return await pool.query(sql, [id]);
    } catch (error) {
      process.stderr.write(
        `[AUTH_SERVICE FATAL ERROR - deleteUser]: ${inspect(error, { depth: null })}\n`,
      );
      throw error;
    }
  },

  async createRefreshToken(
    userId: string,
    tokenHash: string,
    expiresAt: Date,
    userAgent: string | null,
    ipAddress: string | null,
    parentTokenId: string | null = null,
    familyId: string | null = null,
  ) {
    try {
      const sql = `
        INSERT INTO refresh_tokens (user_id, token_hash, expires_at, user_agent, ip_address, parent_token_id, family_id)
        VALUES ($1, $2, $3, $4, $5, $6, COALESCE($7::uuid, gen_random_uuid()))
        RETURNING id, user_id, parent_token_id, family_id, is_revoked, expires_at;
      `;
      return await pool.query(sql, [
        userId,
        tokenHash,
        expiresAt,
        userAgent,
        ipAddress,
        parentTokenId,
        familyId,
      ]);
    } catch (error) {
      process.stderr.write(
        `[AUTH_SERVICE FATAL ERROR - createRefreshToken]: ${inspect(error, { depth: null })}\n`,
      );
      throw error;
    }
  },

  async findRefreshTokenByHash(tokenHash: string) {
    try {
      const sql = `
        SELECT id, user_id, token_hash, parent_token_id, family_id, is_revoked, revoked_at, expires_at, user_agent, ip_address, created_at
        FROM refresh_tokens
        WHERE token_hash = $1;
      `;
      return await pool.query(sql, [tokenHash]);
    } catch (error) {
      process.stderr.write(
        `[AUTH_SERVICE FATAL ERROR - findRefreshTokenByHash]: ${inspect(error, { depth: null })}\n`,
      );
      throw error;
    }
  },

  async revokeRefreshTokenById(id: string) {
    try {
      const sql = `
        UPDATE refresh_tokens
        SET is_revoked = true, revoked_at = CURRENT_TIMESTAMP
        WHERE id = $1 AND is_revoked = false
        RETURNING id;
      `;
      return await pool.query(sql, [id]);
    } catch (error) {
      process.stderr.write(
        `[AUTH_SERVICE FATAL ERROR - revokeRefreshTokenById]: ${inspect(error, { depth: null })}\n`,
      );
      throw error;
    }
  },

  async revokeRefreshTokenByHash(tokenHash: string) {
    try {
      const sql = `
        UPDATE refresh_tokens
        SET is_revoked = true, revoked_at = CURRENT_TIMESTAMP
        WHERE token_hash = $1 AND is_revoked = false
        RETURNING id;
      `;
      return await pool.query(sql, [tokenHash]);
    } catch (error) {
      process.stderr.write(
        `[AUTH_SERVICE FATAL ERROR - revokeRefreshTokenByHash]: ${inspect(error, { depth: null })}\n`,
      );
      throw error;
    }
  },

  async revokeEntireTokenFamily(familyId: string) {
    try {
      const sql = `
        UPDATE refresh_tokens
        SET is_revoked = true, revoked_at = CURRENT_TIMESTAMP
        WHERE family_id = $1 AND is_revoked = false
        RETURNING id;
      `;
      return await pool.query(sql, [familyId]);
    } catch (error) {
      process.stderr.write(
        `[AUTH_SERVICE FATAL ERROR - revokeEntireTokenFamily]: ${inspect(error, { depth: null })}\n`,
      );
      throw error;
    }
  },

  async deleteAllUserRefreshTokens(userId: string) {
    try {
      const sql = `
        DELETE FROM refresh_tokens
        WHERE user_id = $1
        RETURNING id;
      `;
      return await pool.query(sql, [userId]);
    } catch (error) {
      process.stderr.write(
        `[AUTH_SERVICE FATAL ERROR - deleteAllUserRefreshTokens]: ${inspect(error, { depth: null })}\n`,
      );
      throw error;
    }
  },

  async deleteExpiredRefreshTokens() {
    try {
      const sql = `
        DELETE FROM refresh_tokens
        WHERE expires_at < CURRENT_TIMESTAMP
        RETURNING id;
      `;
      return await pool.query(sql);
    } catch (error) {
      process.stderr.write(
        `[AUTH_SERVICE FATAL ERROR - deleteExpiredRefreshTokens]: ${inspect(error, { depth: null })}\n`,
      );
      throw error;
    }
  },
};
