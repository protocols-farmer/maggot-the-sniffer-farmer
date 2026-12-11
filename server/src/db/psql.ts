//src/db/psql.ts
import pg from "pg";
import { inspect } from "node:util";
import { DATABASE_URL } from "../config/env.js";
const { Pool } = pg;

const poolConfig: pg.PoolConfig = {
  connectionString: DATABASE_URL,
  max: 20,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 5000,
  statement_timeout: 10000,
  query_timeout: 10000,
};

export const pool = new Pool(poolConfig);

pool.on("error", (err: Error) => {
  process.stderr.write(
    `[PG_POOL_IDLE_ERROR] FATAL: Unexpected error on idle PostgreSQL client (poolTotal=${pool.totalCount}, poolIdle=${pool.idleCount}, poolWaiting=${pool.waitingCount}): ${inspect(err, { depth: null })}\n`,
  );
});

export const connectWithRetry = async (maxRetries = 5): Promise<boolean> => {
  let lastError: Error | null = null;

  for (let i = 1; i <= maxRetries; i++) {
    try {
      const client = await pool.connect();
      await client.query("SELECT 1");
      client.release();
      console.log("🥹  Database connected and ready.");
      return true;
    } catch (err) {
      lastError = err instanceof Error ? err : new Error(String(err));

      const delay = Math.pow(2, i - 1) * 1000 + Math.random() * 1000;

      process.stderr.write(
        `[DB_CONNECT_RETRY] Database connection failed on attempt ${i} of ${maxRetries}: ${inspect(err, { depth: null })}\n`,
      );

      if (i === maxRetries) break;
      try {
        await new Promise((resolve) => setTimeout(resolve, delay));
      } catch (delayErr) {
        process.stderr.write(
          `[DB_CONNECT_RETRY_DELAY] Waiting before the next database connection attempt failed: ${inspect(delayErr, { depth: null })}\n`,
        );
        throw delayErr;
      }
    }
  }

  throw new Error("🫩  Max retries reached. Database is unreachable.", {
    cause: lastError,
  });
};
