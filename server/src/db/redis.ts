//src/db/redis.ts
import { Redis } from "@upstash/redis";
import { inspect } from "node:util";
import {
  UPSTASH_REDIS_REST_URL,
  UPSTASH_REDIS_REST_TOKEN,
} from "../config/env.js";

export const redisClient = new Redis({
  url: UPSTASH_REDIS_REST_URL,
  token: UPSTASH_REDIS_REST_TOKEN,
});

export const connectRedis = async (): Promise<void> => {
  try {
    await redisClient.ping();
    console.log("🥹  Upstash Redis (REST) reachable and rate limiter active.");
  } catch (err) {
    process.stderr.write(
      `[REDIS_CONNECT_RAW_ERROR] CRITICAL: Failed to reach Upstash Redis API: ${inspect(err, { depth: null })}\n`,
    );
  }
};
