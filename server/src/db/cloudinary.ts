//src/db/cloudinary.ts
import { v2 as cloudinary } from "cloudinary";
import { inspect } from "node:util";
import {
  CLOUDINARY_CLOUD_NAME,
  CLOUDINARY_API_KEY,
  CLOUDINARY_API_SECRET,
} from "../config/env.js";

cloudinary.config({
  cloud_name: CLOUDINARY_CLOUD_NAME,
  api_key: CLOUDINARY_API_KEY,
  api_secret: CLOUDINARY_API_SECRET,
  secure: true,
});

export const mediaStorage = cloudinary;

export const verifyCloudinary = async (): Promise<void> => {
  try {
    await cloudinary.api.ping();
    console.log("🥹  Cloudinary configuration loaded and authenticated.");
  } catch (err: any) {
    // Cloudinary puts "api_key:api_secret" in request_options.auth. Everything else is logged as received.
    const rawErrorForLog: any = err instanceof Error ? err : { ...err };
    if (rawErrorForLog?.request_options?.auth) {
      rawErrorForLog.request_options = {
        ...rawErrorForLog.request_options,
        auth: "[REDACTED api_key:api_secret]",
      };
    }
    process.stderr.write(
      `[CLOUDINARY_PING_RAW_ERROR] ${inspect(rawErrorForLog, { depth: null })}\n`,
    );
    process.stderr.write(
      "⚠️  WARNING: Backend is starting, but image uploads will fail until network to Cloudinary is restored.\n",
    );
  }
};
