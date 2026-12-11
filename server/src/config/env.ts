// src/config/env.ts
//
// WHAT THIS FILE IS:
// The one place where the backend reads and checks its environment variables.
// Every other file imports its config from here instead of touching process.env.
//
// HOW IT WORKS:
// The first time any file imports this one, the code below runs once, top to bottom:
//   1. Every variable is read and exported under its final name.
//   2. A list of the missing or invalid ones is built.
//   3. If the list is not empty, it is logged and the server exits.
//
// There are NO defaults on purpose. A variable missing from .env (or from the hosting
// dashboard) stops the server and the log names it. Only names are logged, never values.
//
//   process.env["X"]  -> the raw value (a string or undefined)
//   ?.trim()          -> removes stray spaces, does nothing if undefined
//   || ""             -> a missing value becomes "" so the type is always a string.
//                        An empty string counts as "missing" in step 2.
//   parseInt(..., 10) -> turns "30" into the number 30. A missing or non-numeric value
//                        becomes NaN, which is how step 2 detects it.

// --- Server ---
export const PORT = process.env["PORT"]?.trim() || "";
export const HOST = process.env["HOST"]?.trim() || "";

// "development", "production" or "test". Anything that is not "development" gets
// production behavior (rate limits on, Secure cookies).
export const NODE_ENV = process.env["NODE_ENV"]?.trim() || "";
export const IS_DEV = NODE_ENV === "development";

// Comma separated list of frontend URLs allowed to call this API (CORS).
// Example: "http://localhost:3000,https://rotten-lab.vercel.app"
export const CLIENT_URL = process.env["CLIENT_URL"]?.trim() || "";
export const ALLOWED_ORIGINS = CLIENT_URL.split(",").map((o) => o.trim());

// How many reverse proxies sit between the internet and Node.
// 0 = none, 1 = Caddy or nginx, 2 = Cloudflare + Caddy/nginx.
// Used to read the real client IP from the X-Forwarded-For header.
export const TRUSTED_PROXY_HOPS = parseInt(
  process.env["TRUSTED_PROXY_HOPS"]?.trim() || "",
  10,
);

// SameSite attribute of the refresh cookie: exactly "Strict", "Lax" or "None".
//   "Strict" = frontend and API share a parent domain (localhost:3000 + localhost:5000,
//              or app.x.com + api.x.com).
//   "None"   = frontend and API are on different domains (needs HTTPS on both).
export const COOKIE_SAME_SITE = process.env["COOKIE_SAME_SITE"]?.trim() || "";

// --- Database (PostgreSQL) ---
export const DATABASE_URL = process.env["DATABASE_URL"]?.trim() || "";

// --- Redis (Upstash REST API) ---
// Used for rate limiting, login bans, maintenance mode and cron locks.
export const UPSTASH_REDIS_REST_URL =
  process.env["UPSTASH_REDIS_REST_URL"]?.trim() || "";
export const UPSTASH_REDIS_REST_TOKEN =
  process.env["UPSTASH_REDIS_REST_TOKEN"]?.trim() || "";

// --- Cloudinary (image uploads) ---
export const CLOUDINARY_CLOUD_NAME =
  process.env["CLOUDINARY_CLOUD_NAME"]?.trim() || "";
export const CLOUDINARY_API_KEY =
  process.env["CLOUDINARY_API_KEY"]?.trim() || "";
export const CLOUDINARY_API_SECRET =
  process.env["CLOUDINARY_API_SECRET"]?.trim() || "";

// --- Auth & Security ---
// Secret used to sign and verify JWT access tokens.
export const ACCESS_TOKEN_SECRET =
  process.env["ACCESS_TOKEN_SECRET"]?.trim() || "";

// Key used to derive the AES-256-GCM key that encrypts users' saved API keys.
export const DB_ENCRYPTION_KEY = process.env["DB_ENCRYPTION_KEY"]?.trim() || "";

// How long tokens live, in minutes.
export const ACCESS_TOKEN_EXPIRY_MINUTES = parseInt(
  process.env["ACCESS_TOKEN_EXPIRY_MINUTES"]?.trim() || "",
  10,
);
export const REFRESH_TOKEN_EXPIRY_MINUTES = parseInt(
  process.env["REFRESH_TOKEN_EXPIRY_MINUTES"]?.trim() || "",
  10,
);

// Seconds after a refresh token is rotated during which a second request with the old
// token is treated as a concurrent refresh (two tabs), not as theft.
export const REFRESH_REUSE_GRACE_SECONDS = parseInt(
  process.env["REFRESH_REUSE_GRACE_SECONDS"]?.trim() || "",
  10,
);

// --- Auth rate limits ---
// Signup attempts per IP per hour.
export const SIGNUP_LIMIT_PER_HOUR = parseInt(
  process.env["SIGNUP_LIMIT_PER_HOUR"]?.trim() || "",
  10,
);
// Failed logins per IP+username pair before a ban (strict, only bans that pair).
export const LOGIN_PAIR_FAIL_LIMIT = parseInt(
  process.env["LOGIN_PAIR_FAIL_LIMIT"]?.trim() || "",
  10,
);
// Failed logins per IP across all usernames, 1 hour window (loose, shared IPs).
export const LOGIN_IP_FAIL_LIMIT = parseInt(
  process.env["LOGIN_IP_FAIL_LIMIT"]?.trim() || "",
  10,
);

// --- AI Providers (System Default Keys) ---
// Optional at startup so BYOK-only deployments can still boot; services warn if blank.
export const GEMINI_API_KEY = process.env["GEMINI_API_KEY"]?.trim() || "";
export const ANTHROPIC_API_KEY = process.env["ANTHROPIC_API_KEY"]?.trim() || "";

// --- AI scan & chat limits ---
// Max scans (url + repo combined, across both providers) one user may start per day.
export const SCAN_LIMIT_PER_USER_PER_DAY = parseInt(
  process.env["SCAN_LIMIT_PER_USER_PER_DAY"]?.trim() || "",
  10,
);
// Max chat messages one user may send per hour, across all reports.
export const CHAT_LIMIT_PER_USER_PER_HOUR = parseInt(
  process.env["CHAT_LIMIT_PER_USER_PER_HOUR"]?.trim() || "",
  10,
);
// Max AI connection tests (test-connection) one user may run per hour.
export const TEST_CONNECTION_LIMIT_PER_USER_PER_HOUR = parseInt(
  process.env["TEST_CONNECTION_LIMIT_PER_USER_PER_HOUR"]?.trim() || "",
  10,
);
// Max scans one single user may have sitting in pending/processing at once.
export const MAX_CONCURRENT_SCANS_PER_USER = parseInt(
  process.env["MAX_CONCURRENT_SCANS_PER_USER"]?.trim() || "",
  10,
);
// Max scans the whole server may run in pending/processing at once, across every
// user. Protects the single Node process (Chromium plus Semgrep/Gitleaks/Trivy all
// run in-process today) from being overwhelmed by too many simultaneous scans.
export const MAX_GLOBAL_CONCURRENT_SCANS = parseInt(
  process.env["MAX_GLOBAL_CONCURRENT_SCANS"]?.trim() || "",
  10,
);

// ---------------------------------------------------------------------------
// 2. Build the list of every missing or invalid variable.
// ---------------------------------------------------------------------------
const missingVariables: string[] = [];

// Server
if (
  !PORT ||
  Number.isNaN(parseInt(PORT, 10)) ||
  parseInt(PORT, 10) < 1 ||
  parseInt(PORT, 10) > 65535
)
  missingVariables.push("PORT (must be a port number, 1-65535)");
if (!HOST) missingVariables.push("HOST");
if (
  NODE_ENV !== "development" &&
  NODE_ENV !== "production" &&
  NODE_ENV !== "test"
)
  missingVariables.push(
    'NODE_ENV (must be exactly "development", "production" or "test")',
  );
if (!CLIENT_URL) missingVariables.push("CLIENT_URL");
if (Number.isNaN(TRUSTED_PROXY_HOPS) || TRUSTED_PROXY_HOPS < 0)
  missingVariables.push("TRUSTED_PROXY_HOPS (whole number, 0 or more)");
if (
  COOKIE_SAME_SITE !== "Strict" &&
  COOKIE_SAME_SITE !== "Lax" &&
  COOKIE_SAME_SITE !== "None"
)
  missingVariables.push(
    'COOKIE_SAME_SITE (must be exactly "Strict", "Lax" or "None")',
  );

// Database
if (!DATABASE_URL) missingVariables.push("DATABASE_URL");

// Redis
if (!UPSTASH_REDIS_REST_URL) missingVariables.push("UPSTASH_REDIS_REST_URL");
if (!UPSTASH_REDIS_REST_TOKEN)
  missingVariables.push("UPSTASH_REDIS_REST_TOKEN");

// Cloudinary
if (!CLOUDINARY_CLOUD_NAME) missingVariables.push("CLOUDINARY_CLOUD_NAME");
if (!CLOUDINARY_API_KEY) missingVariables.push("CLOUDINARY_API_KEY");
if (!CLOUDINARY_API_SECRET) missingVariables.push("CLOUDINARY_API_SECRET");

// Auth & Security
if (ACCESS_TOKEN_SECRET.length < 32)
  missingVariables.push(
    "ACCESS_TOKEN_SECRET (missing or shorter than 32 characters, generate one with: openssl rand -hex 48)",
  );
if (DB_ENCRYPTION_KEY.length < 32)
  missingVariables.push(
    "DB_ENCRYPTION_KEY (missing or shorter than 32 characters, generate one with: openssl rand -hex 48)",
  );
if (
  Number.isNaN(ACCESS_TOKEN_EXPIRY_MINUTES) ||
  ACCESS_TOKEN_EXPIRY_MINUTES < 1
)
  missingVariables.push(
    "ACCESS_TOKEN_EXPIRY_MINUTES (whole number, 1 or more)",
  );
if (
  Number.isNaN(REFRESH_TOKEN_EXPIRY_MINUTES) ||
  REFRESH_TOKEN_EXPIRY_MINUTES < 1
)
  missingVariables.push(
    "REFRESH_TOKEN_EXPIRY_MINUTES (whole number, 1 or more)",
  );
if (
  Number.isNaN(REFRESH_REUSE_GRACE_SECONDS) ||
  REFRESH_REUSE_GRACE_SECONDS < 1
)
  missingVariables.push(
    "REFRESH_REUSE_GRACE_SECONDS (whole number, 1 or more)",
  );

// Auth rate limits
if (Number.isNaN(SIGNUP_LIMIT_PER_HOUR) || SIGNUP_LIMIT_PER_HOUR < 1)
  missingVariables.push("SIGNUP_LIMIT_PER_HOUR (whole number, 1 or more)");
if (Number.isNaN(LOGIN_PAIR_FAIL_LIMIT) || LOGIN_PAIR_FAIL_LIMIT < 1)
  missingVariables.push("LOGIN_PAIR_FAIL_LIMIT (whole number, 1 or more)");
if (Number.isNaN(LOGIN_IP_FAIL_LIMIT) || LOGIN_IP_FAIL_LIMIT < 1)
  missingVariables.push("LOGIN_IP_FAIL_LIMIT (whole number, 1 or more)");

// AI scan & chat limits
if (
  Number.isNaN(SCAN_LIMIT_PER_USER_PER_DAY) ||
  SCAN_LIMIT_PER_USER_PER_DAY < 1
)
  missingVariables.push(
    "SCAN_LIMIT_PER_USER_PER_DAY (whole number, 1 or more)",
  );
if (
  Number.isNaN(CHAT_LIMIT_PER_USER_PER_HOUR) ||
  CHAT_LIMIT_PER_USER_PER_HOUR < 1
)
  missingVariables.push(
    "CHAT_LIMIT_PER_USER_PER_HOUR (whole number, 1 or more)",
  );
if (
  Number.isNaN(TEST_CONNECTION_LIMIT_PER_USER_PER_HOUR) ||
  TEST_CONNECTION_LIMIT_PER_USER_PER_HOUR < 1
)
  missingVariables.push(
    "TEST_CONNECTION_LIMIT_PER_USER_PER_HOUR (whole number, 1 or more)",
  );
if (
  Number.isNaN(MAX_CONCURRENT_SCANS_PER_USER) ||
  MAX_CONCURRENT_SCANS_PER_USER < 1
)
  missingVariables.push(
    "MAX_CONCURRENT_SCANS_PER_USER (whole number, 1 or more)",
  );
if (
  Number.isNaN(MAX_GLOBAL_CONCURRENT_SCANS) ||
  MAX_GLOBAL_CONCURRENT_SCANS < 1
)
  missingVariables.push(
    "MAX_GLOBAL_CONCURRENT_SCANS (whole number, 1 or more)",
  );

// ---------------------------------------------------------------------------
// 3. If anything is missing or invalid, log one FATAL message and stop.
// ---------------------------------------------------------------------------
if (missingVariables.length > 0) {
  process.stderr.write(
    `[ENV FATAL] Server failed to start. Missing or invalid environment variables:\n - ${missingVariables.join("\n - ")}\n`,
  );
  process.exit(1);
}
