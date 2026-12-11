//src/features/ai/core-scanners/webScanner.service.ts
import { chromium } from "playwright";
import type { Browser } from "playwright";
import dns from "node:dns/promises";
import net from "node:net";
import tls from "node:tls";
import { URL } from "node:url";
import { inspect } from "node:util";

export interface WebScanFinding {
  file_path: string;
  vulnerability_name: string;
  severity: "Low" | "Medium" | "High" | "Critical";
  code_snippet: string;
}

const WEB_SCAN_RULES = [
  {
    name: "Exposed Client-Side Firebase Admin/API Keys",
    severity: "High" as const,
    regex: /(?<![0-9A-Za-z_-])AIzaSy[0-9A-Za-z_-]{33}/g,
  },
  {
    name: "Exposed Stripe Publishable/Secret Keys",
    severity: "High" as const,
    regex: /(?<![a-zA-Z0-9_])(?:pk_live_|sk_live_)[a-zA-Z0-9]{24,256}/g,
  },
  {
    name: "Exposed Internal Bearer / JWT Secret Payload Token",
    severity: "High" as const,
    regex:
      /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{10,4096}\.[A-Za-z0-9_-]{10,4096}\.[A-Za-z0-9_-]{10,4096}/g,
  },
  {
    name: "Leaked Production Database Credentials Configuration",
    severity: "Critical" as const,
    regex:
      /(?<![a-zA-Z0-9])(?:postgres|mysql|mongodb):\/\/[A-Za-z0-9_+:-]{1,256}@[A-Za-z0-9._-]{1,253}:\d{1,5}\/[A-Za-z0-9._-]{1,128}/gi,
  },
  {
    name: "Shipped Development Source-Map Access Link",
    severity: "Low" as const,
    regex: /\/\/#[ \t]{0,16}sourceMappingURL=[A-Za-z0-9._-]{1,256}\.map/g,
  },
  {
    name: "Exposed GitHub Personal Access Token",
    severity: "Critical" as const,
    regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,256}\b/g,
  },
  {
    name: "Exposed AWS Access Key ID",
    severity: "Critical" as const,
    regex: /\bAKIA[0-9A-Z]{16}\b/g,
  },
  {
    name: "Exposed Slack Token",
    severity: "High" as const,
    regex: /(?<![A-Za-z0-9-])xox[bpoars]-[A-Za-z0-9-]{10,256}\b/g,
  },
  {
    name: "Exposed SendGrid API Key",
    severity: "High" as const,
    regex: /\bSG\.[A-Za-z0-9\-_]{22}\.[A-Za-z0-9\-_]{43}\b/g,
  },
  {
    name: "Exposed Twilio API Key SID",
    severity: "High" as const,
    regex: /\bSK[0-9a-f]{32}\b/g,
  },
  {
    name: "Exposed npm Access Token",
    severity: "High" as const,
    regex: /\bnpm_[A-Za-z0-9]{36}\b/g,
  },
  {
    name: "Exposed Google OAuth Client Secret",
    severity: "High" as const,
    regex: /(?<![A-Za-z0-9_-])GOCSPX-[A-Za-z0-9_-]{20,256}\b/g,
  },
  {
    name: "Embedded Private Key Block",
    severity: "Critical" as const,
    regex:
      /-----BEGIN (?:RSA |DSA |EC |OPENSSH |PGP )?PRIVATE KEY( BLOCK)?-----/g,
  },
  {
    name: "Exposed OpenAI API Key",
    severity: "Critical" as const,
    regex: /(?<![A-Za-z0-9_-])sk-(?!ant-)(?:proj-)?[A-Za-z0-9_-]{40,200}/g,
  },
  {
    name: "Exposed Anthropic API Key",
    severity: "Critical" as const,
    regex: /(?<![A-Za-z0-9_-])sk-ant-[A-Za-z0-9_-]{60,200}/g,
  },
  {
    name: "Exposed Hugging Face Token",
    severity: "High" as const,
    regex: /(?<![A-Za-z0-9_])hf_[A-Za-z0-9]{34,}/g,
  },
  {
    name: "Exposed Resend API Key",
    severity: "High" as const,
    regex: /(?<![A-Za-z0-9_])re_[A-Za-z0-9]{6,}_[A-Za-z0-9]{20,}/g,
  },
  {
    name: "Exposed Mailgun API Key",
    severity: "High" as const,
    regex: /(?<![A-Za-z0-9_-])key-[0-9a-f]{32}(?![0-9a-f])/g,
  },
  {
    name: "Exposed DigitalOcean Token",
    severity: "Critical" as const,
    regex: /(?<![A-Za-z0-9_])dop_v1_[a-f0-9]{64}/g,
  },
  {
    name: "Exposed Stripe Restricted Key",
    severity: "High" as const,
    regex: /(?<![A-Za-z0-9_])rk_live_[A-Za-z0-9]{24,256}/g,
  },
  {
    name: "Exposed GitHub Fine-Grained Token",
    severity: "Critical" as const,
    regex: /(?<![A-Za-z0-9_])github_pat_[A-Za-z0-9_]{60,120}/g,
  },
  {
    name: "Exposed Shopify Admin Token",
    severity: "Critical" as const,
    regex: /(?<![A-Za-z0-9_])shpat_[a-f0-9]{32}/g,
  },
  {
    name: "Exposed Mapbox Secret Token",
    severity: "High" as const,
    regex: /(?<![A-Za-z0-9_-])sk\.[A-Za-z0-9_-]{60,}\.[A-Za-z0-9_-]{20,}/g,
  },
  {
    name: "Exposed Telegram Bot Token",
    severity: "High" as const,
    regex: /(?<![0-9])\d{8,10}:[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])/g,
  },
  {
    name: "Exposed Discord Webhook URL",
    severity: "Medium" as const,
    regex:
      /https:\/\/(?:discord|discordapp)\.com\/api\/webhooks\/\d{15,25}\/[A-Za-z0-9_-]{40,100}/g,
  },
  {
    name: "Exposed Supabase Secret Key",
    severity: "Critical" as const,
    regex: /(?<![A-Za-z0-9_])sb_secret_[A-Za-z0-9_-]{20,}/g,
  },
  {
    name: "Local/Private URL Shipped to Production",
    severity: "Low" as const,
    regex:
      /https?:\/\/(?:localhost|127\.0\.0\.1|0\.0\.0\.0|192\.168\.\d{1,3}\.\d{1,3}|10\.\d{1,3}\.\d{1,3}\.\d{1,3})(?::\d{1,5})?/g,
  },
];

// The User-Agent sent by the headless browser AND by every probe request below.
const WEB_SCAN_USER_AGENT =
  "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 AppSec-Review-Terminal/1.0";

// --- Probe limits (rule R5 / R8) ---
const WEB_PROBE_TIMEOUT_MS = 4000;
const WEB_PROBE_MAX_BODY_BYTES = 64 * 1024;
const WEB_PROBE_MAX_SOURCE_MAP_BYTES = 2 * 1024 * 1024;
const WEB_PROBE_BATCH_SIZE = 5;
const WEB_PROBE_MAX_CONSECUTIVE_NETWORK_FAILURES = 5;
const WEB_TLS_TIMEOUT_MS = 8000;
const WEB_TLS_EXPIRY_WARNING_DAYS = 14;
const WEB_HSTS_MIN_MAX_AGE_SECONDS = 15552000;

// --- Discovery set caps (2.5) ---
const MAX_SUPABASE_PROJECT_URLS = 2;
const MAX_SUPABASE_ANON_KEYS = 2;
const MAX_SUPABASE_TABLE_NAMES = 30;
const MAX_FIREBASE_DB_URLS = 3;
const MAX_FIREBASE_PROJECT_IDS = 2;
const MAX_FIREBASE_COLLECTIONS = 15;
const MAX_FIREBASE_BUCKETS = 3;
const MAX_S3_BUCKET_NAMES = 5;
const MAX_GCS_BUCKET_NAMES = 5;
const MAX_SAME_ORIGIN_SCRIPT_URLS = 20;
const MAX_SOURCE_MAP_URLS = 20;
const MAX_API_ENDPOINT_URLS = 3;
const MAX_FIRESTORE_REQUESTS = 15;

// Cookie names that look like a login session (2.4).
const SESSION_COOKIE_NAME_REGEX =
  /session|token|auth|jwt|sid|sess|sso|csrf|xsrf|remember|login|refresh|access|supabase|sb-|next-auth|__session|connect\.sid|phpsessid/i;

// Error pages that leak stack traces or debug output (2.4).
const DEBUG_LEAK_REGEX =
  /at\s+\S+\s+\([^)]*:\d+:\d+\)|Traceback \(most recent call last\)|SQLSTATE\[|You have an error in your SQL syntax|ORA-\d{5}|Werkzeug Debugger|Whoops! There was an error|DEBUG = True/;

// URL markers of a development build (2.4).
const DEVELOPMENT_BUILD_MARKERS = [
  ".development.js",
  "/_next/webpack-hmr",
  "/@vite/client",
  "react-refresh",
];

// Outdated JavaScript libraries (2.4). A version is vulnerable when it is lower than the
// fixed version that has the same major number, or when its major number is lower than
// every listed fixed version.
const KNOWN_VULNERABLE_LIBRARIES = [
  {
    name: "jQuery",
    bannerRegex: /jQuery (?:JavaScript Library )?v(\d+\.\d+\.\d+)/,
    urlRegex: /jquery(?:\.min)?[@/-]v?(\d+\.\d+\.\d+)/i,
    fixedVersions: ["3.5.0"],
    severity: "Medium" as const,
    reason: "Known cross-site scripting (XSS) flaws in versions before 3.5.0.",
  },
  {
    name: "Bootstrap",
    bannerRegex: /Bootstrap v(\d+\.\d+\.\d+)/,
    urlRegex: /bootstrap(?:\.min)?[@/-]v?(\d+\.\d+\.\d+)/i,
    fixedVersions: ["3.4.1", "4.3.1"],
    severity: "Medium" as const,
    reason:
      "Known cross-site scripting (XSS) flaws in versions before 3.4.1 (3.x) and 4.3.1 (4.x).",
  },
  {
    name: "AngularJS",
    bannerRegex: /AngularJS v(1\.\d+\.\d+)/,
    urlRegex: /angular(?:\.min)?(?:\.js)?[@/-]v?(1\.\d+\.\d+)/i,
    fixedVersions: ["2.0.0"],
    severity: "High" as const,
    reason:
      "AngularJS 1.x is end of life and no longer receives security fixes.",
  },
  {
    name: "lodash",
    bannerRegex: /\blodash(?:\.js)?\s+v?(\d+\.\d+\.\d+)/i,
    urlRegex: /lodash(?:\.js)?(?:\.min)?[@/-]v?(\d+\.\d+\.\d+)/i,
    fixedVersions: ["4.17.21"],
    severity: "High" as const,
    reason:
      "Known prototype pollution and command injection flaws in versions before 4.17.21.",
  },
  {
    name: "moment",
    bannerRegex: /moment\.js[\s\S]{0,40}?version\s*:\s*(\d+\.\d+\.\d+)/,
    urlRegex: /moment(?:\.js)?(?:\.min)?[@/-]v?(\d+\.\d+\.\d+)/i,
    fixedVersions: ["2.29.4"],
    severity: "Medium" as const,
    reason:
      "Known ReDoS and path traversal flaws in versions before 2.29.4.",
  },
];

// Files and paths that should never be publicly reachable (2.6).
const PATH_PROBES = [
  { path: "/.env", name: "Exposed Environment File (/.env)", severity: "Critical" as const, mustMatch: /^\s*[A-Z][A-Z0-9_]{2,}\s*=\s*\S+/m, allowHtml: false, textual: true },
  { path: "/.env.local", name: "Exposed Environment File (/.env.local)", severity: "Critical" as const, mustMatch: /^\s*[A-Z][A-Z0-9_]{2,}\s*=\s*\S+/m, allowHtml: false, textual: true },
  { path: "/.env.production", name: "Exposed Environment File (/.env.production)", severity: "Critical" as const, mustMatch: /^\s*[A-Z][A-Z0-9_]{2,}\s*=\s*\S+/m, allowHtml: false, textual: true },
  { path: "/.env.development", name: "Exposed Environment File (/.env.development)", severity: "Critical" as const, mustMatch: /^\s*[A-Z][A-Z0-9_]{2,}\s*=\s*\S+/m, allowHtml: false, textual: true },
  { path: "/.env.backup", name: "Exposed Environment File (/.env.backup)", severity: "Critical" as const, mustMatch: /^\s*[A-Z][A-Z0-9_]{2,}\s*=\s*\S+/m, allowHtml: false, textual: true },
  { path: "/.git/HEAD", name: "Exposed .git Folder", severity: "High" as const, mustMatch: /^ref:\s*refs\/heads\//, allowHtml: false, textual: true },
  { path: "/.git/config", name: "Exposed .git Folder", severity: "High" as const, mustMatch: /\[core\]/, allowHtml: false, textual: true },
  { path: "/.DS_Store", name: "Exposed .DS_Store File", severity: "Low" as const, mustMatch: /Bud1/, allowHtml: false, textual: false },
  { path: "/backup.zip", name: "Downloadable Backup Archive", severity: "High" as const, mustMatch: /^PK\x03\x04/, allowHtml: false, textual: false },
  { path: "/site.zip", name: "Downloadable Backup Archive", severity: "High" as const, mustMatch: /^PK\x03\x04/, allowHtml: false, textual: false },
  { path: "/www.zip", name: "Downloadable Backup Archive", severity: "High" as const, mustMatch: /^PK\x03\x04/, allowHtml: false, textual: false },
  { path: "/backup.sql", name: "Exposed Database Dump", severity: "Critical" as const, mustMatch: /CREATE TABLE|INSERT INTO|DROP TABLE/i, allowHtml: false, textual: true },
  { path: "/db.sql", name: "Exposed Database Dump", severity: "Critical" as const, mustMatch: /CREATE TABLE|INSERT INTO|DROP TABLE/i, allowHtml: false, textual: true },
  { path: "/dump.sql", name: "Exposed Database Dump", severity: "Critical" as const, mustMatch: /CREATE TABLE|INSERT INTO|DROP TABLE/i, allowHtml: false, textual: true },
  { path: "/database.sql", name: "Exposed Database Dump", severity: "Critical" as const, mustMatch: /CREATE TABLE|INSERT INTO|DROP TABLE/i, allowHtml: false, textual: true },
  { path: "/config.json", name: "Exposed Config File", severity: "High" as const, mustMatch: /"(?:password|secret|api_?key|token|connectionstring)"\s*:/i, allowHtml: false, textual: true },
  { path: "/appsettings.json", name: "Exposed Config File", severity: "High" as const, mustMatch: /"(?:password|secret|api_?key|token|connectionstring)"\s*:/i, allowHtml: false, textual: true },
  { path: "/.npmrc", name: "Exposed .npmrc", severity: "High" as const, mustMatch: /_authToken|registry=/, allowHtml: false, textual: true },
  { path: "/.htpasswd", name: "Exposed .htpasswd", severity: "High" as const, mustMatch: /^[^:\s]+:\S{10,}/m, allowHtml: false, textual: true },
  { path: "/web.config", name: "Exposed web.config", severity: "Medium" as const, mustMatch: /<configuration/i, allowHtml: true, textual: true },
  { path: "/docker-compose.yml", name: "Exposed docker-compose.yml", severity: "Medium" as const, mustMatch: /^services:/m, allowHtml: false, textual: true },
  { path: "/wp-config.php.bak", name: "Exposed WordPress Config Backup", severity: "Critical" as const, mustMatch: /DB_PASSWORD/, allowHtml: false, textual: true },
  { path: "/wp-config.php~", name: "Exposed WordPress Config Backup", severity: "Critical" as const, mustMatch: /DB_PASSWORD/, allowHtml: false, textual: true },
  { path: "/wp-config.php.save", name: "Exposed WordPress Config Backup", severity: "Critical" as const, mustMatch: /DB_PASSWORD/, allowHtml: false, textual: true },
  { path: "/.aws/credentials", name: "Exposed AWS Credentials File", severity: "Critical" as const, mustMatch: /aws_access_key_id/i, allowHtml: false, textual: true },
  { path: "/id_rsa", name: "Exposed SSH Private Key", severity: "Critical" as const, mustMatch: /BEGIN (?:RSA |OPENSSH |EC )?PRIVATE KEY/, allowHtml: false, textual: true },
  { path: "/.ssh/id_rsa", name: "Exposed SSH Private Key", severity: "Critical" as const, mustMatch: /BEGIN (?:RSA |OPENSSH |EC )?PRIVATE KEY/, allowHtml: false, textual: true },
  { path: "/server-status", name: "Apache Server Status Exposed", severity: "Medium" as const, mustMatch: /Apache Server Status/i, allowHtml: true, textual: true },
  { path: "/phpinfo.php", name: "phpinfo() Page Exposed", severity: "Medium" as const, mustMatch: /PHP Version/, allowHtml: true, textual: true },
  { path: "/info.php", name: "phpinfo() Page Exposed", severity: "Medium" as const, mustMatch: /PHP Version/, allowHtml: true, textual: true },
  { path: "/phpmyadmin/", name: "Database Admin Panel Exposed", severity: "High" as const, mustMatch: /phpMyAdmin|Adminer/, allowHtml: true, textual: true },
  { path: "/adminer.php", name: "Database Admin Panel Exposed", severity: "High" as const, mustMatch: /phpMyAdmin|Adminer/, allowHtml: true, textual: true },
  { path: "/actuator/env", name: "Spring Actuator Environment Exposed", severity: "Critical" as const, mustMatch: /"propertySources"|"activeProfiles"/, allowHtml: false, textual: true },
  { path: "/actuator", name: "Spring Actuator Endpoints Exposed", severity: "Medium" as const, mustMatch: /"_links"/, allowHtml: false, textual: true },
  { path: "/swagger.json", name: "Public API Documentation Exposed", severity: "Low" as const, mustMatch: /swagger|openapi|graphiql/i, allowHtml: true, textual: true },
  { path: "/openapi.json", name: "Public API Documentation Exposed", severity: "Low" as const, mustMatch: /swagger|openapi|graphiql/i, allowHtml: true, textual: true },
  { path: "/v3/api-docs", name: "Public API Documentation Exposed", severity: "Low" as const, mustMatch: /swagger|openapi|graphiql/i, allowHtml: true, textual: true },
  { path: "/api-docs", name: "Public API Documentation Exposed", severity: "Low" as const, mustMatch: /swagger|openapi|graphiql/i, allowHtml: true, textual: true },
  { path: "/swagger-ui/", name: "Public API Documentation Exposed", severity: "Low" as const, mustMatch: /swagger|openapi|graphiql/i, allowHtml: true, textual: true },
  { path: "/docs", name: "Public API Documentation Exposed", severity: "Low" as const, mustMatch: /swagger|openapi|graphiql/i, allowHtml: true, textual: true },
  { path: "/graphiql", name: "Public API Documentation Exposed", severity: "Low" as const, mustMatch: /swagger|openapi|graphiql/i, allowHtml: true, textual: true },
  { path: "/graphql?query=%7B__schema%7BqueryType%7Bname%7D%7D%7D", name: "GraphQL Introspection Enabled", severity: "Medium" as const, mustMatch: /"__schema"/, allowHtml: false, textual: true },
  { path: "/uploads/", name: "Directory Listing Enabled", severity: "Medium" as const, mustMatch: /<title>Index of \/|Directory listing for \//i, allowHtml: true, textual: true },
  { path: "/backup/", name: "Directory Listing Enabled", severity: "Medium" as const, mustMatch: /<title>Index of \/|Directory listing for \//i, allowHtml: true, textual: true },
  { path: "/backups/", name: "Directory Listing Enabled", severity: "Medium" as const, mustMatch: /<title>Index of \/|Directory listing for \//i, allowHtml: true, textual: true },
  { path: "/logs/", name: "Directory Listing Enabled", severity: "Medium" as const, mustMatch: /<title>Index of \/|Directory listing for \//i, allowHtml: true, textual: true },
  { path: "/files/", name: "Directory Listing Enabled", severity: "Medium" as const, mustMatch: /<title>Index of \/|Directory listing for \//i, allowHtml: true, textual: true },
  { path: "/tmp/", name: "Directory Listing Enabled", severity: "Medium" as const, mustMatch: /<title>Index of \/|Directory listing for \//i, allowHtml: true, textual: true },
  { path: "/private/", name: "Directory Listing Enabled", severity: "Medium" as const, mustMatch: /<title>Index of \/|Directory listing for \//i, allowHtml: true, textual: true },
  { path: "/error.log", name: "Exposed Log File", severity: "Medium" as const, mustMatch: /Stack trace|Traceback|Exception|\bERROR\b/, allowHtml: false, textual: true },
  { path: "/debug.log", name: "Exposed Log File", severity: "Medium" as const, mustMatch: /Stack trace|Traceback|Exception|\bERROR\b/, allowHtml: false, textual: true },
  { path: "/npm-debug.log", name: "Exposed Log File", severity: "Medium" as const, mustMatch: /Stack trace|Traceback|Exception|\bERROR\b/, allowHtml: false, textual: true },
  { path: "/storage/logs/laravel.log", name: "Exposed Log File", severity: "Medium" as const, mustMatch: /Stack trace|Traceback|Exception|\bERROR\b/, allowHtml: false, textual: true },
];

// Hosting providers whose dangling CNAME records can be claimed by someone else (2.8).
const SUBDOMAIN_TAKEOVER_SUFFIXES = [
  "github.io",
  "herokuapp.com",
  "s3.amazonaws.com",
  "azurewebsites.net",
  "cloudapp.net",
  "netlify.app",
  "surge.sh",
  "ghost.io",
  "pages.dev",
  "fastly.net",
];

const HIGH_PRIORITY_TERMS = [
  "admin",
  "login",
  "auth",
  "dashboard",
  "account",
  "settings",
  "profile",
  "api",
  "user",
];

export const webScannerService = {
  async validateNetworkTarget(targetUrl: string): Promise<void> {
    try {
      const parsed = new URL(targetUrl);

      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
        throw new Error("Port/Protocol Violation");
      }

      if (parsed.port !== "" && parsed.port !== "80" && parsed.port !== "443") {
        throw new Error("Port/Protocol Violation");
      }

      const hostname = parsed.hostname;
      const lookups = await dns.lookup(hostname, { all: true });

      for (const lookup of lookups) {
        const ip = lookup.address;
        const family = lookup.family;

        if (family === 4) {
          const octets = ip.split(".").map((part) => parseInt(part, 10));
          const first = octets[0] ?? -1;
          const second = octets[1] ?? -1;

          if (ip === "169.254.169.254") throw new Error("SSRF Protection");
          if (first === 0) throw new Error("SSRF Protection");
          if (first === 127) throw new Error("SSRF Protection");
          if (first === 10) throw new Error("SSRF Protection");
          if (first === 192 && second === 168)
            throw new Error("SSRF Protection");
          if (first === 169 && second === 254)
            throw new Error("SSRF Protection");
          if (first === 172 && second >= 16 && second <= 31)
            throw new Error("SSRF Protection");
          if (first === 100 && second >= 64 && second <= 127)
            throw new Error("SSRF Protection");
        }

        if (family === 6) {
          const lower = ip.toLowerCase();
          if (lower === "::1" || lower === "::")
            throw new Error("SSRF Protection");
          if (lower.startsWith("fe80:") || lower.startsWith("fe80::"))
            throw new Error("SSRF Protection");
          if (lower.startsWith("fc") || lower.startsWith("fd"))
            throw new Error("SSRF Protection");
          if (lower.startsWith("::ffff:")) {
            const tail = lower.split("::ffff:")[1] || "";
            if (tail.includes(".")) {
              const octets = tail.split(".").map((part) => parseInt(part, 10));
              const first = octets[0] ?? -1;
              const second = octets[1] ?? -1;
              if (
                tail === "169.254.169.254" ||
                first === 0 ||
                first === 127 ||
                first === 10 ||
                (first === 192 && second === 168) ||
                (first === 169 && second === 254) ||
                (first === 172 && second >= 16 && second <= 31) ||
                (first === 100 && second >= 64 && second <= 127)
              ) {
                throw new Error("SSRF Protection");
              }
            } else {
              const hexGroups = tail.split(":");
              if (hexGroups.length === 2) {
                const highWord = parseInt(hexGroups[0] || "0", 16);
                const first = (highWord >> 8) & 0xff;
                const second = highWord & 0xff;
                if (
                  first === 0 ||
                  first === 127 ||
                  first === 10 ||
                  (first === 192 && second === 168) ||
                  (first === 169 && second === 254) ||
                  (first === 172 && second >= 16 && second <= 31) ||
                  (first === 100 && second >= 64 && second <= 127)
                ) {
                  throw new Error("SSRF Protection");
                }
              }
            }
          }
        }
      }
    } catch (err: any) {
      if (err.message === "Port/Protocol Violation") {
        throw new Error(
          "Security Violation: Only HTTP/HTTPS on ports 80 and 443 are permitted.",
        );
      }
      if (err.message === "SSRF Protection") {
        throw new Error(
          "Security Violation: Requesting internal or metadata IP addresses is strictly prohibited.",
        );
      }
      process.stderr.write(
        `[WEB_SCAN_DNS_ERROR] Failed to verify host ${JSON.stringify(targetUrl)}: ${inspect(err, { depth: null })}\n`,
      );
      throw new Error(
        `DNS Resolution Failed: Unable to verify host ${targetUrl}`,
      );
    }
  },

  async isRequestTargetSafe(requestUrl: string): Promise<boolean> {
    try {
      const parsed = new URL(requestUrl);

      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
        return false;
      }

      if (parsed.port !== "" && parsed.port !== "80" && parsed.port !== "443") {
        return false;
      }

      const hostname = parsed.hostname;
      const lookups = await dns.lookup(hostname, { all: true });

      for (const lookup of lookups) {
        const ip = lookup.address;
        const family = lookup.family;

        if (family === 4) {
          const octets = ip.split(".").map((part) => parseInt(part, 10));
          const first = octets[0] ?? -1;
          const second = octets[1] ?? -1;

          if (ip === "169.254.169.254") return false;
          if (first === 0) return false;
          if (first === 127) return false;
          if (first === 10) return false;
          if (first === 192 && second === 168) return false;
          if (first === 169 && second === 254) return false;
          if (first === 172 && second >= 16 && second <= 31) return false;
          if (first === 100 && second >= 64 && second <= 127) return false;
        }

        if (family === 6) {
          const lower = ip.toLowerCase();
          if (lower === "::1" || lower === "::") return false;
          if (lower.startsWith("fe80:") || lower.startsWith("fe80::"))
            return false;
          if (lower.startsWith("fc") || lower.startsWith("fd")) return false;
          if (lower.startsWith("::ffff:")) {
            const tail = lower.split("::ffff:")[1] || "";
            if (tail.includes(".")) {
              const octets = tail.split(".").map((part) => parseInt(part, 10));
              const first = octets[0] ?? -1;
              const second = octets[1] ?? -1;
              if (
                tail === "169.254.169.254" ||
                first === 0 ||
                first === 127 ||
                first === 10 ||
                (first === 192 && second === 168) ||
                (first === 169 && second === 254) ||
                (first === 172 && second >= 16 && second <= 31) ||
                (first === 100 && second >= 64 && second <= 127)
              ) {
                return false;
              }
            } else {
              const hexGroups = tail.split(":");
              if (hexGroups.length === 2) {
                const highWord = parseInt(hexGroups[0] || "0", 16);
                const first = (highWord >> 8) & 0xff;
                const second = highWord & 0xff;
                if (
                  first === 0 ||
                  first === 127 ||
                  first === 10 ||
                  (first === 192 && second === 168) ||
                  (first === 169 && second === 254) ||
                  (first === 172 && second >= 16 && second <= 31) ||
                  (first === 100 && second >= 64 && second <= 127)
                ) {
                  return false;
                }
              }
            }
          }
        }
      }

      return true;
    } catch (err: any) {
      process.stderr.write(
        `[SSRF_CHECK_FAILED] Could not resolve DNS for mid-crawl request target, blocking it to be safe: ${JSON.stringify(requestUrl)}. Error: ${inspect(err, { depth: null })}\n`,
      );
      return false;
    }
  },

  async runScan(
    targetUrl: string,
    abortSignal?: AbortSignal,
  ): Promise<WebScanFinding[]> {
    const findings: WebScanFinding[] = [];
    const timestamp = new Date().toISOString();

    process.stdout.write(
      `[WEB_SCAN_START] [${timestamp}] Spawning deep crawable DAST web spider explorer map analyzer for target: ${JSON.stringify(targetUrl)}\n`,
    );

    if (abortSignal?.aborted) {
      throw new Error("SCAN_ABORTED");
    }

    try {
      await this.validateNetworkTarget(targetUrl);
    } catch (validateErr) {
      process.stderr.write(
        `[WEB_SCAN_TARGET_REJECTED] Network target validation failed for ${JSON.stringify(targetUrl)}: ${inspect(validateErr, { depth: null })}\n`,
      );
      throw validateErr;
    }

    let parsedTargetRoot: URL;
    try {
      parsedTargetRoot = new URL(targetUrl);
    } catch (urlErr) {
      process.stderr.write(
        `[WEB_SCAN_URL_PARSE] Failed to parse target URL ${JSON.stringify(targetUrl)}: ${inspect(urlErr, { depth: null })}\n`,
      );
      throw urlErr;
    }
    const originTargetRootString = parsedTargetRoot.origin;

    const priorityQueue: string[] = [];
    const standardQueue: string[] = [targetUrl];
    const visitedUrls = new Set<string>();

    // Discovery sets (2.5): filled by the response handler, used by the probe phases.
    const supabaseProjectUrls = new Set<string>();
    const supabaseAnonKeys = new Set<string>();
    const supabaseTableNames = new Set<string>();
    const firebaseDbUrls = new Set<string>();
    const firebaseProjectIds = new Set<string>();
    const firebaseCollections = new Set<string>();
    const firebaseBuckets = new Set<string>();
    const s3BucketNames = new Set<string>();
    const gcsBucketNames = new Set<string>();
    const sameOriginScriptUrls = new Set<string>();
    const sourceMapUrls = new Set<string>();
    const apiEndpointUrls = new Set<string>();

    let activeWorkers = 0;
    let pagesVisitedCount = 0;
    const MAX_PAGES_TO_VISIT = 15;
    const MAX_CONCURRENT_WORKERS = 3;
    const MAX_RESPONSE_BODY_BYTES_FOR_REGEX_SCAN = 1024 * 1024;
    const HOSTNAME_CACHE_TTL_MS = 10000;

    const hostnameSafetyCache = new Map<
      string,
      { isSafe: boolean; expiresAt: number }
    >();

    process.stdout.write(
      `[WEB_SCAN_BROWSER] Launching headless Chromium multi-page instance loop container with ${MAX_CONCURRENT_WORKERS} workers...\n`,
    );

    const minimalBrowserEnv: Record<string, string> = {};
    if (process.env["PATH"]) minimalBrowserEnv["PATH"] = process.env["PATH"];
    if (process.env["HOME"]) minimalBrowserEnv["HOME"] = process.env["HOME"];
    if (process.env["TMPDIR"])
      minimalBrowserEnv["TMPDIR"] = process.env["TMPDIR"];
    if (process.env["DISPLAY"])
      minimalBrowserEnv["DISPLAY"] = process.env["DISPLAY"];

    let browser: Browser;
    try {
      browser = await chromium.launch({
        headless: true,
        args: ["--disable-gpu"],
        env: minimalBrowserEnv,
      });
    } catch (launchErr) {
      process.stderr.write(
        `[WEB_SCAN_BROWSER_LAUNCH_ERR] Failed to launch headless Chromium for ${JSON.stringify(targetUrl)}: ${inspect(launchErr, { depth: null })}\n`,
      );
      throw launchErr;
    }

    const onAbort = () => {
      process.stdout.write(
        `[WEB_SCAN_ABORT] Abort signal received; closing Chromium immediately for ${JSON.stringify(targetUrl)}\n`,
      );
      browser.close().catch((closeErr) => {
        process.stderr.write(
          `[WEB_SCAN_ABORT_CLOSE_ERR] ${inspect(closeErr, { depth: null })}\n`,
        );
      });
    };

    if (abortSignal) {
      abortSignal.addEventListener("abort", onAbort, { once: true });
    }

    try {
      const context = await browser.newContext({
        userAgent: WEB_SCAN_USER_AGENT,
        viewport: { width: 1280, height: 720 },
        ignoreHTTPSErrors: true,
        acceptDownloads: false,
      });

      await context.route("**/*", async (route) => {
        const requestUrl = route.request().url();
        let requestHostname = "";
        let requestPort = "";
        let requestProtocol = "";
        try {
          const parsedReqUrl = new URL(requestUrl);
          requestHostname = parsedReqUrl.hostname;
          requestPort = parsedReqUrl.port;
          requestProtocol = parsedReqUrl.protocol;
        } catch (e) {
          process.stderr.write(
            `[ROUTE_URL_PARSE_ERR] ${JSON.stringify(requestUrl)}: ${inspect(e, { depth: null })}\n`,
          );
          try {
            await route.abort();
          } catch (abortErr) {
            process.stderr.write(
              `[ROUTE_ABORT_ERR] ${inspect(abortErr, { depth: null })}\n`,
            );
          }
          return;
        }

        if (requestProtocol !== "http:" && requestProtocol !== "https:") {
          process.stderr.write(
            `[SSRF_BLOCKED] Blocked non-HTTP(S) protocol request: ${JSON.stringify(requestUrl)}\n`,
          );
          try {
            await route.abort();
          } catch (abortErr) {
            process.stderr.write(
              `[ROUTE_ABORT_ERR] ${inspect(abortErr, { depth: null })}\n`,
            );
          }
          return;
        }

        if (
          requestPort !== "" &&
          requestPort !== "80" &&
          requestPort !== "443"
        ) {
          process.stderr.write(
            `[SSRF_BLOCKED] Blocked disallowed port (${requestPort}) request: ${JSON.stringify(requestUrl)}\n`,
          );
          try {
            await route.abort();
          } catch (abortErr) {
            process.stderr.write(
              `[ROUTE_ABORT_ERR] ${inspect(abortErr, { depth: null })}\n`,
            );
          }
          return;
        }

        const cacheKey = `${requestHostname}:${requestPort || "default"}`;
        const now = Date.now();
        const cachedEntry = hostnameSafetyCache.get(cacheKey);
        let isSafeTarget: boolean;
        if (cachedEntry && cachedEntry.expiresAt > now) {
          isSafeTarget = cachedEntry.isSafe;
        } else {
          try {
            isSafeTarget = await this.isRequestTargetSafe(requestUrl);
          } catch (safetyErr) {
            process.stderr.write(
              `[ROUTE_SAFETY_CHECK_ERR] Failed checking whether ${JSON.stringify(requestUrl)} is a safe target: ${inspect(safetyErr, { depth: null })}\n`,
            );
            throw safetyErr;
          }
          hostnameSafetyCache.set(cacheKey, {
            isSafe: isSafeTarget,
            expiresAt: now + HOSTNAME_CACHE_TTL_MS,
          });
        }

        if (!isSafeTarget) {
          process.stderr.write(
            `[SSRF_BLOCKED] Blocked mid-crawl request to a disallowed target: ${JSON.stringify(requestUrl)}\n`,
          );
          try {
            await route.abort();
          } catch (abortErr) {
            process.stderr.write(
              `[ROUTE_ABORT_ERR] ${inspect(abortErr, { depth: null })}\n`,
            );
          }
          return;
        }

        const type = route.request().resourceType();
        if (["image", "media", "font", "stylesheet"].includes(type)) {
          try {
            await route.abort();
          } catch (abortErr) {
            process.stderr.write(
              `[ROUTE_ABORT_ERR] ${inspect(abortErr, { depth: null })}\n`,
            );
          }
        } else {
          try {
            await route.continue();
          } catch (contErr) {
            process.stderr.write(
              `[ROUTE_CONTINUE_ERR] ${inspect(contErr, { depth: null })}\n`,
            );
          }
        }
      });

      const workerProcess = async (workerId: number) => {
        while (true) {
          if (abortSignal?.aborted) break;
          if (pagesVisitedCount >= MAX_PAGES_TO_VISIT) break;

          const currentUrlToScan =
            priorityQueue.shift() || standardQueue.shift();

          if (!currentUrlToScan) {
            if (activeWorkers > 0) {
              try {
                await new Promise((resolve) => setTimeout(resolve, 500));
              } catch (waitErr) {
                process.stderr.write(
                  `[SPIDER_WORKER_${workerId}_WAIT_ERR] Waiting for the crawl queue to refill failed: ${inspect(waitErr, { depth: null })}\n`,
                );
                throw waitErr;
              }
              continue;
            } else {
              break;
            }
          }

          if (visitedUrls.has(currentUrlToScan)) continue;
          visitedUrls.add(currentUrlToScan);

          pagesVisitedCount++;
          activeWorkers++;

          process.stdout.write(
            `[SPIDER_WORKER_${workerId}] Processing execution sweep page [${pagesVisitedCount}/${MAX_PAGES_TO_VISIT}]: ${JSON.stringify(currentUrlToScan)}\n`,
          );

          try {
            const page = await context.newPage();

            page.on("response", async (response) => {
              const url = response.url();
              const request = response.request();

              try {
                const headers = response.headers();
                const contentTypeLower = (
                  headers["content-type"] || ""
                ).toLowerCase();
                const rawContentLengthHeader = headers["content-length"];
                const hasContentLength =
                  rawContentLengthHeader !== undefined &&
                  rawContentLengthHeader.trim() !== "";
                const declaredContentLength = hasContentLength
                  ? parseInt(rawContentLengthHeader, 10)
                  : NaN;
                const isTextLikeContentType =
                  contentTypeLower.includes("javascript") ||
                  contentTypeLower.includes("json") ||
                  contentTypeLower.includes("text/");
                const status = response.status();

                for (const developmentMarker of DEVELOPMENT_BUILD_MARKERS) {
                  if (url.includes(developmentMarker)) {
                    findings.push({
                      file_path: url,
                      vulnerability_name:
                        "Development Build Served in Production",
                      severity: "Medium",
                      code_snippet: `The page loaded a development-only resource (${developmentMarker}). Development builds are slower and can expose debugging tools and extra error detail.`,
                    });
                    break;
                  }
                }

                if (url.includes("/graphql") && request.method() === "POST") {
                  if (
                    !Number.isNaN(declaredContentLength) &&
                    declaredContentLength >
                      MAX_RESPONSE_BODY_BYTES_FOR_REGEX_SCAN
                  ) {
                    process.stdout.write(
                      `[WEB_SCAN_SIZE_SKIP] Skipping regex scan of oversized GraphQL response (${declaredContentLength} bytes): ${JSON.stringify(url)}\n`,
                    );
                    return;
                  }

                  if (!hasContentLength && !isTextLikeContentType) {
                    process.stdout.write(
                      `[WEB_SCAN_TYPE_SKIP] Skipping non-text GraphQL response without Content-Length (${JSON.stringify(contentTypeLower)}): ${JSON.stringify(url)}\n`,
                    );
                    return;
                  }

                  const rawBuffer = await response.body();
                  if (
                    rawBuffer.byteLength >
                    MAX_RESPONSE_BODY_BYTES_FOR_REGEX_SCAN
                  ) {
                    process.stdout.write(
                      `[WEB_SCAN_SIZE_SKIP] Skipping regex scan of oversized GraphQL stream (${rawBuffer.byteLength} bytes): ${JSON.stringify(url)}\n`,
                    );
                    return;
                  }
                  const responseBody = rawBuffer.toString("utf8");

                  for (const rule of WEB_SCAN_RULES) {
                    const MAX_MATCHES_PER_RULE_PER_RESPONSE = 5;
                    let matchCountForThisRule = 0;
                    for (const match of responseBody.matchAll(rule.regex)) {
                      if (
                        matchCountForThisRule >=
                        MAX_MATCHES_PER_RULE_PER_RESPONSE
                      )
                        break;
                      matchCountForThisRule++;

                      if (
                        rule.name ===
                        "Exposed Internal Bearer / JWT Secret Payload Token"
                      ) {
                        const jwtToken = match[0];
                        const jwtParts = jwtToken.split(".");
                        const jwtMiddleSegment = jwtParts[1] ?? "";
                        let jwtDecodedText: string | null = null;
                        try {
                          jwtDecodedText = Buffer.from(
                            jwtMiddleSegment,
                            "base64url",
                          ).toString("utf8");
                        } catch (jwtDecodeErr) {
                          process.stderr.write(
                            `[WEB_JWT_DECODE_ERR] Decoding the JWT payload segment found in ${JSON.stringify(url)}: ${inspect(jwtDecodeErr, { depth: null })}\n`,
                          );
                          jwtDecodedText = null;
                        }
                        let jwtPayload: any = null;
                        if (jwtDecodedText !== null) {
                          try {
                            jwtPayload = JSON.parse(jwtDecodedText);
                          } catch (jwtParseErr) {
                            process.stderr.write(
                              `[WEB_JWT_DECODE_ERR] Parsing the JWT payload JSON found in ${JSON.stringify(url)}: ${inspect(jwtParseErr, { depth: null })}\n`,
                            );
                            jwtPayload = null;
                          }
                        }
                        if (jwtPayload && jwtPayload.role === "anon") {
                          // Public Supabase anon key: public by design, no finding.
                          if (supabaseAnonKeys.size < MAX_SUPABASE_ANON_KEYS) {
                            supabaseAnonKeys.add(jwtToken);
                          }
                          if (
                            typeof jwtPayload.ref === "string" &&
                            /^[a-z0-9]{20}$/.test(jwtPayload.ref) &&
                            supabaseProjectUrls.size < MAX_SUPABASE_PROJECT_URLS
                          ) {
                            supabaseProjectUrls.add(
                              `https://${jwtPayload.ref}.supabase.co`,
                            );
                          }
                          continue;
                        }
                        if (jwtPayload && jwtPayload.role === "service_role") {
                          findings.push({
                            file_path: `GraphQL Endpoint: ${url}`,
                            vulnerability_name:
                              "Supabase service_role Key Exposed (Full Database Access)",
                            severity: "Critical",
                            code_snippet: `${jwtToken.substring(0, 12)}...`,
                          });
                          continue;
                        }
                      }

                      const matchIndex = match.index ?? 0;
                      const startExtract = Math.max(0, matchIndex - 150);
                      const endExtract = Math.min(
                        responseBody.length,
                        matchIndex + 350,
                      );
                      const extractedSnippet = responseBody.substring(
                        startExtract,
                        endExtract,
                      );

                      findings.push({
                        file_path: `GraphQL Endpoint: ${url}`,
                        vulnerability_name: `${rule.name} (Caught via GraphQL Response Payload)`,
                        severity: rule.severity,
                        code_snippet: `... ${extractedSnippet.trim()} ...`,
                      });
                    }
                  }
                } else if (
                  contentTypeLower.includes("javascript") ||
                  contentTypeLower.includes("json") ||
                  url.endsWith(".js") ||
                  url.endsWith(".json") ||
                  contentTypeLower.includes("text/html")
                ) {
                  const isHtmlResponse = contentTypeLower.includes("text/html");
                  // HTML is also checked on error statuses (debug leak check), but redirects have no body.
                  if (isHtmlResponse && status >= 300 && status < 400) return;
                  if (!isHtmlResponse && (status < 200 || status >= 300)) return;

                  if (
                    !Number.isNaN(declaredContentLength) &&
                    declaredContentLength >
                      MAX_RESPONSE_BODY_BYTES_FOR_REGEX_SCAN
                  ) {
                    process.stdout.write(
                      `[WEB_SCAN_SIZE_SKIP] Skipping regex scan of oversized response (${declaredContentLength} bytes): ${JSON.stringify(url)}\n`,
                    );
                    return;
                  }

                  if (!hasContentLength && !isTextLikeContentType) {
                    process.stdout.write(
                      `[WEB_SCAN_TYPE_SKIP] Skipping non-text response without Content-Length (${JSON.stringify(contentTypeLower)}): ${JSON.stringify(url)}\n`,
                    );
                    return;
                  }

                  const rawBuffer = await response.body();
                  if (
                    rawBuffer.byteLength >
                    MAX_RESPONSE_BODY_BYTES_FOR_REGEX_SCAN
                  ) {
                    process.stdout.write(
                      `[WEB_SCAN_SIZE_SKIP] Skipping regex scan of oversized response stream (${rawBuffer.byteLength} bytes): ${JSON.stringify(url)}\n`,
                    );
                    return;
                  }
                  const bodyText = rawBuffer.toString("utf8");

                  if (isHtmlResponse) {
                    const debugLeakMatch = DEBUG_LEAK_REGEX.exec(bodyText);
                    if (debugLeakMatch) {
                      findings.push({
                        file_path: url,
                        vulnerability_name:
                          "Error Page Leaks Debug Information",
                        severity: "High",
                        code_snippet: debugLeakMatch[0].substring(0, 200),
                      });
                    }
                    if (status < 200 || status >= 300) return;
                  }

                  for (const rule of WEB_SCAN_RULES) {
                    const MAX_MATCHES_PER_RULE_PER_RESPONSE = 5;
                    let matchCountForThisRule = 0;
                    for (const match of bodyText.matchAll(rule.regex)) {
                      if (
                        matchCountForThisRule >=
                        MAX_MATCHES_PER_RULE_PER_RESPONSE
                      )
                        break;
                      matchCountForThisRule++;

                      if (
                        rule.name ===
                        "Exposed Internal Bearer / JWT Secret Payload Token"
                      ) {
                        const jwtToken = match[0];
                        const jwtParts = jwtToken.split(".");
                        const jwtMiddleSegment = jwtParts[1] ?? "";
                        let jwtDecodedText: string | null = null;
                        try {
                          jwtDecodedText = Buffer.from(
                            jwtMiddleSegment,
                            "base64url",
                          ).toString("utf8");
                        } catch (jwtDecodeErr) {
                          process.stderr.write(
                            `[WEB_JWT_DECODE_ERR] Decoding the JWT payload segment found in ${JSON.stringify(url)}: ${inspect(jwtDecodeErr, { depth: null })}\n`,
                          );
                          jwtDecodedText = null;
                        }
                        let jwtPayload: any = null;
                        if (jwtDecodedText !== null) {
                          try {
                            jwtPayload = JSON.parse(jwtDecodedText);
                          } catch (jwtParseErr) {
                            process.stderr.write(
                              `[WEB_JWT_DECODE_ERR] Parsing the JWT payload JSON found in ${JSON.stringify(url)}: ${inspect(jwtParseErr, { depth: null })}\n`,
                            );
                            jwtPayload = null;
                          }
                        }
                        if (jwtPayload && jwtPayload.role === "anon") {
                          // Public Supabase anon key: public by design, no finding.
                          if (supabaseAnonKeys.size < MAX_SUPABASE_ANON_KEYS) {
                            supabaseAnonKeys.add(jwtToken);
                          }
                          if (
                            typeof jwtPayload.ref === "string" &&
                            /^[a-z0-9]{20}$/.test(jwtPayload.ref) &&
                            supabaseProjectUrls.size < MAX_SUPABASE_PROJECT_URLS
                          ) {
                            supabaseProjectUrls.add(
                              `https://${jwtPayload.ref}.supabase.co`,
                            );
                          }
                          continue;
                        }
                        if (jwtPayload && jwtPayload.role === "service_role") {
                          findings.push({
                            file_path: url,
                            vulnerability_name:
                              "Supabase service_role Key Exposed (Full Database Access)",
                            severity: "Critical",
                            code_snippet: `${jwtToken.substring(0, 12)}...`,
                          });
                          continue;
                        }
                      }

                      const matchIndex = match.index ?? 0;
                      const startExtract = Math.max(0, matchIndex - 150);
                      const endExtract = Math.min(
                        bodyText.length,
                        matchIndex + 350,
                      );
                      const extractedSnippet = bodyText.substring(
                        startExtract,
                        endExtract,
                      );

                      findings.push({
                        file_path: url,
                        vulnerability_name: `${rule.name} (Caught via Network Bundle stream)`,
                        severity: rule.severity,
                        code_snippet: `... ${extractedSnippet.trim()} ...`,
                      });
                    }
                  }

                  // --- Outdated JavaScript libraries (2.4) ---
                  const isJavaScriptResponse =
                    contentTypeLower.includes("javascript") ||
                    url.endsWith(".js");
                  if (isJavaScriptResponse) {
                    const bannerText = bodyText.substring(0, 500);
                    for (const library of KNOWN_VULNERABLE_LIBRARIES) {
                      let detectedVersion = "";
                      const bannerMatch = library.bannerRegex.exec(bannerText);
                      if (bannerMatch && bannerMatch[1]) {
                        detectedVersion = bannerMatch[1];
                      } else {
                        const urlVersionMatch = library.urlRegex.exec(url);
                        if (urlVersionMatch && urlVersionMatch[1]) {
                          detectedVersion = urlVersionMatch[1];
                        }
                      }
                      if (detectedVersion === "") continue;

                      const detectedParts = detectedVersion.split(".");
                      const detectedMajor = parseInt(detectedParts[0] ?? "0", 10);
                      const detectedMinor = parseInt(detectedParts[1] ?? "0", 10);
                      const detectedPatch = parseInt(detectedParts[2] ?? "0", 10);

                      let isVulnerableVersion = false;
                      let lowestFixedMajor = Number.MAX_SAFE_INTEGER;
                      for (const fixedVersion of library.fixedVersions) {
                        const fixedParts = fixedVersion.split(".");
                        const fixedMajor = parseInt(fixedParts[0] ?? "0", 10);
                        const fixedMinor = parseInt(fixedParts[1] ?? "0", 10);
                        const fixedPatch = parseInt(fixedParts[2] ?? "0", 10);
                        if (fixedMajor < lowestFixedMajor) {
                          lowestFixedMajor = fixedMajor;
                        }
                        if (detectedMajor === fixedMajor) {
                          if (detectedMinor < fixedMinor) {
                            isVulnerableVersion = true;
                          } else if (
                            detectedMinor === fixedMinor &&
                            detectedPatch < fixedPatch
                          ) {
                            isVulnerableVersion = true;
                          }
                        }
                      }
                      if (detectedMajor < lowestFixedMajor) {
                        isVulnerableVersion = true;
                      }

                      if (isVulnerableVersion) {
                        findings.push({
                          file_path: url,
                          vulnerability_name: `Outdated JavaScript Library: ${library.name} ${detectedVersion}`,
                          severity: library.severity,
                          code_snippet: `${library.name} ${detectedVersion} detected. ${library.reason}`,
                        });
                      }
                    }
                  }

                  // --- Discovery for the probe phases (2.5) ---
                  for (const supabaseUrlMatch of bodyText.matchAll(
                    /https:\/\/([a-z0-9]{20})\.supabase\.co/g,
                  )) {
                    if (supabaseProjectUrls.size >= MAX_SUPABASE_PROJECT_URLS) break;
                    const supabaseRef = supabaseUrlMatch[1] ?? "";
                    if (/^[a-z0-9]{20}$/.test(supabaseRef)) {
                      supabaseProjectUrls.add(`https://${supabaseRef}.supabase.co`);
                    }
                  }

                  for (const supabaseTableMatch of bodyText.matchAll(
                    /\.from\(\s*["'`]([A-Za-z_][A-Za-z0-9_]{0,62})["'`]\s*\)/g,
                  )) {
                    if (supabaseTableNames.size >= MAX_SUPABASE_TABLE_NAMES) break;
                    const supabaseTable = supabaseTableMatch[1] ?? "";
                    if (/^[A-Za-z_][A-Za-z0-9_]{0,62}$/.test(supabaseTable)) {
                      supabaseTableNames.add(supabaseTable);
                    }
                  }

                  // Only the database name and region are captured; the URL is rebuilt
                  // on a fixed Firebase domain (rule R7).
                  for (const firebaseRegionalMatch of bodyText.matchAll(
                    /https:\/\/([a-z0-9-]{3,60})-default-rtdb\.([a-z0-9-]{3,30})\.firebasedatabase\.app/g,
                  )) {
                    if (firebaseDbUrls.size >= MAX_FIREBASE_DB_URLS) break;
                    const firebaseDbName = firebaseRegionalMatch[1] ?? "";
                    const firebaseDbRegion = firebaseRegionalMatch[2] ?? "";
                    if (
                      /^[a-z0-9-]{3,60}$/.test(firebaseDbName) &&
                      /^[a-z0-9-]{3,30}$/.test(firebaseDbRegion)
                    ) {
                      firebaseDbUrls.add(
                        `https://${firebaseDbName}-default-rtdb.${firebaseDbRegion}.firebasedatabase.app`,
                      );
                    }
                  }
                  for (const firebaseLegacyMatch of bodyText.matchAll(
                    /https:\/\/([a-z0-9-]{3,60})\.firebaseio\.com/g,
                  )) {
                    if (firebaseDbUrls.size >= MAX_FIREBASE_DB_URLS) break;
                    const firebaseDbName = firebaseLegacyMatch[1] ?? "";
                    if (/^[a-z0-9-]{3,60}$/.test(firebaseDbName)) {
                      firebaseDbUrls.add(`https://${firebaseDbName}.firebaseio.com`);
                    }
                  }

                  for (const firebaseProjectMatch of bodyText.matchAll(
                    /projectId\s*:\s*["']([a-z0-9-]{4,30})["']/g,
                  )) {
                    if (firebaseProjectIds.size >= MAX_FIREBASE_PROJECT_IDS) break;
                    const firebaseProjectId = firebaseProjectMatch[1] ?? "";
                    if (/^[a-z0-9-]{4,30}$/.test(firebaseProjectId)) {
                      firebaseProjectIds.add(firebaseProjectId);
                    }
                  }

                  for (const firestoreCollectionMatch of bodyText.matchAll(
                    /collection\(\s*[A-Za-z_$][\w$]*\s*,\s*["']([A-Za-z0-9_-]{1,60})["']|\.collection\(\s*["']([A-Za-z0-9_-]{1,60})["']\s*\)/g,
                  )) {
                    if (firebaseCollections.size >= MAX_FIREBASE_COLLECTIONS) break;
                    const firestoreCollection =
                      firestoreCollectionMatch[1] ?? firestoreCollectionMatch[2] ?? "";
                    if (/^[A-Za-z0-9_-]{1,60}$/.test(firestoreCollection)) {
                      firebaseCollections.add(firestoreCollection);
                    }
                  }

                  for (const firebaseBucketMatch of bodyText.matchAll(
                    /storageBucket\s*:\s*["']([a-z0-9._-]{4,80}\.(?:appspot\.com|firebasestorage\.app))["']/g,
                  )) {
                    if (firebaseBuckets.size >= MAX_FIREBASE_BUCKETS) break;
                    const firebaseBucket = firebaseBucketMatch[1] ?? "";
                    if (
                      /^[a-z0-9._-]{4,80}\.(?:appspot\.com|firebasestorage\.app)$/.test(
                        firebaseBucket,
                      )
                    ) {
                      firebaseBuckets.add(firebaseBucket);
                    }
                  }

                  for (const s3BucketMatch of bodyText.matchAll(
                    /https:\/\/([a-z0-9][a-z0-9.-]{2,62})\.s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com/g,
                  )) {
                    if (s3BucketNames.size >= MAX_S3_BUCKET_NAMES) break;
                    const s3BucketName = s3BucketMatch[1] ?? "";
                    if (/^[a-z0-9][a-z0-9.-]{2,62}$/.test(s3BucketName)) {
                      s3BucketNames.add(s3BucketName);
                    }
                  }

                  for (const gcsBucketMatch of bodyText.matchAll(
                    /storage\.googleapis\.com\/([a-z0-9][a-z0-9._-]{2,62})/g,
                  )) {
                    if (gcsBucketNames.size >= MAX_GCS_BUCKET_NAMES) break;
                    const gcsBucketName = gcsBucketMatch[1] ?? "";
                    if (/^[a-z0-9][a-z0-9._-]{2,62}$/.test(gcsBucketName)) {
                      gcsBucketNames.add(gcsBucketName);
                    }
                  }

                  for (const sourceMapMatch of bodyText.matchAll(
                    /\/\/#\s*sourceMappingURL=([^\s"']{1,300})/g,
                  )) {
                    if (sourceMapUrls.size >= MAX_SOURCE_MAP_URLS) break;
                    const sourceMapReference = sourceMapMatch[1] ?? "";
                    if (sourceMapReference.startsWith("data:")) continue;
                    try {
                      const resolvedSourceMapUrl = new URL(sourceMapReference, url);
                      if (resolvedSourceMapUrl.origin === originTargetRootString) {
                        sourceMapUrls.add(resolvedSourceMapUrl.href.split("#")[0]!);
                      }
                    } catch (sourceMapUrlErr) {
                      process.stderr.write(
                        `[WEB_DISCOVERY_SOURCE_MAP_URL_ERR] Resolving source map reference ${JSON.stringify(sourceMapReference)} against ${JSON.stringify(url)}: ${inspect(sourceMapUrlErr, { depth: null })}\n`,
                      );
                    }
                  }

                  try {
                    const parsedResponseUrl = new URL(url);
                    if (parsedResponseUrl.origin === originTargetRootString) {
                      if (
                        parsedResponseUrl.pathname.endsWith(".js") &&
                        sameOriginScriptUrls.size < MAX_SAME_ORIGIN_SCRIPT_URLS
                      ) {
                        sameOriginScriptUrls.add(
                          `${parsedResponseUrl.origin}${parsedResponseUrl.pathname}`,
                        );
                      }
                      if (
                        status === 200 &&
                        contentTypeLower.includes("json") &&
                        url.includes("/api") &&
                        apiEndpointUrls.size < MAX_API_ENDPOINT_URLS
                      ) {
                        apiEndpointUrls.add(parsedResponseUrl.href.split("#")[0]!);
                      }
                    }
                  } catch (responseUrlErr) {
                    process.stderr.write(
                      `[WEB_DISCOVERY_URL_ERR] Parsing response URL ${JSON.stringify(url)} for discovery: ${inspect(responseUrlErr, { depth: null })}\n`,
                    );
                  }
                }
              } catch (respErr: any) {
                process.stderr.write(
                  `[WEB_SCAN_RESPONSE_HANDLER_ERROR] Failed inspecting response for ${JSON.stringify(url)}: ${inspect(respErr, { depth: null })}\n`,
                );
              }
            });

            try {
              const mainResponse = await page.goto(currentUrlToScan, {
                waitUntil: "networkidle",
                timeout: 12000,
              });

              if (mainResponse) {
                const headers = mainResponse.headers();

                if (!headers["strict-transport-security"]) {
                  findings.push({
                    file_path: `HTTP Headers: ${currentUrlToScan}`,
                    vulnerability_name:
                      "Missing Strict-Transport-Security (HSTS) Header",
                    severity: "Medium",
                    code_snippet:
                      "Strict-Transport-Security header is missing from the server response profile map.",
                  });
                }

                if (!headers["content-security-policy"]) {
                  findings.push({
                    file_path: `HTTP Headers: ${currentUrlToScan}`,
                    vulnerability_name:
                      "Missing Content-Security-Policy (CSP) Header",
                    severity: "High",
                    code_snippet:
                      "Content-Security-Policy header is missing, leaving application layout vulnerable.",
                  });
                } else {
                  const cspValue = headers["content-security-policy"] || "";
                  if (/unsafe-inline/i.test(cspValue)) {
                    findings.push({
                      file_path: `HTTP Headers: ${currentUrlToScan}`,
                      vulnerability_name:
                        "Permissive Content-Security-Policy: unsafe-inline allowed",
                      severity: "High",
                      code_snippet: `CSP directive contains 'unsafe-inline': ${cspValue.substring(0, 150)}`,
                    });
                  }
                  if (/unsafe-eval/i.test(cspValue)) {
                    findings.push({
                      file_path: `HTTP Headers: ${currentUrlToScan}`,
                      vulnerability_name:
                        "Permissive Content-Security-Policy: unsafe-eval allowed",
                      severity: "Medium",
                      code_snippet: `CSP directive contains 'unsafe-eval': ${cspValue.substring(0, 150)}`,
                    });
                  }
                  const cspDirectives = cspValue.split(";");
                  for (const cspDirective of cspDirectives) {
                    const cspTokens = cspDirective.trim().split(/\s+/);
                    const cspDirectiveName = (cspTokens[0] ?? "").toLowerCase();
                    if (
                      cspDirectiveName === "script-src" ||
                      cspDirectiveName === "default-src"
                    ) {
                      let hasWildcardSource = false;
                      for (let tokenIndex = 1; tokenIndex < cspTokens.length; tokenIndex++) {
                        const cspSource = (cspTokens[tokenIndex] ?? "").toLowerCase();
                        if (cspSource === "*" || cspSource === "http:") {
                          hasWildcardSource = true;
                        }
                      }
                      if (hasWildcardSource) {
                        findings.push({
                          file_path: `HTTP Headers: ${currentUrlToScan}`,
                          vulnerability_name:
                            "Permissive Content-Security-Policy: Scripts Allowed From Any Source",
                          severity: "High",
                          code_snippet: `CSP ${cspDirectiveName} allows a bare * or http: source: ${cspDirective.trim().substring(0, 150)}`,
                        });
                      }
                    }
                  }
                }

                if (
                  !headers["x-frame-options"] &&
                  !headers["content-security-policy"]?.includes(
                    "frame-ancestors",
                  )
                ) {
                  findings.push({
                    file_path: `HTTP Headers: ${currentUrlToScan}`,
                    vulnerability_name:
                      "Missing X-Frame-Options (Clickjacking Protection)",
                    severity: "Medium",
                    code_snippet:
                      "X-Frame-Options header verification missing entirely.",
                  });
                }

                const contentTypeOptionsValue = (
                  headers["x-content-type-options"] || ""
                ).toLowerCase();
                if (!contentTypeOptionsValue.includes("nosniff")) {
                  findings.push({
                    file_path: `HTTP Headers: ${currentUrlToScan}`,
                    vulnerability_name:
                      "Missing X-Content-Type-Options (nosniff)",
                    severity: "Low",
                    code_snippet:
                      "X-Content-Type-Options: nosniff is not set, so browsers may guess (sniff) the type of a file and run it as script.",
                  });
                }

                if (!headers["referrer-policy"]) {
                  findings.push({
                    file_path: `HTTP Headers: ${currentUrlToScan}`,
                    vulnerability_name: "Missing Referrer-Policy",
                    severity: "Low",
                    code_snippet:
                      "Referrer-Policy header is missing, so full page URLs may be sent to other sites.",
                  });
                }

                if (!headers["permissions-policy"]) {
                  findings.push({
                    file_path: `HTTP Headers: ${currentUrlToScan}`,
                    vulnerability_name: "Missing Permissions-Policy",
                    severity: "Low",
                    code_snippet:
                      "Permissions-Policy header is missing, so browser features (camera, microphone, geolocation) are not restricted.",
                  });
                }

                const serverHeaderValue = headers["server"] || "";
                const poweredByHeaderValue = headers["x-powered-by"] || "";
                if (
                  /\d+\.\d+/.test(serverHeaderValue) ||
                  poweredByHeaderValue !== ""
                ) {
                  const disclosedParts: string[] = [];
                  if (/\d+\.\d+/.test(serverHeaderValue)) {
                    disclosedParts.push(
                      `Server: ${serverHeaderValue.substring(0, 100)}`,
                    );
                  }
                  if (poweredByHeaderValue !== "") {
                    disclosedParts.push(
                      `X-Powered-By: ${poweredByHeaderValue.substring(0, 100)}`,
                    );
                  }
                  findings.push({
                    file_path: `HTTP Headers: ${currentUrlToScan}`,
                    vulnerability_name: "Server Technology / Version Disclosure",
                    severity: "Low",
                    code_snippet: disclosedParts.join(" | "),
                  });
                }

                const hstsHeaderValue = headers["strict-transport-security"] || "";
                if (hstsHeaderValue !== "") {
                  const hstsMaxAgeMatch = /max-age\s*=\s*"?(\d+)/i.exec(
                    hstsHeaderValue,
                  );
                  const hstsMaxAgeSeconds = hstsMaxAgeMatch
                    ? parseInt(hstsMaxAgeMatch[1] ?? "0", 10)
                    : 0;
                  if (hstsMaxAgeSeconds < WEB_HSTS_MIN_MAX_AGE_SECONDS) {
                    findings.push({
                      file_path: `HTTP Headers: ${currentUrlToScan}`,
                      vulnerability_name: "HSTS max-age Too Short",
                      severity: "Medium",
                      code_snippet: `Strict-Transport-Security max-age is ${hstsMaxAgeSeconds} seconds (recommended at least ${WEB_HSTS_MIN_MAX_AGE_SECONDS}, which is 180 days): ${hstsHeaderValue.substring(0, 150)}`,
                    });
                  }
                  if (!/includeSubDomains/i.test(hstsHeaderValue)) {
                    findings.push({
                      file_path: `HTTP Headers: ${currentUrlToScan}`,
                      vulnerability_name: "HSTS Missing includeSubDomains",
                      severity: "Low",
                      code_snippet: `Strict-Transport-Security does not include includeSubDomains: ${hstsHeaderValue.substring(0, 150)}`,
                    });
                  }
                }

                const cacheControlValue = (
                  headers["cache-control"] || ""
                ).toLowerCase();
                if (
                  /login|account|dashboard|settings|profile|admin/i.test(
                    currentUrlToScan,
                  ) &&
                  !cacheControlValue.includes("no-store") &&
                  !cacheControlValue.includes("private")
                ) {
                  findings.push({
                    file_path: `HTTP Headers: ${currentUrlToScan}`,
                    vulnerability_name: "Sensitive Page May Be Cached",
                    severity: "Low",
                    code_snippet: `A sensitive-looking page is served without Cache-Control no-store or private (Cache-Control: ${cacheControlValue === "" ? "not set" : cacheControlValue.substring(0, 100)}).`,
                  });
                }

                // SameSite is read from the raw Set-Cookie header: Chromium reports a default
                // value for cookies that have no SameSite attribute at all.
                const rawSetCookieHeader = headers["set-cookie"] || "";
                if (rawSetCookieHeader !== "") {
                  const setCookieLines = rawSetCookieHeader.split("\n");
                  for (const setCookieLine of setCookieLines) {
                    const equalsIndex = setCookieLine.indexOf("=");
                    if (equalsIndex <= 0) continue;
                    const setCookieName = setCookieLine
                      .substring(0, equalsIndex)
                      .trim();
                    if (!SESSION_COOKIE_NAME_REGEX.test(setCookieName)) continue;
                    if (!/;\s*samesite\s*=/i.test(setCookieLine)) {
                      findings.push({
                        file_path: `Cookie: ${setCookieName} on ${currentUrlToScan}`,
                        vulnerability_name:
                          "Session Cookie Missing SameSite Attribute",
                        severity: "Low",
                        code_snippet: `Set-Cookie: ${setCookieName}=*** has no SameSite attribute.`,
                      });
                    } else if (/;\s*samesite\s*=\s*none/i.test(setCookieLine)) {
                      findings.push({
                        file_path: `Cookie: ${setCookieName} on ${currentUrlToScan}`,
                        vulnerability_name: "Session Cookie Uses SameSite=None",
                        severity: "Medium",
                        code_snippet: `Set-Cookie: ${setCookieName}=***; SameSite=None (the cookie is sent on cross-site requests).`,
                      });
                    }
                  }
                }
              }
            } catch (navError: any) {
              process.stderr.write(
                `[SPIDER_WORKER_${workerId}] Networkidle failed, fallback DOM sweep on ${JSON.stringify(currentUrlToScan)}: ${inspect(navError, { depth: null })}\n`,
              );
              try {
                await page.goto(currentUrlToScan, {
                  waitUntil: "domcontentloaded",
                  timeout: 8000,
                });
              } catch (fallbackError: any) {
                process.stderr.write(
                  `[SPIDER_WORKER_${workerId}] Fallback DOM navigation failed for ${JSON.stringify(currentUrlToScan)}: ${inspect(fallbackError, { depth: null })}\n`,
                );
                try {
                  await page.close();
                } catch (closePageErr) {
                  process.stderr.write(
                    `[SPIDER_WORKER_${workerId}_PAGE_CLOSE_ERR] Failed to close the page after fallback navigation failed for ${JSON.stringify(currentUrlToScan)}: ${inspect(closePageErr, { depth: null })}\n`,
                  );
                  throw closePageErr;
                }
                continue;
              }
            }

            const pageSessionCookies = await context.cookies();
            for (const targetCookie of pageSessionCookies) {
              if (!targetCookie.secure) {
                findings.push({
                  file_path: `Cookie: ${targetCookie.name} on ${currentUrlToScan}`,
                  vulnerability_name: "Insecure Cookie Flag",
                  severity: "Medium",
                  code_snippet: `Set-Cookie Secure flag missing: ${targetCookie.name}=***; Domain=${targetCookie.domain}`,
                });
              }
              if (
                !targetCookie.httpOnly &&
                SESSION_COOKIE_NAME_REGEX.test(targetCookie.name)
              ) {
                findings.push({
                  file_path: `Cookie: ${targetCookie.name} on ${currentUrlToScan}`,
                  vulnerability_name:
                    "Session Cookie Missing HttpOnly Flag (XSS Theft Risk)",
                  severity: "High",
                  code_snippet: `Set-Cookie HttpOnly flag missing on sensitive cookie: ${targetCookie.name}=***; Domain=${targetCookie.domain}`,
                });
              }
              if (
                !targetCookie.httpOnly &&
                !SESSION_COOKIE_NAME_REGEX.test(targetCookie.name) &&
                /^[A-Za-z0-9+/=_.%-]{32,}$/.test(targetCookie.value)
              ) {
                findings.push({
                  file_path: `Cookie: ${targetCookie.name} on ${currentUrlToScan}`,
                  vulnerability_name:
                    "Possible Session Cookie Readable by JavaScript",
                  severity: "Medium",
                  code_snippet: `Cookie ${targetCookie.name}=*** holds a long token-like value (${targetCookie.value.length} characters) and is missing the HttpOnly flag; Domain=${targetCookie.domain}`,
                });
              }
            }

            const frameExtractionResults = await page.evaluate(() => {
              const docGlobal = (globalThis as any).document;
              const locStorageGlobal = (globalThis as any).localStorage;

              const memoryObjectDump: Record<string, string> = {};
              const frameworkStateDump: string[] = [];

              if (locStorageGlobal) {
                for (let i = 0; i < locStorageGlobal.length; i++) {
                  const key = locStorageGlobal.key(i);
                  if (key)
                    memoryObjectDump[`localStorage: ${key}`] =
                      locStorageGlobal.getItem(key) || "";
                }
              }

              const nextData = (globalThis as any).__NEXT_DATA__;
              if (nextData)
                frameworkStateDump.push(
                  `Next.js State Dump: ${JSON.stringify(nextData)}`,
                );

              let extractedLinks: string[] = [];
              if (docGlobal) {
                extractedLinks = Array.from(
                  docGlobal.querySelectorAll("a[href]"),
                )
                  .map((anchor: any) => anchor.href)
                  .filter((hrefStr: string) => hrefStr.trim().length > 0);
              }

              const insecureResourceUrls: string[] = [];
              const thirdPartyScriptsWithoutIntegrity: string[] = [];
              const passwordFormInfo: string[] = [];
              let hasPasswordInput = false;
              if (docGlobal) {
                const pageOrigin = String(
                  (globalThis as any).location?.origin || "",
                );

                const scriptElements = Array.from(
                  docGlobal.querySelectorAll("script[src]"),
                );
                for (const scriptElement of scriptElements as any[]) {
                  const scriptSrc = String(scriptElement.src || "");
                  if (scriptSrc.startsWith("http://")) {
                    insecureResourceUrls.push(scriptSrc);
                  }
                  const isHttpScript =
                    scriptSrc.startsWith("http://") ||
                    scriptSrc.startsWith("https://");
                  const isSameOriginScript =
                    pageOrigin !== "" && scriptSrc.startsWith(pageOrigin + "/");
                  if (
                    isHttpScript &&
                    !isSameOriginScript &&
                    !scriptElement.hasAttribute("integrity")
                  ) {
                    thirdPartyScriptsWithoutIntegrity.push(scriptSrc);
                  }
                }

                const stylesheetElements = Array.from(
                  docGlobal.querySelectorAll('link[rel="stylesheet"]'),
                );
                for (const stylesheetElement of stylesheetElements as any[]) {
                  const stylesheetHref = String(stylesheetElement.href || "");
                  if (stylesheetHref.startsWith("http://")) {
                    insecureResourceUrls.push(stylesheetHref);
                  }
                }

                const imageElements = Array.from(
                  docGlobal.querySelectorAll("img[src]"),
                );
                for (const imageElement of imageElements as any[]) {
                  const imageSrc = String(imageElement.src || "");
                  if (imageSrc.startsWith("http://")) {
                    insecureResourceUrls.push(imageSrc);
                  }
                }

                const iframeElements = Array.from(
                  docGlobal.querySelectorAll("iframe[src]"),
                );
                for (const iframeElement of iframeElements as any[]) {
                  const iframeSrc = String(iframeElement.src || "");
                  if (iframeSrc.startsWith("http://")) {
                    insecureResourceUrls.push(iframeSrc);
                  }
                }

                const formElements = Array.from(
                  docGlobal.querySelectorAll("form"),
                );
                for (const formElement of formElements as any[]) {
                  const formAction = String(formElement.action || "");
                  if (formAction.startsWith("http://")) {
                    insecureResourceUrls.push(formAction);
                  }
                  if (formElement.querySelector('input[type="password"]')) {
                    passwordFormInfo.push(formAction);
                  }
                }

                if (docGlobal.querySelector('input[type="password"]')) {
                  hasPasswordInput = true;
                }
              }

              return {
                storage: memoryObjectDump,
                frameworkStates: frameworkStateDump,
                discoveredLinks: extractedLinks,
                insecureResourceUrls: insecureResourceUrls,
                thirdPartyScriptsWithoutIntegrity:
                  thirdPartyScriptsWithoutIntegrity,
                passwordFormInfo: passwordFormInfo,
                hasPasswordInput: hasPasswordInput,
              };
            });

            if (
              parsedTargetRoot.protocol === "https:" &&
              frameExtractionResults.insecureResourceUrls.length > 0
            ) {
              findings.push({
                file_path: currentUrlToScan,
                vulnerability_name:
                  "Mixed Content: Insecure Resource on HTTPS Page",
                severity: "Medium",
                code_snippet: `Loaded over plain http://: ${frameExtractionResults.insecureResourceUrls.slice(0, 5).join(" , ")}`,
              });
            }

            if (
              frameExtractionResults.thirdPartyScriptsWithoutIntegrity.length > 0
            ) {
              findings.push({
                file_path: currentUrlToScan,
                vulnerability_name:
                  "Third-Party Script Without Subresource Integrity",
                severity: "Low",
                code_snippet: `Scripts from other origins without an integrity attribute: ${frameExtractionResults.thirdPartyScriptsWithoutIntegrity.slice(0, 5).join(" , ")}`,
              });
            }

            const insecurePasswordFormActions: string[] = [];
            for (const passwordFormAction of frameExtractionResults.passwordFormInfo) {
              if (passwordFormAction.startsWith("http://")) {
                insecurePasswordFormActions.push(passwordFormAction);
              }
            }
            if (
              insecurePasswordFormActions.length > 0 ||
              (currentUrlToScan.startsWith("http://") &&
                frameExtractionResults.hasPasswordInput)
            ) {
              findings.push({
                file_path: currentUrlToScan,
                vulnerability_name: "Password Form Submits Over Insecure HTTP",
                severity: "High",
                code_snippet:
                  insecurePasswordFormActions.length > 0
                    ? `Password form posts to plain http://: ${insecurePasswordFormActions.slice(0, 5).join(" , ")}`
                    : "This page has a password field and is itself served over plain http://.",
              });
            }

            for (const [
              keyStoreMapName,
              valueStoreMapContext,
            ] of Object.entries(frameExtractionResults.storage)) {
              if (
                /token|jwt|auth|secret/i.test(keyStoreMapName) &&
                valueStoreMapContext.length > 20
              ) {
                findings.push({
                  file_path: `Web Storage API [${currentUrlToScan}]`,
                  vulnerability_name: "Sensitive Authentication Data Leakage",
                  severity: "High",
                  code_snippet: `${keyStoreMapName} = "${valueStoreMapContext.substring(0, 50)}..."`,
                });
              }
              for (const rule of WEB_SCAN_RULES) {
                rule.regex.lastIndex = 0;
                if (rule.regex.test(valueStoreMapContext)) {
                  findings.push({
                    file_path: `Storage API [${currentUrlToScan}]`,
                    vulnerability_name: `${rule.name}`,
                    severity: rule.severity,
                    code_snippet: `${keyStoreMapName} matches sensitive profile signature.`,
                  });
                }
              }
            }

            for (const stateDump of frameExtractionResults.frameworkStates) {
              for (const rule of WEB_SCAN_RULES) {
                rule.regex.lastIndex = 0;
                if (rule.regex.test(stateDump)) {
                  findings.push({
                    file_path: `Framework Hydration State [${currentUrlToScan}]`,
                    vulnerability_name: `${rule.name} (Leaked via Framework payload)`,
                    severity: rule.severity,
                    code_snippet: `[Object State Dump Matched Signature]`,
                  });
                }
              }
            }

            for (const linkHref of frameExtractionResults.discoveredLinks) {
              try {
                const urlInstance = new URL(linkHref, originTargetRootString);
                if (urlInstance.origin === originTargetRootString) {
                  const cleanLink = urlInstance.href.split("#")[0]!;

                  if (
                    !visitedUrls.has(cleanLink) &&
                    !priorityQueue.includes(cleanLink) &&
                    !standardQueue.includes(cleanLink)
                  ) {
                    const isHighPriority = HIGH_PRIORITY_TERMS.some((term) =>
                      cleanLink.toLowerCase().includes(term),
                    );
                    if (isHighPriority) {
                      priorityQueue.push(cleanLink);
                    } else {
                      standardQueue.push(cleanLink);
                    }
                  }
                }
              } catch (linkErr) {
                process.stderr.write(
                  `[LINK_EXTRACT_WARN] Skipping invalid href ${JSON.stringify(linkHref)}: ${inspect(linkErr, { depth: null })}\n`,
                );
              }
            }

            try {
              await page.close();
            } catch (closePageErr) {
              process.stderr.write(
                `[SPIDER_WORKER_${workerId}_PAGE_CLOSE_ERR] Failed to close the page after scanning ${JSON.stringify(currentUrlToScan)}: ${inspect(closePageErr, { depth: null })}\n`,
              );
              throw closePageErr;
            }
          } catch (workerErr) {
            process.stderr.write(
              `[SPIDER_WORKER_${workerId}_ERR] Worker failed while processing ${JSON.stringify(currentUrlToScan)}: ${inspect(workerErr, { depth: null })}\n`,
            );
            throw workerErr;
          } finally {
            activeWorkers--;
          }
        }
      };

      const workerPromises = [];
      for (let i = 1; i <= MAX_CONCURRENT_WORKERS; i++) {
        workerPromises.push(workerProcess(i));
      }

      await Promise.all(workerPromises);

      // =====================================================================
      // PROBE PHASE (2.6): exposed files, robots.txt, source maps, CORS,
      // HTTP methods and HTTP -> HTTPS redirect. Read-only requests only.
      // =====================================================================
      if (abortSignal?.aborted) {
        throw new Error("SCAN_ABORTED");
      }
      process.stdout.write(
        `[WEB_PROBE_START] Starting the exposed file and configuration probe phase for ${JSON.stringify(originTargetRootString)}\n`,
      );
      let probePhaseStopped = false;
      let probeConsecutiveNetworkFailures = 0;

      for (
        let probeBatchStart = 0;
        probeBatchStart < PATH_PROBES.length;
        probeBatchStart += WEB_PROBE_BATCH_SIZE
      ) {
        if (probePhaseStopped) break;
        if (abortSignal?.aborted) {
          throw new Error("SCAN_ABORTED");
        }
        const probeBatch = PATH_PROBES.slice(
          probeBatchStart,
          probeBatchStart + WEB_PROBE_BATCH_SIZE,
        );
        let probeBatchNetworkFailures = 0;
        try {
          await Promise.all(
            probeBatch.map(async (probe) => {
              try {
                const pathProbeUrl = `${originTargetRootString}${probe.path}`;
                const pathProbeIsSafe = await this.isRequestTargetSafe(pathProbeUrl);
                if (!pathProbeIsSafe) {
                  process.stdout.write(
                    `[WEB_PROBE_SKIP_UNSAFE] Skipping a request whose target is not allowed: ${JSON.stringify(pathProbeUrl)}\n`,
                  );
                } else {
                  const pathProbeSignal = abortSignal
                    ? AbortSignal.any([AbortSignal.timeout(WEB_PROBE_TIMEOUT_MS), abortSignal])
                    : AbortSignal.timeout(WEB_PROBE_TIMEOUT_MS);
                  const pathProbeResponse = await fetch(pathProbeUrl, {
                    method: "GET",
                    redirect: "manual",
                    headers: {
                    "User-Agent": WEB_SCAN_USER_AGENT,
                    },
                    signal: pathProbeSignal,
                  });
                  let pathProbeBodyText = "";
                  let pathProbeBodyBytes = 0;
                  if (pathProbeResponse.status === 200 && pathProbeResponse.body) {
                    const pathProbeReader = pathProbeResponse.body.getReader();
                    const pathProbeChunks: Buffer[] = [];
                    while (true) {
                      const pathProbeRead = await pathProbeReader.read();
                      if (pathProbeRead.done) break;
                      if (pathProbeRead.value) {
                        pathProbeChunks.push(Buffer.from(pathProbeRead.value));
                        pathProbeBodyBytes += pathProbeRead.value.byteLength;
                        if (pathProbeBodyBytes >= WEB_PROBE_MAX_BODY_BYTES) {
                          await pathProbeReader.cancel();
                          break;
                        }
                      }
                    }
                    pathProbeBodyText = Buffer.concat(pathProbeChunks)
                      .subarray(0, WEB_PROBE_MAX_BODY_BYTES)
                      .toString("latin1");
                    if (pathProbeBodyBytes > WEB_PROBE_MAX_BODY_BYTES) {
                      pathProbeBodyBytes = WEB_PROBE_MAX_BODY_BYTES;
                    }
                  } else if (pathProbeResponse.body) {
                    await pathProbeResponse.body.cancel();
                  }
                  if (abortSignal?.aborted) {
                    throw new Error("SCAN_ABORTED");
                  }

                  const pathProbeContentType = (
                    pathProbeResponse.headers.get("content-type") || ""
                  ).toLowerCase();
                  if (pathProbeResponse.status !== 200) {
                    return;
                  }
                  if (pathProbeContentType.includes("text/html") && !probe.allowHtml) {
                    return;
                  }
                  if (!probe.mustMatch.test(pathProbeBodyText)) {
                    return;
                  }

                  let pathProbeSnippet = "";
                  if (!probe.textual) {
                    pathProbeSnippet = `Downloadable file, ${pathProbeBodyBytes} bytes read, type ${pathProbeContentType === "" ? "unknown" : pathProbeContentType}`;
                  } else {
                    // Redacted preview (rule R2): first 8 lines, 120 characters each, values hidden.
                    const pathProbeSourceLines = pathProbeBodyText.split(/\r?\n/);
                    const pathProbeSafeLines: string[] = [];
                    for (
                      let lineIndex = 0;
                      lineIndex < pathProbeSourceLines.length && lineIndex < 8;
                      lineIndex++
                    ) {
                      let safeLine = (pathProbeSourceLines[lineIndex] ?? "").substring(0, 120);
                      safeLine = safeLine.replace(
                        /^(\s*(?:export\s+)?[A-Za-z_][A-Za-z0-9_.]*\s*=\s*).+$/,
                        "$1***",
                      );
                      safeLine = safeLine.replace(/:\/\/[^\s\/@]*@/g, "://***@");
                      safeLine = safeLine.replace(/([:=]\s*)"[^"]*"/g, '$1"***"');
                      safeLine = safeLine.replace(/'[^']*'/g, "'***'");
                      safeLine = safeLine.replace(/[A-Za-z0-9_+\/=-]{20,}/g, "***");
                      pathProbeSafeLines.push(safeLine);
                    }
                    pathProbeSnippet = `${pathProbeUrl} (${pathProbeBodyBytes} bytes read, values hidden)\n${pathProbeSafeLines.join("\n")}`;
                  }

                  findings.push({
                    file_path: pathProbeUrl,
                    vulnerability_name: probe.name,
                    severity: probe.severity,
                    code_snippet: pathProbeSnippet,
                  });
                }
              } catch (pathProbeErr) {
                if (abortSignal?.aborted) {
                  throw new Error("SCAN_ABORTED");
                }
                probeBatchNetworkFailures++;
                process.stderr.write(
                  `[WEB_PROBE_PATH_ERR] Probing ${JSON.stringify(originTargetRootString + probe.path)}: ${inspect(pathProbeErr, { depth: null })}\n`,
                );
              }
            }),
          );
        } catch (probeBatchErr) {
          if (abortSignal?.aborted) {
            throw new Error("SCAN_ABORTED");
          }
          process.stderr.write(
            `[WEB_PROBE_BATCH_ERR] A batch of path probes failed unexpectedly: ${inspect(probeBatchErr, { depth: null })}\n`,
          );
        }
        if (probeBatch.length > 0 && probeBatchNetworkFailures >= probeBatch.length) {
          probePhaseStopped = true;
          process.stdout.write(
            `[WEB_PROBE_STOP] All ${probeBatch.length} probes in a batch failed with a network error or timeout. Skipping the rest of the probe phase for ${JSON.stringify(originTargetRootString)}.\n`,
          );
        }
      }


      // --- 2.6 a) robots.txt ---
      if (!probePhaseStopped) {
        try {
          const robotsUrl = `${originTargetRootString}/robots.txt`;
          const robotsIsSafe = await this.isRequestTargetSafe(robotsUrl);
          if (!robotsIsSafe) {
            process.stdout.write(
              `[WEB_PROBE_SKIP_UNSAFE] Skipping a request whose target is not allowed: ${JSON.stringify(robotsUrl)}\n`,
            );
          } else {
            const robotsSignal = abortSignal
              ? AbortSignal.any([AbortSignal.timeout(WEB_PROBE_TIMEOUT_MS), abortSignal])
              : AbortSignal.timeout(WEB_PROBE_TIMEOUT_MS);
            const robotsResponse = await fetch(robotsUrl, {
              method: "GET",
              redirect: "manual",
              headers: {
              "User-Agent": WEB_SCAN_USER_AGENT,
              },
              signal: robotsSignal,
            });
            let robotsBodyText = "";
            let robotsBodyBytes = 0;
            if (robotsResponse.status === 200 && robotsResponse.body) {
              const robotsReader = robotsResponse.body.getReader();
              const robotsChunks: Buffer[] = [];
              while (true) {
                const robotsRead = await robotsReader.read();
                if (robotsRead.done) break;
                if (robotsRead.value) {
                  robotsChunks.push(Buffer.from(robotsRead.value));
                  robotsBodyBytes += robotsRead.value.byteLength;
                  if (robotsBodyBytes >= WEB_PROBE_MAX_BODY_BYTES) {
                    await robotsReader.cancel();
                    break;
                  }
                }
              }
              robotsBodyText = Buffer.concat(robotsChunks)
                .subarray(0, WEB_PROBE_MAX_BODY_BYTES)
                .toString("latin1");
              if (robotsBodyBytes > WEB_PROBE_MAX_BODY_BYTES) {
                robotsBodyBytes = WEB_PROBE_MAX_BODY_BYTES;
              }
            } else if (robotsResponse.body) {
              await robotsResponse.body.cancel();
            }
            if (abortSignal?.aborted) {
              throw new Error("SCAN_ABORTED");
            }
            probeConsecutiveNetworkFailures = 0;

            if (robotsResponse.status === 200) {
              const robotsLines = robotsBodyText.split(/\r?\n/);
              const sensitiveDisallowLines: string[] = [];
              for (const robotsLine of robotsLines) {
                if (
                  /^\s*Disallow\s*:/i.test(robotsLine) &&
                  /admin|backup|secret|private|internal|config|\.env|\.git|dump|database/i.test(
                    robotsLine,
                  )
                ) {
                  if (sensitiveDisallowLines.length < 10) {
                    sensitiveDisallowLines.push(robotsLine.trim().substring(0, 120));
                  }
                }
              }
              if (sensitiveDisallowLines.length > 0) {
                findings.push({
                  file_path: robotsUrl,
                  vulnerability_name: "robots.txt Reveals Sensitive Paths",
                  severity: "Low",
                  code_snippet: sensitiveDisallowLines.join("\n"),
                });
              }
            }
          }
        } catch (robotsErr) {
          if (abortSignal?.aborted) {
            throw new Error("SCAN_ABORTED");
          }
          probeConsecutiveNetworkFailures++;
          process.stderr.write(
            `[WEB_PROBE_ROBOTS_ERR] Reading robots.txt of ${JSON.stringify(originTargetRootString)}: ${inspect(robotsErr, { depth: null })}\n`,
          );
        }
        if (
          !probePhaseStopped &&
          probeConsecutiveNetworkFailures >= WEB_PROBE_MAX_CONSECUTIVE_NETWORK_FAILURES
        ) {
          probePhaseStopped = true;
          process.stdout.write(
            `[WEB_PROBE_STOP] ${probeConsecutiveNetworkFailures} probe requests in a row failed with a network error or timeout. Skipping the rest of the probe phase for ${JSON.stringify(originTargetRootString)}.\n`,
          );
        }
      }


      // --- 2.6 b) Source maps ---
      const sourceMapCandidateUrls = new Set<string>();
      for (const sourceMapUrl of sourceMapUrls) {
        sourceMapCandidateUrls.add(sourceMapUrl);
      }
      for (const sameOriginScriptUrl of sameOriginScriptUrls) {
        sourceMapCandidateUrls.add(`${sameOriginScriptUrl}.map`);
      }
      const sourceMapCandidateList = Array.from(sourceMapCandidateUrls);
      for (
        let sourceMapBatchStart = 0;
        sourceMapBatchStart < sourceMapCandidateList.length;
        sourceMapBatchStart += WEB_PROBE_BATCH_SIZE
      ) {
        if (probePhaseStopped) break;
        if (abortSignal?.aborted) {
          throw new Error("SCAN_ABORTED");
        }
        const sourceMapBatch = sourceMapCandidateList.slice(
          sourceMapBatchStart,
          sourceMapBatchStart + WEB_PROBE_BATCH_SIZE,
        );
        let sourceMapBatchNetworkFailures = 0;
        try {
          await Promise.all(
            sourceMapBatch.map(async (sourceMapCandidateUrl) => {
              try {
                const sourceMapUrl = sourceMapCandidateUrl;
                const sourceMapIsSafe = await this.isRequestTargetSafe(sourceMapUrl);
                if (!sourceMapIsSafe) {
                  process.stdout.write(
                    `[WEB_PROBE_SKIP_UNSAFE] Skipping a request whose target is not allowed: ${JSON.stringify(sourceMapUrl)}\n`,
                  );
                } else {
                  const sourceMapSignal = abortSignal
                    ? AbortSignal.any([AbortSignal.timeout(WEB_PROBE_TIMEOUT_MS), abortSignal])
                    : AbortSignal.timeout(WEB_PROBE_TIMEOUT_MS);
                  const sourceMapResponse = await fetch(sourceMapUrl, {
                    method: "GET",
                    redirect: "manual",
                    headers: {
                    "User-Agent": WEB_SCAN_USER_AGENT,
                    },
                    signal: sourceMapSignal,
                  });
                  let sourceMapBodyText = "";
                  let sourceMapBodyBytes = 0;
                  if (sourceMapResponse.status === 200 && sourceMapResponse.body) {
                    const sourceMapReader = sourceMapResponse.body.getReader();
                    const sourceMapChunks: Buffer[] = [];
                    while (true) {
                      const sourceMapRead = await sourceMapReader.read();
                      if (sourceMapRead.done) break;
                      if (sourceMapRead.value) {
                        sourceMapChunks.push(Buffer.from(sourceMapRead.value));
                        sourceMapBodyBytes += sourceMapRead.value.byteLength;
                        if (sourceMapBodyBytes >= WEB_PROBE_MAX_SOURCE_MAP_BYTES) {
                          await sourceMapReader.cancel();
                          break;
                        }
                      }
                    }
                    sourceMapBodyText = Buffer.concat(sourceMapChunks)
                      .subarray(0, WEB_PROBE_MAX_SOURCE_MAP_BYTES)
                      .toString("latin1");
                    if (sourceMapBodyBytes > WEB_PROBE_MAX_SOURCE_MAP_BYTES) {
                      sourceMapBodyBytes = WEB_PROBE_MAX_SOURCE_MAP_BYTES;
                    }
                  } else if (sourceMapResponse.body) {
                    await sourceMapResponse.body.cancel();
                  }
                  if (abortSignal?.aborted) {
                    throw new Error("SCAN_ABORTED");
                  }

                  if (sourceMapResponse.status !== 200) {
                    return;
                  }
                  if (
                    !/"version"\s*:\s*3/.test(sourceMapBodyText) ||
                    !/"sources"\s*:\s*\[/.test(sourceMapBodyText)
                  ) {
                    return;
                  }
                  const sourcesListMatch = /"sources"\s*:\s*\[([^\]]*)\]/.exec(sourceMapBodyText);
                  const sourcesListText = sourcesListMatch ? (sourcesListMatch[1] ?? "") : "";
                  const listedSourcePaths: string[] = [];
                  let listedSourceCount = 0;
                  for (const sourcePathMatch of sourcesListText.matchAll(/"((?:[^"\\]|\\.)*)"/g)) {
                    listedSourceCount++;
                    if (listedSourcePaths.length < 5) {
                      listedSourcePaths.push((sourcePathMatch[1] ?? "").substring(0, 120));
                    }
                  }
                  const hasSourcesContent = /"sourcesContent"\s*:\s*\[/.test(sourceMapBodyText);
                  findings.push({
                    file_path: sourceMapUrl,
                    vulnerability_name: hasSourcesContent
                      ? "Source Map Exposes Original Source Code"
                      : "Source Map File Publicly Downloadable",
                    severity: hasSourcesContent ? "High" : "Medium",
                    code_snippet: `${sourceMapUrl} lists ${listedSourceCount} source file(s). First paths: ${listedSourcePaths.join(" , ")}`,
                  });
                }
              } catch (sourceMapErr) {
                if (abortSignal?.aborted) {
                  throw new Error("SCAN_ABORTED");
                }
                sourceMapBatchNetworkFailures++;
                process.stderr.write(
                  `[WEB_PROBE_SOURCE_MAP_ERR] Probing source map ${JSON.stringify(sourceMapCandidateUrl)}: ${inspect(sourceMapErr, { depth: null })}\n`,
                );
              }
            }),
          );
        } catch (sourceMapBatchErr) {
          if (abortSignal?.aborted) {
            throw new Error("SCAN_ABORTED");
          }
          process.stderr.write(
            `[WEB_PROBE_BATCH_ERR] A batch of source map probes failed unexpectedly: ${inspect(sourceMapBatchErr, { depth: null })}\n`,
          );
        }
        if (
          sourceMapBatch.length > 0 &&
          sourceMapBatchNetworkFailures >= sourceMapBatch.length
        ) {
          probePhaseStopped = true;
          process.stdout.write(
            `[WEB_PROBE_STOP] All ${sourceMapBatch.length} source map probes in a batch failed with a network error or timeout. Skipping the rest of the probe phase.\n`,
          );
        }
      }


      // --- 2.6 c) CORS ---
      const corsTargetUrls: string[] = [`${originTargetRootString}/`];
      for (const apiEndpointUrl of apiEndpointUrls) {
        corsTargetUrls.push(apiEndpointUrl);
      }
      for (const corsTargetUrl of corsTargetUrls) {
        if (probePhaseStopped) break;
        try {
          const corsUrl = corsTargetUrl;
          const corsIsSafe = await this.isRequestTargetSafe(corsUrl);
          if (!corsIsSafe) {
            process.stdout.write(
              `[WEB_PROBE_SKIP_UNSAFE] Skipping a request whose target is not allowed: ${JSON.stringify(corsUrl)}\n`,
            );
          } else {
            const corsSignal = abortSignal
              ? AbortSignal.any([AbortSignal.timeout(WEB_PROBE_TIMEOUT_MS), abortSignal])
              : AbortSignal.timeout(WEB_PROBE_TIMEOUT_MS);
            const corsResponse = await fetch(corsUrl, {
              method: "GET",
              redirect: "manual",
              headers: {
              "User-Agent": WEB_SCAN_USER_AGENT,
              Origin: "https://evil.example",
              },
              signal: corsSignal,
            });
            if (corsResponse.body) {
              await corsResponse.body.cancel();
            }
            if (abortSignal?.aborted) {
              throw new Error("SCAN_ABORTED");
            }
            probeConsecutiveNetworkFailures = 0;

            const allowOriginValue = (
              corsResponse.headers.get("access-control-allow-origin") || ""
            ).trim();
            const allowCredentialsValue = (
              corsResponse.headers.get("access-control-allow-credentials") || ""
            )
              .trim()
              .toLowerCase();
            const reflectsAnyOrigin =
              allowOriginValue === "https://evil.example" || allowOriginValue === "null";
            if (reflectsAnyOrigin && allowCredentialsValue === "true") {
              findings.push({
                file_path: corsUrl,
                vulnerability_name: "CORS Allows Any Origin With Credentials",
                severity: "High",
                code_snippet: `Request with Origin: https://evil.example got Access-Control-Allow-Origin: ${allowOriginValue} and Access-Control-Allow-Credentials: true`,
              });
            } else if (reflectsAnyOrigin) {
              findings.push({
                file_path: corsUrl,
                vulnerability_name: "CORS Reflects Any Origin",
                severity: "Low",
                code_snippet: `Request with Origin: https://evil.example got Access-Control-Allow-Origin: ${allowOriginValue} (without credentials)`,
              });
            }
          }
        } catch (corsErr) {
          if (abortSignal?.aborted) {
            throw new Error("SCAN_ABORTED");
          }
          probeConsecutiveNetworkFailures++;
          process.stderr.write(
            `[WEB_PROBE_CORS_ERR] Checking CORS on ${JSON.stringify(corsTargetUrl)}: ${inspect(corsErr, { depth: null })}\n`,
          );
        }
        if (
          !probePhaseStopped &&
          probeConsecutiveNetworkFailures >= WEB_PROBE_MAX_CONSECUTIVE_NETWORK_FAILURES
        ) {
          probePhaseStopped = true;
          process.stdout.write(
            `[WEB_PROBE_STOP] ${probeConsecutiveNetworkFailures} probe requests in a row failed with a network error or timeout. Skipping the rest of the probe phase for ${JSON.stringify(originTargetRootString)}.\n`,
          );
        }
      }


      // --- 2.6 d) Advertised HTTP methods ---
      if (!probePhaseStopped) {
        try {
          const methodsUrl = `${originTargetRootString}/`;
          const methodsIsSafe = await this.isRequestTargetSafe(methodsUrl);
          if (!methodsIsSafe) {
            process.stdout.write(
              `[WEB_PROBE_SKIP_UNSAFE] Skipping a request whose target is not allowed: ${JSON.stringify(methodsUrl)}\n`,
            );
          } else {
            const methodsSignal = abortSignal
              ? AbortSignal.any([AbortSignal.timeout(WEB_PROBE_TIMEOUT_MS), abortSignal])
              : AbortSignal.timeout(WEB_PROBE_TIMEOUT_MS);
            const methodsResponse = await fetch(methodsUrl, {
              method: "OPTIONS",
              redirect: "manual",
              headers: {
              "User-Agent": WEB_SCAN_USER_AGENT,
              },
              signal: methodsSignal,
            });
            if (methodsResponse.body) {
              await methodsResponse.body.cancel();
            }
            if (abortSignal?.aborted) {
              throw new Error("SCAN_ABORTED");
            }
            probeConsecutiveNetworkFailures = 0;

            const allowHeaderValue = (methodsResponse.headers.get("allow") || "").toUpperCase();
            const allowedMethodTokens = allowHeaderValue.split(",");
            let advertisesTrace = false;
            let advertisesPut = false;
            let advertisesDelete = false;
            for (const allowedMethodToken of allowedMethodTokens) {
              const allowedMethod = allowedMethodToken.trim();
              if (allowedMethod === "TRACE") advertisesTrace = true;
              if (allowedMethod === "PUT") advertisesPut = true;
              if (allowedMethod === "DELETE") advertisesDelete = true;
            }
            if (advertisesTrace) {
              findings.push({
                file_path: methodsUrl,
                vulnerability_name: "HTTP TRACE Method Enabled",
                severity: "Low",
                code_snippet: `Allow: ${allowHeaderValue.substring(0, 150)}`,
              });
            }
            if (advertisesPut || advertisesDelete) {
              findings.push({
                file_path: methodsUrl,
                vulnerability_name: "Dangerous HTTP Methods Advertised",
                severity: "Medium",
                code_snippet: `Allow: ${allowHeaderValue.substring(0, 150)}`,
              });
            }
          }
        } catch (methodsErr) {
          if (abortSignal?.aborted) {
            throw new Error("SCAN_ABORTED");
          }
          probeConsecutiveNetworkFailures++;
          process.stderr.write(
            `[WEB_PROBE_METHODS_ERR] Sending OPTIONS to ${JSON.stringify(originTargetRootString)}: ${inspect(methodsErr, { depth: null })}\n`,
          );
        }
        if (
          !probePhaseStopped &&
          probeConsecutiveNetworkFailures >= WEB_PROBE_MAX_CONSECUTIVE_NETWORK_FAILURES
        ) {
          probePhaseStopped = true;
          process.stdout.write(
            `[WEB_PROBE_STOP] ${probeConsecutiveNetworkFailures} probe requests in a row failed with a network error or timeout. Skipping the rest of the probe phase for ${JSON.stringify(originTargetRootString)}.\n`,
          );
        }
      }


      // --- 2.6 e) HTTP -> HTTPS redirect ---
      if (!probePhaseStopped && parsedTargetRoot.protocol === "https:") {
        try {
          const plainHttpUrl = `http://${parsedTargetRoot.hostname}/`;
          const plainHttpIsSafe = await this.isRequestTargetSafe(plainHttpUrl);
          if (!plainHttpIsSafe) {
            process.stdout.write(
              `[WEB_PROBE_SKIP_UNSAFE] Skipping a request whose target is not allowed: ${JSON.stringify(plainHttpUrl)}\n`,
            );
          } else {
            const plainHttpSignal = abortSignal
              ? AbortSignal.any([AbortSignal.timeout(WEB_PROBE_TIMEOUT_MS), abortSignal])
              : AbortSignal.timeout(WEB_PROBE_TIMEOUT_MS);
            const plainHttpResponse = await fetch(plainHttpUrl, {
              method: "GET",
              redirect: "manual",
              headers: {
              "User-Agent": WEB_SCAN_USER_AGENT,
              },
              signal: plainHttpSignal,
            });
            if (plainHttpResponse.body) {
              await plainHttpResponse.body.cancel();
            }
            if (abortSignal?.aborted) {
              throw new Error("SCAN_ABORTED");
            }
            probeConsecutiveNetworkFailures = 0;

            const plainHttpStatus = plainHttpResponse.status;
            const plainHttpLocation = plainHttpResponse.headers.get("location") || "";
            const isRedirectStatus =
              plainHttpStatus === 301 ||
              plainHttpStatus === 302 ||
              plainHttpStatus === 307 ||
              plainHttpStatus === 308;
            if (
              plainHttpStatus === 200 ||
              (isRedirectStatus && !plainHttpLocation.startsWith("https://"))
            ) {
              findings.push({
                file_path: `Domain: ${parsedTargetRoot.hostname}`,
                vulnerability_name: "Site Reachable Over Plain HTTP Without Redirect",
                severity: "Medium",
                code_snippet:
                  plainHttpStatus === 200
                    ? `${plainHttpUrl} answered 200 over plain HTTP instead of redirecting to HTTPS.`
                    : `${plainHttpUrl} answered ${plainHttpStatus} with Location: ${plainHttpLocation.substring(0, 150)} (not an https:// address).`,
              });
            }
          }
        } catch (plainHttpErr) {
          if (abortSignal?.aborted) {
            throw new Error("SCAN_ABORTED");
          }
          probeConsecutiveNetworkFailures++;
          process.stderr.write(
            `[WEB_PROBE_HTTP_REDIRECT_ERR] Checking the plain HTTP redirect for ${JSON.stringify(parsedTargetRoot.hostname)}: ${inspect(plainHttpErr, { depth: null })}\n`,
          );
        }
        if (
          !probePhaseStopped &&
          probeConsecutiveNetworkFailures >= WEB_PROBE_MAX_CONSECUTIVE_NETWORK_FAILURES
        ) {
          probePhaseStopped = true;
          process.stdout.write(
            `[WEB_PROBE_STOP] ${probeConsecutiveNetworkFailures} probe requests in a row failed with a network error or timeout. Skipping the rest of the probe phase for ${JSON.stringify(originTargetRootString)}.\n`,
          );
        }
      }


      // =====================================================================
      // DATABASE AND STORAGE PHASE (2.7): only IDs captured with strict regexes,
      // re-checked here, on fixed provider domains (rule R7). No row data is read.
      // =====================================================================
      if (abortSignal?.aborted) {
        throw new Error("SCAN_ABORTED");
      }
      let dbPhaseStopped = false;
      let dbConsecutiveNetworkFailures = 0;

      // --- Supabase ---
      const firstSupabaseProjectUrl = Array.from(supabaseProjectUrls)[0] ?? "";
      if (
        firstSupabaseProjectUrl !== "" &&
        supabaseAnonKeys.size > 0 &&
        /^https:\/\/[a-z0-9]{20}\.supabase\.co$/.test(firstSupabaseProjectUrl)
      ) {
        for (const supabaseAnonKey of supabaseAnonKeys) {
          if (dbPhaseStopped) break;
          if (
            !/^eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(supabaseAnonKey)
          ) {
            continue;
          }

          const supabaseTablesToCheck = new Set<string>();
          for (const supabaseTableName of supabaseTableNames) {
            if (supabaseTablesToCheck.size >= MAX_SUPABASE_TABLE_NAMES) break;
            supabaseTablesToCheck.add(supabaseTableName);
          }

          // Step 2: table list from the REST root.
          try {
            const supabaseRootUrl = `${firstSupabaseProjectUrl}/rest/v1/`;
            const supabaseRootIsSafe = await this.isRequestTargetSafe(supabaseRootUrl);
            if (!supabaseRootIsSafe) {
              process.stdout.write(
                `[WEB_PROBE_SKIP_UNSAFE] Skipping a request whose target is not allowed: ${JSON.stringify(supabaseRootUrl)}\n`,
              );
            } else {
              const supabaseRootSignal = abortSignal
                ? AbortSignal.any([AbortSignal.timeout(WEB_PROBE_TIMEOUT_MS), abortSignal])
                : AbortSignal.timeout(WEB_PROBE_TIMEOUT_MS);
              const supabaseRootResponse = await fetch(supabaseRootUrl, {
                method: "GET",
                redirect: "manual",
                headers: {
                "User-Agent": WEB_SCAN_USER_AGENT,
                apikey: supabaseAnonKey,
                Authorization: `Bearer ${supabaseAnonKey}`,
                },
                signal: supabaseRootSignal,
              });
              let supabaseRootBodyText = "";
              let supabaseRootBodyBytes = 0;
              if (supabaseRootResponse.status === 200 && supabaseRootResponse.body) {
                const supabaseRootReader = supabaseRootResponse.body.getReader();
                const supabaseRootChunks: Buffer[] = [];
                while (true) {
                  const supabaseRootRead = await supabaseRootReader.read();
                  if (supabaseRootRead.done) break;
                  if (supabaseRootRead.value) {
                    supabaseRootChunks.push(Buffer.from(supabaseRootRead.value));
                    supabaseRootBodyBytes += supabaseRootRead.value.byteLength;
                    if (supabaseRootBodyBytes >= WEB_PROBE_MAX_BODY_BYTES) {
                      await supabaseRootReader.cancel();
                      break;
                    }
                  }
                }
                supabaseRootBodyText = Buffer.concat(supabaseRootChunks)
                  .subarray(0, WEB_PROBE_MAX_BODY_BYTES)
                  .toString("latin1");
                if (supabaseRootBodyBytes > WEB_PROBE_MAX_BODY_BYTES) {
                  supabaseRootBodyBytes = WEB_PROBE_MAX_BODY_BYTES;
                }
              } else if (supabaseRootResponse.body) {
                await supabaseRootResponse.body.cancel();
              }
              if (abortSignal?.aborted) {
                throw new Error("SCAN_ABORTED");
              }
              dbConsecutiveNetworkFailures = 0;

              if (supabaseRootResponse.status === 200) {
                const pathsObjectIndex = supabaseRootBodyText.search(/"paths"\s*:\s*\{/);
                if (pathsObjectIndex >= 0) {
                  const pathsText = supabaseRootBodyText.substring(pathsObjectIndex);
                  for (const pathKeyMatch of pathsText.matchAll(/"\/([A-Za-z_][A-Za-z0-9_]{0,62})"\s*:\s*\{/g)) {
                    if (supabaseTablesToCheck.size >= MAX_SUPABASE_TABLE_NAMES) break;
                    const discoveredTableName = pathKeyMatch[1] ?? "";
                    if (/^[A-Za-z_][A-Za-z0-9_]{0,62}$/.test(discoveredTableName)) {
                      supabaseTablesToCheck.add(discoveredTableName);
                    }
                  }
                }
              }
            }
          } catch (supabaseRootErr) {
            if (abortSignal?.aborted) {
              throw new Error("SCAN_ABORTED");
            }
            dbConsecutiveNetworkFailures++;
            process.stderr.write(
              `[WEB_DB_SUPABASE_ROOT_ERR] Listing Supabase tables at ${JSON.stringify(firstSupabaseProjectUrl)}: ${inspect(supabaseRootErr, { depth: null })}\n`,
            );
          }
          if (
            !dbPhaseStopped &&
            dbConsecutiveNetworkFailures >= WEB_PROBE_MAX_CONSECUTIVE_NETWORK_FAILURES
          ) {
            dbPhaseStopped = true;
            process.stdout.write(
              `[WEB_PROBE_STOP] ${dbConsecutiveNetworkFailures} database and storage requests in a row failed with a network error or timeout. Skipping the rest of the database and storage phase.\n`,
            );
          }

          // Step 3: row count only (HEAD + Prefer: count=exact), in batches of 5.
          const supabaseTableList = Array.from(supabaseTablesToCheck);
          for (
            let tableBatchStart = 0;
            tableBatchStart < supabaseTableList.length;
            tableBatchStart += WEB_PROBE_BATCH_SIZE
          ) {
            if (dbPhaseStopped) break;
            if (abortSignal?.aborted) {
              throw new Error("SCAN_ABORTED");
            }
            const tableBatch = supabaseTableList.slice(
              tableBatchStart,
              tableBatchStart + WEB_PROBE_BATCH_SIZE,
            );
            let tableBatchNetworkFailures = 0;
            try {
              await Promise.all(
                tableBatch.map(async (supabaseTable) => {
                  if (!/^[A-Za-z_][A-Za-z0-9_]{0,62}$/.test(supabaseTable)) {
                    return;
                  }
                  try {
                    const supabaseTableUrl = `${firstSupabaseProjectUrl}/rest/v1/${supabaseTable}?select=*`;
                    const supabaseTableIsSafe = await this.isRequestTargetSafe(supabaseTableUrl);
                    if (!supabaseTableIsSafe) {
                      process.stdout.write(
                        `[WEB_PROBE_SKIP_UNSAFE] Skipping a request whose target is not allowed: ${JSON.stringify(supabaseTableUrl)}\n`,
                      );
                    } else {
                      const supabaseTableSignal = abortSignal
                        ? AbortSignal.any([AbortSignal.timeout(WEB_PROBE_TIMEOUT_MS), abortSignal])
                        : AbortSignal.timeout(WEB_PROBE_TIMEOUT_MS);
                      const supabaseTableResponse = await fetch(supabaseTableUrl, {
                        method: "HEAD",
                        redirect: "manual",
                        headers: {
                        "User-Agent": WEB_SCAN_USER_AGENT,
                        apikey: supabaseAnonKey,
                        Authorization: `Bearer ${supabaseAnonKey}`,
                        Prefer: "count=exact",
                        },
                        signal: supabaseTableSignal,
                      });
                      if (supabaseTableResponse.body) {
                        await supabaseTableResponse.body.cancel();
                      }
                      if (abortSignal?.aborted) {
                        throw new Error("SCAN_ABORTED");
                      }

                      if (
                        supabaseTableResponse.status !== 200 &&
                        supabaseTableResponse.status !== 206
                      ) {
                        return;
                      }
                      const contentRangeValue =
                        supabaseTableResponse.headers.get("content-range") || "";
                      const slashIndex = contentRangeValue.lastIndexOf("/");
                      if (slashIndex < 0) {
                        return;
                      }
                      const totalRowsText = contentRangeValue.substring(slashIndex + 1).trim();
                      if (!/^\d+$/.test(totalRowsText)) {
                        return;
                      }
                      const totalRows = parseInt(totalRowsText, 10);
                      if (totalRows <= 0) {
                        return;
                      }
                      const isSensitiveTable =
                        /user|profile|order|payment|customer|message|email|account|token|secret|invoice|address/i.test(
                          supabaseTable,
                        );
                      findings.push({
                        file_path: `${firstSupabaseProjectUrl}/rest/v1/${supabaseTable}`,
                        vulnerability_name:
                          "Supabase Table Readable Without Login (No Row-Level Security)",
                        severity: isSensitiveTable ? "Critical" : "High",
                        code_snippet: `Table "${supabaseTable}" reports ${totalRows} row(s) to anyone holding the public anon key. No row data was read.`,
                      });
                    }
                  } catch (supabaseTableErr) {
                    if (abortSignal?.aborted) {
                      throw new Error("SCAN_ABORTED");
                    }
                    tableBatchNetworkFailures++;
                    process.stderr.write(
                      `[WEB_DB_SUPABASE_TABLE_ERR] Counting rows of Supabase table ${JSON.stringify(supabaseTable)}: ${inspect(supabaseTableErr, { depth: null })}\n`,
                    );
                  }
                }),
              );
            } catch (tableBatchErr) {
              if (abortSignal?.aborted) {
                throw new Error("SCAN_ABORTED");
              }
              process.stderr.write(
                `[WEB_DB_BATCH_ERR] A batch of Supabase table checks failed unexpectedly: ${inspect(tableBatchErr, { depth: null })}\n`,
              );
            }
            if (tableBatch.length > 0 && tableBatchNetworkFailures >= tableBatch.length) {
              dbPhaseStopped = true;
              process.stdout.write(
                `[WEB_PROBE_STOP] All ${tableBatch.length} Supabase table checks in a batch failed with a network error or timeout. Skipping the rest of the database and storage phase.\n`,
              );
            }
          }

          // Step 4: public storage buckets.
          if (!dbPhaseStopped) {
            try {
              const supabaseBucketsUrl = `${firstSupabaseProjectUrl}/storage/v1/bucket`;
              const supabaseBucketsIsSafe = await this.isRequestTargetSafe(supabaseBucketsUrl);
              if (!supabaseBucketsIsSafe) {
                process.stdout.write(
                  `[WEB_PROBE_SKIP_UNSAFE] Skipping a request whose target is not allowed: ${JSON.stringify(supabaseBucketsUrl)}\n`,
                );
              } else {
                const supabaseBucketsSignal = abortSignal
                  ? AbortSignal.any([AbortSignal.timeout(WEB_PROBE_TIMEOUT_MS), abortSignal])
                  : AbortSignal.timeout(WEB_PROBE_TIMEOUT_MS);
                const supabaseBucketsResponse = await fetch(supabaseBucketsUrl, {
                  method: "GET",
                  redirect: "manual",
                  headers: {
                  "User-Agent": WEB_SCAN_USER_AGENT,
                  apikey: supabaseAnonKey,
                  Authorization: `Bearer ${supabaseAnonKey}`,
                  },
                  signal: supabaseBucketsSignal,
                });
                let supabaseBucketsBodyText = "";
                let supabaseBucketsBodyBytes = 0;
                if (supabaseBucketsResponse.status === 200 && supabaseBucketsResponse.body) {
                  const supabaseBucketsReader = supabaseBucketsResponse.body.getReader();
                  const supabaseBucketsChunks: Buffer[] = [];
                  while (true) {
                    const supabaseBucketsRead = await supabaseBucketsReader.read();
                    if (supabaseBucketsRead.done) break;
                    if (supabaseBucketsRead.value) {
                      supabaseBucketsChunks.push(Buffer.from(supabaseBucketsRead.value));
                      supabaseBucketsBodyBytes += supabaseBucketsRead.value.byteLength;
                      if (supabaseBucketsBodyBytes >= WEB_PROBE_MAX_BODY_BYTES) {
                        await supabaseBucketsReader.cancel();
                        break;
                      }
                    }
                  }
                  supabaseBucketsBodyText = Buffer.concat(supabaseBucketsChunks)
                    .subarray(0, WEB_PROBE_MAX_BODY_BYTES)
                    .toString("latin1");
                  if (supabaseBucketsBodyBytes > WEB_PROBE_MAX_BODY_BYTES) {
                    supabaseBucketsBodyBytes = WEB_PROBE_MAX_BODY_BYTES;
                  }
                } else if (supabaseBucketsResponse.body) {
                  await supabaseBucketsResponse.body.cancel();
                }
                if (abortSignal?.aborted) {
                  throw new Error("SCAN_ABORTED");
                }
                dbConsecutiveNetworkFailures = 0;

                if (supabaseBucketsResponse.status === 200) {
                  let supabaseBucketList: any = null;
                  try {
                    supabaseBucketList = JSON.parse(supabaseBucketsBodyText);
                  } catch (supabaseBucketsParseErr) {
                    process.stderr.write(
                      `[WEB_DB_SUPABASE_BUCKETS_PARSE_ERR] Parsing the Supabase bucket list JSON: ${inspect(supabaseBucketsParseErr, { depth: null })}\n`,
                    );
                    supabaseBucketList = null;
                  }
                  if (Array.isArray(supabaseBucketList)) {
                    const publicBucketNames: string[] = [];
                    for (const supabaseBucket of supabaseBucketList) {
                      if (supabaseBucket && supabaseBucket.public === true) {
                        publicBucketNames.push(String(supabaseBucket.name ?? supabaseBucket.id ?? "").substring(0, 60));
                      }
                    }
                    if (publicBucketNames.length > 0) {
                      findings.push({
                        file_path: supabaseBucketsUrl,
                        vulnerability_name: "Supabase Storage Bucket Is Public",
                        severity: "Medium",
                        code_snippet: `Public bucket(s): ${publicBucketNames.slice(0, 10).join(" , ")}`,
                      });
                    }
                  }
                }
              }
            } catch (supabaseBucketsErr) {
              if (abortSignal?.aborted) {
                throw new Error("SCAN_ABORTED");
              }
              dbConsecutiveNetworkFailures++;
              process.stderr.write(
                `[WEB_DB_SUPABASE_BUCKETS_ERR] Listing Supabase storage buckets at ${JSON.stringify(firstSupabaseProjectUrl)}: ${inspect(supabaseBucketsErr, { depth: null })}\n`,
              );
            }
            if (
              !dbPhaseStopped &&
              dbConsecutiveNetworkFailures >= WEB_PROBE_MAX_CONSECUTIVE_NETWORK_FAILURES
            ) {
              dbPhaseStopped = true;
              process.stdout.write(
                `[WEB_PROBE_STOP] ${dbConsecutiveNetworkFailures} database and storage requests in a row failed with a network error or timeout. Skipping the rest of the database and storage phase.\n`,
              );
            }
          }

          // Step 5: sign-up settings.
          if (!dbPhaseStopped) {
            try {
              const supabaseAuthUrl = `${firstSupabaseProjectUrl}/auth/v1/settings`;
              const supabaseAuthIsSafe = await this.isRequestTargetSafe(supabaseAuthUrl);
              if (!supabaseAuthIsSafe) {
                process.stdout.write(
                  `[WEB_PROBE_SKIP_UNSAFE] Skipping a request whose target is not allowed: ${JSON.stringify(supabaseAuthUrl)}\n`,
                );
              } else {
                const supabaseAuthSignal = abortSignal
                  ? AbortSignal.any([AbortSignal.timeout(WEB_PROBE_TIMEOUT_MS), abortSignal])
                  : AbortSignal.timeout(WEB_PROBE_TIMEOUT_MS);
                const supabaseAuthResponse = await fetch(supabaseAuthUrl, {
                  method: "GET",
                  redirect: "manual",
                  headers: {
                  "User-Agent": WEB_SCAN_USER_AGENT,
                  apikey: supabaseAnonKey,
                  Authorization: `Bearer ${supabaseAnonKey}`,
                  },
                  signal: supabaseAuthSignal,
                });
                let supabaseAuthBodyText = "";
                let supabaseAuthBodyBytes = 0;
                if (supabaseAuthResponse.status === 200 && supabaseAuthResponse.body) {
                  const supabaseAuthReader = supabaseAuthResponse.body.getReader();
                  const supabaseAuthChunks: Buffer[] = [];
                  while (true) {
                    const supabaseAuthRead = await supabaseAuthReader.read();
                    if (supabaseAuthRead.done) break;
                    if (supabaseAuthRead.value) {
                      supabaseAuthChunks.push(Buffer.from(supabaseAuthRead.value));
                      supabaseAuthBodyBytes += supabaseAuthRead.value.byteLength;
                      if (supabaseAuthBodyBytes >= WEB_PROBE_MAX_BODY_BYTES) {
                        await supabaseAuthReader.cancel();
                        break;
                      }
                    }
                  }
                  supabaseAuthBodyText = Buffer.concat(supabaseAuthChunks)
                    .subarray(0, WEB_PROBE_MAX_BODY_BYTES)
                    .toString("latin1");
                  if (supabaseAuthBodyBytes > WEB_PROBE_MAX_BODY_BYTES) {
                    supabaseAuthBodyBytes = WEB_PROBE_MAX_BODY_BYTES;
                  }
                } else if (supabaseAuthResponse.body) {
                  await supabaseAuthResponse.body.cancel();
                }
                if (abortSignal?.aborted) {
                  throw new Error("SCAN_ABORTED");
                }
                dbConsecutiveNetworkFailures = 0;

                if (supabaseAuthResponse.status === 200) {
                  let supabaseAuthSettings: any = null;
                  try {
                    supabaseAuthSettings = JSON.parse(supabaseAuthBodyText);
                  } catch (supabaseAuthParseErr) {
                    process.stderr.write(
                      `[WEB_DB_SUPABASE_AUTH_PARSE_ERR] Parsing the Supabase auth settings JSON: ${inspect(supabaseAuthParseErr, { depth: null })}\n`,
                    );
                    supabaseAuthSettings = null;
                  }
                  if (
                    supabaseAuthSettings &&
                    supabaseAuthSettings.disable_signup === false &&
                    supabaseAuthSettings.mailer_autoconfirm === true
                  ) {
                    findings.push({
                      file_path: supabaseAuthUrl,
                      vulnerability_name: "Supabase Sign-up Open With Auto-Confirm",
                      severity: "Medium",
                      code_snippet:
                        "Anyone can create an account and it is confirmed automatically without checking the email address (disable_signup: false, mailer_autoconfirm: true).",
                    });
                  }
                }
              }
            } catch (supabaseAuthErr) {
              if (abortSignal?.aborted) {
                throw new Error("SCAN_ABORTED");
              }
              dbConsecutiveNetworkFailures++;
              process.stderr.write(
                `[WEB_DB_SUPABASE_AUTH_ERR] Reading Supabase auth settings at ${JSON.stringify(firstSupabaseProjectUrl)}: ${inspect(supabaseAuthErr, { depth: null })}\n`,
              );
            }
            if (
              !dbPhaseStopped &&
              dbConsecutiveNetworkFailures >= WEB_PROBE_MAX_CONSECUTIVE_NETWORK_FAILURES
            ) {
              dbPhaseStopped = true;
              process.stdout.write(
                `[WEB_PROBE_STOP] ${dbConsecutiveNetworkFailures} database and storage requests in a row failed with a network error or timeout. Skipping the rest of the database and storage phase.\n`,
              );
            }
          }
        }
      }


      // --- Firebase Realtime Database ---
      for (const firebaseDatabaseBase of firebaseDbUrls) {
        if (dbPhaseStopped) break;
        if (
          !/^https:\/\/[a-z0-9-]{3,60}(?:-default-rtdb\.[a-z0-9-]{3,30}\.firebasedatabase\.app|\.firebaseio\.com)$/.test(
            firebaseDatabaseBase,
          )
        ) {
          continue;
        }
        try {
          const firebaseDbUrl = `${firebaseDatabaseBase}/.json?shallow=true`;
          const firebaseDbIsSafe = await this.isRequestTargetSafe(firebaseDbUrl);
          if (!firebaseDbIsSafe) {
            process.stdout.write(
              `[WEB_PROBE_SKIP_UNSAFE] Skipping a request whose target is not allowed: ${JSON.stringify(firebaseDbUrl)}\n`,
            );
          } else {
            const firebaseDbSignal = abortSignal
              ? AbortSignal.any([AbortSignal.timeout(WEB_PROBE_TIMEOUT_MS), abortSignal])
              : AbortSignal.timeout(WEB_PROBE_TIMEOUT_MS);
            const firebaseDbResponse = await fetch(firebaseDbUrl, {
              method: "GET",
              redirect: "manual",
              headers: {
              "User-Agent": WEB_SCAN_USER_AGENT,
              },
              signal: firebaseDbSignal,
            });
            let firebaseDbBodyText = "";
            let firebaseDbBodyBytes = 0;
            if (firebaseDbResponse.status === 200 && firebaseDbResponse.body) {
              const firebaseDbReader = firebaseDbResponse.body.getReader();
              const firebaseDbChunks: Buffer[] = [];
              while (true) {
                const firebaseDbRead = await firebaseDbReader.read();
                if (firebaseDbRead.done) break;
                if (firebaseDbRead.value) {
                  firebaseDbChunks.push(Buffer.from(firebaseDbRead.value));
                  firebaseDbBodyBytes += firebaseDbRead.value.byteLength;
                  if (firebaseDbBodyBytes >= WEB_PROBE_MAX_BODY_BYTES) {
                    await firebaseDbReader.cancel();
                    break;
                  }
                }
              }
              firebaseDbBodyText = Buffer.concat(firebaseDbChunks)
                .subarray(0, WEB_PROBE_MAX_BODY_BYTES)
                .toString("latin1");
              if (firebaseDbBodyBytes > WEB_PROBE_MAX_BODY_BYTES) {
                firebaseDbBodyBytes = WEB_PROBE_MAX_BODY_BYTES;
              }
            } else if (firebaseDbResponse.body) {
              await firebaseDbResponse.body.cancel();
            }
            if (abortSignal?.aborted) {
              throw new Error("SCAN_ABORTED");
            }
            dbConsecutiveNetworkFailures = 0;

            if (firebaseDbResponse.status === 200) {
              const firebaseDbBodyTrimmed = firebaseDbBodyText.trim();
              if (firebaseDbBodyTrimmed === "null") {
                findings.push({
                  file_path: firebaseDatabaseBase,
                  vulnerability_name: "Firebase Realtime Database Open (Currently Empty)",
                  severity: "Medium",
                  code_snippet: `${firebaseDatabaseBase} answers reads from anyone. It is empty right now, but anything written later will be public.`,
                });
              } else {
                let topLevelKeyCount = 0;
                for (const topLevelKeyMatch of firebaseDbBodyTrimmed.matchAll(/"(?:[^"\\]|\\.)*"\s*:/g)) {
                  if (topLevelKeyMatch) {
                    topLevelKeyCount++;
                  }
                }
                findings.push({
                  file_path: firebaseDatabaseBase,
                  vulnerability_name: "Firebase Realtime Database Readable by Anyone",
                  severity: "Critical",
                  code_snippet: `${firebaseDatabaseBase} returned data to an anonymous request (${topLevelKeyCount} top-level key(s)). No values were stored.`,
                });
              }
            }
          }
        } catch (firebaseDbErr) {
          if (abortSignal?.aborted) {
            throw new Error("SCAN_ABORTED");
          }
          dbConsecutiveNetworkFailures++;
          process.stderr.write(
            `[WEB_DB_FIREBASE_RTDB_ERR] Checking Firebase Realtime Database ${JSON.stringify(firebaseDatabaseBase)}: ${inspect(firebaseDbErr, { depth: null })}\n`,
          );
        }
        if (
          !dbPhaseStopped &&
          dbConsecutiveNetworkFailures >= WEB_PROBE_MAX_CONSECUTIVE_NETWORK_FAILURES
        ) {
          dbPhaseStopped = true;
          process.stdout.write(
            `[WEB_PROBE_STOP] ${dbConsecutiveNetworkFailures} database and storage requests in a row failed with a network error or timeout. Skipping the rest of the database and storage phase.\n`,
          );
        }
      }


      // --- Firestore ---
      let firestoreRequestCount = 0;
      for (const firebaseProjectId of firebaseProjectIds) {
        if (dbPhaseStopped) break;
        if (!/^[a-z0-9-]{4,30}$/.test(firebaseProjectId)) continue;
        for (const firestoreCollection of firebaseCollections) {
          if (dbPhaseStopped) break;
          if (firestoreRequestCount >= MAX_FIRESTORE_REQUESTS) break;
          if (!/^[A-Za-z0-9_-]{1,60}$/.test(firestoreCollection)) continue;
          firestoreRequestCount++;
          try {
            const firestoreUrl = `https://firestore.googleapis.com/v1/projects/${firebaseProjectId}/databases/(default)/documents/${firestoreCollection}?pageSize=1`;
            const firestoreIsSafe = await this.isRequestTargetSafe(firestoreUrl);
            if (!firestoreIsSafe) {
              process.stdout.write(
                `[WEB_PROBE_SKIP_UNSAFE] Skipping a request whose target is not allowed: ${JSON.stringify(firestoreUrl)}\n`,
              );
            } else {
              const firestoreSignal = abortSignal
                ? AbortSignal.any([AbortSignal.timeout(WEB_PROBE_TIMEOUT_MS), abortSignal])
                : AbortSignal.timeout(WEB_PROBE_TIMEOUT_MS);
              const firestoreResponse = await fetch(firestoreUrl, {
                method: "GET",
                redirect: "manual",
                headers: {
                "User-Agent": WEB_SCAN_USER_AGENT,
                },
                signal: firestoreSignal,
              });
              let firestoreBodyText = "";
              let firestoreBodyBytes = 0;
              if (firestoreResponse.status === 200 && firestoreResponse.body) {
                const firestoreReader = firestoreResponse.body.getReader();
                const firestoreChunks: Buffer[] = [];
                while (true) {
                  const firestoreRead = await firestoreReader.read();
                  if (firestoreRead.done) break;
                  if (firestoreRead.value) {
                    firestoreChunks.push(Buffer.from(firestoreRead.value));
                    firestoreBodyBytes += firestoreRead.value.byteLength;
                    if (firestoreBodyBytes >= WEB_PROBE_MAX_BODY_BYTES) {
                      await firestoreReader.cancel();
                      break;
                    }
                  }
                }
                firestoreBodyText = Buffer.concat(firestoreChunks)
                  .subarray(0, WEB_PROBE_MAX_BODY_BYTES)
                  .toString("latin1");
                if (firestoreBodyBytes > WEB_PROBE_MAX_BODY_BYTES) {
                  firestoreBodyBytes = WEB_PROBE_MAX_BODY_BYTES;
                }
              } else if (firestoreResponse.body) {
                await firestoreResponse.body.cancel();
              }
              if (abortSignal?.aborted) {
                throw new Error("SCAN_ABORTED");
              }
              dbConsecutiveNetworkFailures = 0;

              if (
                firestoreResponse.status === 200 &&
                firestoreBodyText.includes('"documents"')
              ) {
                findings.push({
                  file_path: firestoreUrl,
                  vulnerability_name: "Firestore Collection Readable by Anyone",
                  severity: "High",
                  code_snippet: `Collection "${firestoreCollection}" in project "${firebaseProjectId}" returned documents to an anonymous request.`,
                });
              }
            }
          } catch (firestoreErr) {
            if (abortSignal?.aborted) {
              throw new Error("SCAN_ABORTED");
            }
            dbConsecutiveNetworkFailures++;
            process.stderr.write(
              `[WEB_DB_FIRESTORE_ERR] Checking Firestore collection ${JSON.stringify(firestoreCollection)} in project ${JSON.stringify(firebaseProjectId)}: ${inspect(firestoreErr, { depth: null })}\n`,
            );
          }
          if (
            !dbPhaseStopped &&
            dbConsecutiveNetworkFailures >= WEB_PROBE_MAX_CONSECUTIVE_NETWORK_FAILURES
          ) {
            dbPhaseStopped = true;
            process.stdout.write(
              `[WEB_PROBE_STOP] ${dbConsecutiveNetworkFailures} database and storage requests in a row failed with a network error or timeout. Skipping the rest of the database and storage phase.\n`,
            );
          }
        }
      }


      // --- Firebase Storage ---
      for (const firebaseBucket of firebaseBuckets) {
        if (dbPhaseStopped) break;
        if (
          !/^[a-z0-9._-]{4,80}\.(?:appspot\.com|firebasestorage\.app)$/.test(firebaseBucket)
        ) {
          continue;
        }
        try {
          const firebaseStorageUrl = `https://firebasestorage.googleapis.com/v0/b/${firebaseBucket}/o?maxResults=1`;
          const firebaseStorageIsSafe = await this.isRequestTargetSafe(firebaseStorageUrl);
          if (!firebaseStorageIsSafe) {
            process.stdout.write(
              `[WEB_PROBE_SKIP_UNSAFE] Skipping a request whose target is not allowed: ${JSON.stringify(firebaseStorageUrl)}\n`,
            );
          } else {
            const firebaseStorageSignal = abortSignal
              ? AbortSignal.any([AbortSignal.timeout(WEB_PROBE_TIMEOUT_MS), abortSignal])
              : AbortSignal.timeout(WEB_PROBE_TIMEOUT_MS);
            const firebaseStorageResponse = await fetch(firebaseStorageUrl, {
              method: "GET",
              redirect: "manual",
              headers: {
              "User-Agent": WEB_SCAN_USER_AGENT,
              },
              signal: firebaseStorageSignal,
            });
            let firebaseStorageBodyText = "";
            let firebaseStorageBodyBytes = 0;
            if (firebaseStorageResponse.status === 200 && firebaseStorageResponse.body) {
              const firebaseStorageReader = firebaseStorageResponse.body.getReader();
              const firebaseStorageChunks: Buffer[] = [];
              while (true) {
                const firebaseStorageRead = await firebaseStorageReader.read();
                if (firebaseStorageRead.done) break;
                if (firebaseStorageRead.value) {
                  firebaseStorageChunks.push(Buffer.from(firebaseStorageRead.value));
                  firebaseStorageBodyBytes += firebaseStorageRead.value.byteLength;
                  if (firebaseStorageBodyBytes >= WEB_PROBE_MAX_BODY_BYTES) {
                    await firebaseStorageReader.cancel();
                    break;
                  }
                }
              }
              firebaseStorageBodyText = Buffer.concat(firebaseStorageChunks)
                .subarray(0, WEB_PROBE_MAX_BODY_BYTES)
                .toString("latin1");
              if (firebaseStorageBodyBytes > WEB_PROBE_MAX_BODY_BYTES) {
                firebaseStorageBodyBytes = WEB_PROBE_MAX_BODY_BYTES;
              }
            } else if (firebaseStorageResponse.body) {
              await firebaseStorageResponse.body.cancel();
            }
            if (abortSignal?.aborted) {
              throw new Error("SCAN_ABORTED");
            }
            dbConsecutiveNetworkFailures = 0;

            if (
              firebaseStorageResponse.status === 200 &&
              firebaseStorageBodyText.includes('"items"')
            ) {
              findings.push({
                file_path: firebaseStorageUrl,
                vulnerability_name: "Firebase Storage Bucket Allows Listing",
                severity: "High",
                code_snippet: `Bucket "${firebaseBucket}" lets anyone list its files.`,
              });
            }
          }
        } catch (firebaseStorageErr) {
          if (abortSignal?.aborted) {
            throw new Error("SCAN_ABORTED");
          }
          dbConsecutiveNetworkFailures++;
          process.stderr.write(
            `[WEB_DB_FIREBASE_STORAGE_ERR] Checking Firebase Storage bucket ${JSON.stringify(firebaseBucket)}: ${inspect(firebaseStorageErr, { depth: null })}\n`,
          );
        }
        if (
          !dbPhaseStopped &&
          dbConsecutiveNetworkFailures >= WEB_PROBE_MAX_CONSECUTIVE_NETWORK_FAILURES
        ) {
          dbPhaseStopped = true;
          process.stdout.write(
            `[WEB_PROBE_STOP] ${dbConsecutiveNetworkFailures} database and storage requests in a row failed with a network error or timeout. Skipping the rest of the database and storage phase.\n`,
          );
        }
      }


      // --- Amazon S3 ---
      for (const s3BucketName of s3BucketNames) {
        if (dbPhaseStopped) break;
        if (!/^[a-z0-9][a-z0-9.-]{2,62}$/.test(s3BucketName)) continue;
        try {
          const s3BucketUrl = `https://${s3BucketName}.s3.amazonaws.com/?max-keys=1`;
          const s3BucketIsSafe = await this.isRequestTargetSafe(s3BucketUrl);
          if (!s3BucketIsSafe) {
            process.stdout.write(
              `[WEB_PROBE_SKIP_UNSAFE] Skipping a request whose target is not allowed: ${JSON.stringify(s3BucketUrl)}\n`,
            );
          } else {
            const s3BucketSignal = abortSignal
              ? AbortSignal.any([AbortSignal.timeout(WEB_PROBE_TIMEOUT_MS), abortSignal])
              : AbortSignal.timeout(WEB_PROBE_TIMEOUT_MS);
            const s3BucketResponse = await fetch(s3BucketUrl, {
              method: "GET",
              redirect: "manual",
              headers: {
              "User-Agent": WEB_SCAN_USER_AGENT,
              },
              signal: s3BucketSignal,
            });
            let s3BucketBodyText = "";
            let s3BucketBodyBytes = 0;
            if (s3BucketResponse.status === 200 && s3BucketResponse.body) {
              const s3BucketReader = s3BucketResponse.body.getReader();
              const s3BucketChunks: Buffer[] = [];
              while (true) {
                const s3BucketRead = await s3BucketReader.read();
                if (s3BucketRead.done) break;
                if (s3BucketRead.value) {
                  s3BucketChunks.push(Buffer.from(s3BucketRead.value));
                  s3BucketBodyBytes += s3BucketRead.value.byteLength;
                  if (s3BucketBodyBytes >= WEB_PROBE_MAX_BODY_BYTES) {
                    await s3BucketReader.cancel();
                    break;
                  }
                }
              }
              s3BucketBodyText = Buffer.concat(s3BucketChunks)
                .subarray(0, WEB_PROBE_MAX_BODY_BYTES)
                .toString("latin1");
              if (s3BucketBodyBytes > WEB_PROBE_MAX_BODY_BYTES) {
                s3BucketBodyBytes = WEB_PROBE_MAX_BODY_BYTES;
              }
            } else if (s3BucketResponse.body) {
              await s3BucketResponse.body.cancel();
            }
            if (abortSignal?.aborted) {
              throw new Error("SCAN_ABORTED");
            }
            dbConsecutiveNetworkFailures = 0;

            if (
              s3BucketResponse.status === 200 &&
              s3BucketBodyText.includes("<ListBucketResult")
            ) {
              const keyCountMatch = /<KeyCount>(\d+)<\/KeyCount>/.exec(s3BucketBodyText);
              findings.push({
                file_path: s3BucketUrl,
                vulnerability_name: "Public Cloud Storage Bucket Allows Listing",
                severity: "High",
                code_snippet: `S3 bucket "${s3BucketName}" lets anyone list its files (KeyCount: ${keyCountMatch ? (keyCountMatch[1] ?? "unknown") : "unknown"}).`,
              });
            }
          }
        } catch (s3BucketErr) {
          if (abortSignal?.aborted) {
            throw new Error("SCAN_ABORTED");
          }
          dbConsecutiveNetworkFailures++;
          process.stderr.write(
            `[WEB_DB_S3_ERR] Checking S3 bucket ${JSON.stringify(s3BucketName)}: ${inspect(s3BucketErr, { depth: null })}\n`,
          );
        }
        if (
          !dbPhaseStopped &&
          dbConsecutiveNetworkFailures >= WEB_PROBE_MAX_CONSECUTIVE_NETWORK_FAILURES
        ) {
          dbPhaseStopped = true;
          process.stdout.write(
            `[WEB_PROBE_STOP] ${dbConsecutiveNetworkFailures} database and storage requests in a row failed with a network error or timeout. Skipping the rest of the database and storage phase.\n`,
          );
        }
      }


      // --- Google Cloud Storage ---
      for (const gcsBucketName of gcsBucketNames) {
        if (dbPhaseStopped) break;
        if (!/^[a-z0-9][a-z0-9._-]{2,62}$/.test(gcsBucketName)) continue;
        try {
          const gcsBucketUrl = `https://storage.googleapis.com/storage/v1/b/${gcsBucketName}/o?maxResults=1`;
          const gcsBucketIsSafe = await this.isRequestTargetSafe(gcsBucketUrl);
          if (!gcsBucketIsSafe) {
            process.stdout.write(
              `[WEB_PROBE_SKIP_UNSAFE] Skipping a request whose target is not allowed: ${JSON.stringify(gcsBucketUrl)}\n`,
            );
          } else {
            const gcsBucketSignal = abortSignal
              ? AbortSignal.any([AbortSignal.timeout(WEB_PROBE_TIMEOUT_MS), abortSignal])
              : AbortSignal.timeout(WEB_PROBE_TIMEOUT_MS);
            const gcsBucketResponse = await fetch(gcsBucketUrl, {
              method: "GET",
              redirect: "manual",
              headers: {
              "User-Agent": WEB_SCAN_USER_AGENT,
              },
              signal: gcsBucketSignal,
            });
            let gcsBucketBodyText = "";
            let gcsBucketBodyBytes = 0;
            if (gcsBucketResponse.status === 200 && gcsBucketResponse.body) {
              const gcsBucketReader = gcsBucketResponse.body.getReader();
              const gcsBucketChunks: Buffer[] = [];
              while (true) {
                const gcsBucketRead = await gcsBucketReader.read();
                if (gcsBucketRead.done) break;
                if (gcsBucketRead.value) {
                  gcsBucketChunks.push(Buffer.from(gcsBucketRead.value));
                  gcsBucketBodyBytes += gcsBucketRead.value.byteLength;
                  if (gcsBucketBodyBytes >= WEB_PROBE_MAX_BODY_BYTES) {
                    await gcsBucketReader.cancel();
                    break;
                  }
                }
              }
              gcsBucketBodyText = Buffer.concat(gcsBucketChunks)
                .subarray(0, WEB_PROBE_MAX_BODY_BYTES)
                .toString("latin1");
              if (gcsBucketBodyBytes > WEB_PROBE_MAX_BODY_BYTES) {
                gcsBucketBodyBytes = WEB_PROBE_MAX_BODY_BYTES;
              }
            } else if (gcsBucketResponse.body) {
              await gcsBucketResponse.body.cancel();
            }
            if (abortSignal?.aborted) {
              throw new Error("SCAN_ABORTED");
            }
            dbConsecutiveNetworkFailures = 0;

            if (
              gcsBucketResponse.status === 200 &&
              gcsBucketBodyText.includes('"items"')
            ) {
              findings.push({
                file_path: gcsBucketUrl,
                vulnerability_name: "Public Cloud Storage Bucket Allows Listing",
                severity: "High",
                code_snippet: `Google Cloud Storage bucket "${gcsBucketName}" lets anyone list its files.`,
              });
            }
          }
        } catch (gcsBucketErr) {
          if (abortSignal?.aborted) {
            throw new Error("SCAN_ABORTED");
          }
          dbConsecutiveNetworkFailures++;
          process.stderr.write(
            `[WEB_DB_GCS_ERR] Checking Google Cloud Storage bucket ${JSON.stringify(gcsBucketName)}: ${inspect(gcsBucketErr, { depth: null })}\n`,
          );
        }
        if (
          !dbPhaseStopped &&
          dbConsecutiveNetworkFailures >= WEB_PROBE_MAX_CONSECUTIVE_NETWORK_FAILURES
        ) {
          dbPhaseStopped = true;
          process.stdout.write(
            `[WEB_PROBE_STOP] ${dbConsecutiveNetworkFailures} database and storage requests in a row failed with a network error or timeout. Skipping the rest of the database and storage phase.\n`,
          );
        }
      }


      // =====================================================================
      // DOMAIN, TLS AND EMAIL PHASE (2.8). Skipped when the target is an IP.
      // =====================================================================
      if (abortSignal?.aborted) {
        throw new Error("SCAN_ABORTED");
      }
      let domainHostname = parsedTargetRoot.hostname;
      if (domainHostname.startsWith("[") && domainHostname.endsWith("]")) {
        domainHostname = domainHostname.substring(1, domainHostname.length - 1);
      }
      let domainPhaseAllowed = true;
      if (net.isIP(domainHostname) !== 0) {
        domainPhaseAllowed = false;
        process.stdout.write(
          `[WEB_DOMAIN_SKIP] Target ${JSON.stringify(domainHostname)} is an IP address. Skipping the domain, TLS and email checks.\n`,
        );
      }
      if (domainPhaseAllowed) {
        try {
          await this.validateNetworkTarget(originTargetRootString);
        } catch (domainValidateErr) {
          if (abortSignal?.aborted) {
            throw new Error("SCAN_ABORTED");
          }
          domainPhaseAllowed = false;
          process.stderr.write(
            `[WEB_DOMAIN_VALIDATE_ERR] Re-validating ${JSON.stringify(originTargetRootString)} before the domain, TLS and email checks failed, so they are skipped: ${inspect(domainValidateErr, { depth: null })}\n`,
          );
        }
      }

      // --- TLS certificate ---
      if (domainPhaseAllowed && parsedTargetRoot.protocol === "https:") {
        try {
          const tlsResult = await new Promise<{
            validTo: string;
            authorized: boolean;
            authorizationError: string;
            protocol: string;
            certificate: tls.PeerCertificate;
          }>((resolve, reject) => {
            const tlsSocket = tls.connect({
              host: domainHostname,
              port: 443,
              servername: domainHostname,
              rejectUnauthorized: false,
            });
            const tlsTimer = setTimeout(() => {
              tlsSocket.destroy(new Error("TLS connection timed out"));
            }, WEB_TLS_TIMEOUT_MS);
            tlsSocket.once("secureConnect", () => {
              clearTimeout(tlsTimer);
              const peerCertificate = tlsSocket.getPeerCertificate();
              const tlsConnectionInfo = {
                validTo: String(peerCertificate?.valid_to ?? ""),
                authorized: tlsSocket.authorized,
                authorizationError: tlsSocket.authorizationError
                  ? String(tlsSocket.authorizationError)
                  : "",
                protocol: String(tlsSocket.getProtocol() ?? ""),
                certificate: peerCertificate,
              };
              tlsSocket.end();
              resolve(tlsConnectionInfo);
            });
            tlsSocket.once("error", (tlsSocketErr) => {
              clearTimeout(tlsTimer);
              reject(tlsSocketErr);
            });
          });
          if (abortSignal?.aborted) {
            throw new Error("SCAN_ABORTED");
          }

          const certificateExpiryTime = Date.parse(tlsResult.validTo);
          const certificateIsExpired =
            !Number.isNaN(certificateExpiryTime) && certificateExpiryTime < Date.now();

          // An expired certificate is reported once, as "Expired", not also as "Not Trusted".
          if (
            tlsResult.authorized === false &&
            !(certificateIsExpired && tlsResult.authorizationError === "CERT_HAS_EXPIRED")
          ) {
            findings.push({
              file_path: `Domain: ${domainHostname}`,
              vulnerability_name: "TLS Certificate Not Trusted",
              severity: "High",
              code_snippet: `Browsers will not trust this certificate: ${tlsResult.authorizationError === "" ? "unknown reason" : tlsResult.authorizationError}`,
            });
          }

          const identityError = tls.checkServerIdentity(
            domainHostname,
            tlsResult.certificate,
          );
          if (identityError) {
            findings.push({
              file_path: `Domain: ${domainHostname}`,
              vulnerability_name: "TLS Certificate Does Not Match Domain",
              severity: "High",
              code_snippet: `The certificate presented on port 443 is not valid for ${domainHostname}.`,
            });
          }

          if (certificateIsExpired) {
            findings.push({
              file_path: `Domain: ${domainHostname}`,
              vulnerability_name: "TLS Certificate Expired",
              severity: "High",
              code_snippet: `The certificate expired on ${tlsResult.validTo}.`,
            });
          } else if (
            !Number.isNaN(certificateExpiryTime) &&
            certificateExpiryTime - Date.now() <
              WEB_TLS_EXPIRY_WARNING_DAYS * 24 * 60 * 60 * 1000
          ) {
            findings.push({
              file_path: `Domain: ${domainHostname}`,
              vulnerability_name: "TLS Certificate Expires Soon",
              severity: "Medium",
              code_snippet: `The certificate expires on ${tlsResult.validTo} (less than ${WEB_TLS_EXPIRY_WARNING_DAYS} days away).`,
            });
          }
        } catch (tlsErr) {
          if (abortSignal?.aborted) {
            throw new Error("SCAN_ABORTED");
          }
          process.stderr.write(
            `[WEB_TLS_CHECK_ERR] Reading the TLS certificate of ${JSON.stringify(domainHostname)}: ${inspect(tlsErr, { depth: null })}\n`,
          );
        }

        // --- Outdated TLS 1.0 / 1.1 ---
        try {
          const oldProtocolName = await new Promise<string>((resolve, reject) => {
            const oldTlsSocket = tls.connect({
              host: domainHostname,
              port: 443,
              servername: domainHostname,
              rejectUnauthorized: false,
              minVersion: "TLSv1",
              maxVersion: "TLSv1.1",
              ciphers: "DEFAULT@SECLEVEL=0",
            });
            const oldTlsTimer = setTimeout(() => {
              oldTlsSocket.destroy(new Error("Old TLS protocol connection timed out"));
            }, WEB_TLS_TIMEOUT_MS);
            oldTlsSocket.once("secureConnect", () => {
              clearTimeout(oldTlsTimer);
              const negotiatedProtocol = String(oldTlsSocket.getProtocol() ?? "");
              oldTlsSocket.end();
              resolve(negotiatedProtocol);
            });
            oldTlsSocket.once("error", (oldTlsSocketErr) => {
              clearTimeout(oldTlsTimer);
              reject(oldTlsSocketErr);
            });
          });
          if (abortSignal?.aborted) {
            throw new Error("SCAN_ABORTED");
          }
          findings.push({
            file_path: `Domain: ${domainHostname}`,
            vulnerability_name: "Outdated TLS 1.0/1.1 Still Enabled",
            severity: "Medium",
            code_snippet: `The server accepted a ${oldProtocolName === "" ? "TLS 1.0/1.1" : oldProtocolName} connection. These versions are deprecated and have known weaknesses.`,
          });
        } catch (oldTlsErr) {
          if (abortSignal?.aborted) {
            throw new Error("SCAN_ABORTED");
          }
          // A refused handshake is the GOOD result.
          process.stderr.write(
            `[WEB_TLS_OLD_PROTOCOL_REFUSED] ${JSON.stringify(domainHostname)} refused (or did not answer) a TLS 1.0/1.1 handshake: ${inspect(oldTlsErr, { depth: null })}\n`,
          );
        }
      }

      // --- Email spoofing (SPF / DMARC), only when the domain receives mail ---
      if (domainPhaseAllowed) {
        const domainLabels = domainHostname.split(".");
        const domainCandidates: string[] = [];
        for (let labelIndex = 0; labelIndex <= domainLabels.length - 2; labelIndex++) {
          domainCandidates.push(domainLabels.slice(labelIndex).join("."));
        }

        let mailExchangeFound = false;
        for (const domainCandidate of domainCandidates) {
          if (mailExchangeFound) break;
          try {
            const mxRecords = await dns.resolveMx(domainCandidate);
            if (mxRecords.length > 0) {
              mailExchangeFound = true;
            }
          } catch (mxErr: any) {
            if (abortSignal?.aborted) {
              throw new Error("SCAN_ABORTED");
            }
            if (mxErr?.code === "ENODATA" || mxErr?.code === "ENOTFOUND") {
              process.stderr.write(
                `[WEB_DNS_NO_RECORD] No MX record for ${JSON.stringify(domainCandidate)}: ${inspect(mxErr, { depth: null })}\n`,
              );
            } else {
              process.stderr.write(
                `[WEB_DNS_MX_ERR] Looking up MX records for ${JSON.stringify(domainCandidate)}: ${inspect(mxErr, { depth: null })}\n`,
              );
            }
          }
        }

        if (mailExchangeFound) {
          let spfRecordFound = false;
          for (const domainCandidate of domainCandidates) {
            if (spfRecordFound) break;
            try {
              const spfTxtRecords = await dns.resolveTxt(domainCandidate);
              for (const spfTxtRecordParts of spfTxtRecords) {
                const spfTxtRecord = spfTxtRecordParts.join("");
                if (spfTxtRecord.trim().toLowerCase().startsWith("v=spf1")) {
                  spfRecordFound = true;
                }
              }
            } catch (spfErr: any) {
              if (abortSignal?.aborted) {
                throw new Error("SCAN_ABORTED");
              }
              if (spfErr?.code === "ENODATA" || spfErr?.code === "ENOTFOUND") {
                process.stderr.write(
                  `[WEB_DNS_NO_RECORD] No TXT record for ${JSON.stringify(domainCandidate)}: ${inspect(spfErr, { depth: null })}\n`,
                );
              } else {
                process.stderr.write(
                  `[WEB_DNS_SPF_ERR] Looking up TXT records for ${JSON.stringify(domainCandidate)}: ${inspect(spfErr, { depth: null })}\n`,
                );
              }
            }
          }
          if (!spfRecordFound) {
            findings.push({
              file_path: `Domain: ${domainHostname}`,
              vulnerability_name: "Missing SPF Record (Email Can Be Spoofed)",
              severity: "Medium",
              code_snippet: `This domain receives email (it has MX records) but no v=spf1 TXT record was found for ${domainCandidates.join(", ")}.`,
            });
          }

          let dmarcRecordFound = false;
          for (const domainCandidate of domainCandidates) {
            if (dmarcRecordFound) break;
            try {
              const dmarcTxtRecords = await dns.resolveTxt(`_dmarc.${domainCandidate}`);
              for (const dmarcTxtRecordParts of dmarcTxtRecords) {
                const dmarcTxtRecord = dmarcTxtRecordParts.join("");
                if (dmarcTxtRecord.trim().toUpperCase().startsWith("V=DMARC1")) {
                  dmarcRecordFound = true;
                }
              }
            } catch (dmarcErr: any) {
              if (abortSignal?.aborted) {
                throw new Error("SCAN_ABORTED");
              }
              if (dmarcErr?.code === "ENODATA" || dmarcErr?.code === "ENOTFOUND") {
                process.stderr.write(
                  `[WEB_DNS_NO_RECORD] No DMARC record at ${JSON.stringify(`_dmarc.${domainCandidate}`)}: ${inspect(dmarcErr, { depth: null })}\n`,
                );
              } else {
                process.stderr.write(
                  `[WEB_DNS_DMARC_ERR] Looking up the DMARC record at ${JSON.stringify(`_dmarc.${domainCandidate}`)}: ${inspect(dmarcErr, { depth: null })}\n`,
                );
              }
            }
          }
          if (!dmarcRecordFound) {
            findings.push({
              file_path: `Domain: ${domainHostname}`,
              vulnerability_name: "Missing DMARC Record (Email Can Be Spoofed)",
              severity: "Medium",
              code_snippet: `This domain receives email (it has MX records) but no v=DMARC1 record was found at _dmarc of ${domainCandidates.join(", ")}.`,
            });
          }
        }
      }

      // --- Dangling CNAME (subdomain takeover) ---
      if (domainPhaseAllowed) {
        let cnameTarget = "";
        try {
          const cnameRecords = await dns.resolveCname(domainHostname);
          cnameTarget = (cnameRecords[0] ?? "").toLowerCase().replace(/\.$/, "");
        } catch (cnameErr: any) {
          if (abortSignal?.aborted) {
            throw new Error("SCAN_ABORTED");
          }
          if (cnameErr?.code === "ENODATA" || cnameErr?.code === "ENOTFOUND") {
            process.stderr.write(
              `[WEB_DNS_NO_RECORD] No CNAME record for ${JSON.stringify(domainHostname)}: ${inspect(cnameErr, { depth: null })}\n`,
            );
          } else {
            process.stderr.write(
              `[WEB_DNS_CNAME_ERR] Looking up the CNAME record of ${JSON.stringify(domainHostname)}: ${inspect(cnameErr, { depth: null })}\n`,
            );
          }
        }
        if (cnameTarget !== "") {
          try {
            await dns.resolve4(cnameTarget);
          } catch (cnameTargetErr: any) {
            if (abortSignal?.aborted) {
              throw new Error("SCAN_ABORTED");
            }
            process.stderr.write(
              `[WEB_DNS_CNAME_TARGET_ERR] Resolving the CNAME target ${JSON.stringify(cnameTarget)} of ${JSON.stringify(domainHostname)}: ${inspect(cnameTargetErr, { depth: null })}\n`,
            );
            if (cnameTargetErr?.code === "ENOTFOUND") {
              let isTakeoverProvider = false;
              for (const takeoverSuffix of SUBDOMAIN_TAKEOVER_SUFFIXES) {
                if (cnameTarget === takeoverSuffix || cnameTarget.endsWith(`.${takeoverSuffix}`)) {
                  isTakeoverProvider = true;
                }
              }
              if (isTakeoverProvider) {
                findings.push({
                  file_path: `Domain: ${domainHostname}`,
                  vulnerability_name: "Dangling DNS Record (Subdomain Takeover Risk)",
                  severity: "High",
                  code_snippet: `${domainHostname} points (CNAME) to ${cnameTarget}, which no longer exists. Someone else could claim it on that hosting provider and serve content on your domain.`,
                });
              }
            }
          }
        }
      }

    } catch (err: any) {
      if (abortSignal?.aborted) {
        throw new Error("SCAN_ABORTED");
      }
      process.stderr.write(
        `[WEB_SCAN_CRASH] Engine system loop execution failure detail notation: ${inspect(err, { depth: null })}\n`,
      );
      throw new Error(
        err?.message ||
          "Target web application infrastructure failed to process cleanly within parameters.",
      );
    } finally {
      if (abortSignal) {
        abortSignal.removeEventListener("abort", onAbort);
      }
      process.stdout.write(
        `[WEB_SCAN_CLEANUP] Closing Chromium headless instance workspace pool cleanup container.\n`,
      );
      try {
        await browser.close();
      } catch (closeErr) {
        process.stderr.write(
          `[WEB_SCAN_CLOSE_WARN] ${inspect(closeErr, { depth: null })}\n`,
        );
      }
    }

    if (abortSignal?.aborted) {
      throw new Error("SCAN_ABORTED");
    }

    const severityRank: Record<string, number> = {
      Critical: 1,
      High: 2,
      Medium: 3,
      Low: 4,
    };

    const sortedFindings = [...findings].sort(
      (a, b) =>
        (severityRank[a.severity] ?? 5) - (severityRank[b.severity] ?? 5),
    );

    const dedupedFindings: WebScanFinding[] = [];
    const seenFindingKeys = new Set<string>();

    for (const f of sortedFindings) {
      if (dedupedFindings.length >= 75) break;

      const isSiteWideHeader = f.file_path.startsWith("HTTP Headers: ");
      const dedupKey = isSiteWideHeader
        ? `${f.vulnerability_name}|SITE_WIDE_HEADER`
        : `${f.vulnerability_name}|${f.file_path}|${f.code_snippet.substring(0, 40)}`;
      if (seenFindingKeys.has(dedupKey)) continue;
      seenFindingKeys.add(dedupKey);
      dedupedFindings.push(f);
    }

    process.stdout.write(
      `[WEB_SCAN_FINALIZE] Web application path crawler spider scan finished completely. Findings gathered: ${dedupedFindings.length} (deduped from ${findings.length})\n`,
    );
    return dedupedFindings;
  },
};
