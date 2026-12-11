//src/features/ai/core-scanners/gitScanner.service.ts
import { execFile, spawn } from "node:child_process";
import type { ChildProcessByStdio } from "node:child_process";
import type { Readable } from "node:stream";
import { promisify, inspect } from "node:util";
import crypto from "node:crypto";
import fs from "node:fs";
import { promises as fsp } from "node:fs";
import os from "node:os";
import path from "node:path";
import dns from "node:dns/promises";

const execFileAsync = promisify(execFile);

export interface GitScanFinding {
  file_path: string;
  vulnerability_name: string;
  severity: "Low" | "Medium" | "High" | "Critical";
  code_snippet: string;
}

export interface GitScanResult {
  findings: GitScanFinding[];
  context: string;
  warnings: string[];
}

const GIT_SCAN_MAX_WORKSPACE_BYTES = 500 * 1024 * 1024; // 500 MB backstop
// Commits of history cloned, so Gitleaks can find secrets deleted from the latest code.
const GIT_CLONE_DEPTH = "50";
// Semgrep runs more rule packs now, so it gets more time than the other engines.
const GIT_SEMGREP_TIMEOUT_MS = 300000;
const GIT_GITLEAKS_TRIVY_TIMEOUT_MS = 300000;
// Limits for the extra file checks (3.4).
const REPO_CHECK_MAX_WALK_ENTRIES = 20000;
const REPO_CHECK_MAX_FILE_BYTES = 1024 * 1024;
const REPO_CHECK_MAX_FILE_READS = 3000;

export const gitScannerService = {
  async validateNetworkTarget(repoUrl: string): Promise<void> {
    try {
      const parsed = new URL(repoUrl);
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
      if (err.message === "SSRF Protection") {
        throw new Error(
          "Security Violation: Requesting internal or metadata IP addresses is strictly prohibited.",
        );
      }
      process.stderr.write(
        `[GIT_SCAN_DNS_ERROR] Failed verifying host for ${JSON.stringify(repoUrl)}: ${inspect(err, { depth: null })}\n`,
      );
      throw new Error(
        `DNS Resolution Failed: Unable to verify host for repository URL ${repoUrl}`,
      );
    }
  },

  async calculateWorkspaceSizeBytes(dirPath: string): Promise<number> {
    let totalBytes = 0;
    let entries: fs.Dirent[];
    try {
      entries = await fsp.readdir(dirPath, { withFileTypes: true });
    } catch (readdirErr) {
      process.stderr.write(
        `[GIT_SCAN_SIZE_READDIR_ERROR] Failed to read directory while measuring workspace size: ${JSON.stringify(dirPath)}: ${inspect(readdirErr, { depth: null })}\n`,
      );
      throw readdirErr;
    }
    for (const entry of entries) {
      const fullPath = path.join(dirPath, entry.name);
      if (entry.isSymbolicLink()) {
        continue;
      }
      if (entry.isDirectory()) {
        try {
          totalBytes += await this.calculateWorkspaceSizeBytes(fullPath);
        } catch (subdirErr) {
          process.stderr.write(
            `[GIT_SCAN_SIZE_SUBDIR_ERROR] Failed to measure subdirectory size: ${JSON.stringify(fullPath)}: ${inspect(subdirErr, { depth: null })}\n`,
          );
          throw subdirErr;
        }
      } else if (entry.isFile()) {
        try {
          const stat = await fsp.lstat(fullPath);
          if (!stat.isSymbolicLink()) {
            totalBytes += stat.size;
          }
        } catch (statErr: any) {
          process.stderr.write(
            `[GIT_SCAN_SIZE_VERIFY_WARN] Failed to lstat file while measuring workspace size, skipping it: ${fullPath}. Error: ${inspect(statErr, { depth: null })}\n`,
          );
        }
      }
    }
    return totalBytes;
  },

  async runScan(
    repoUrl: string,
    abortSignal?: AbortSignal,
  ): Promise<GitScanResult> {
    const findings: GitScanFinding[] = [];
    let discoveredContext =
      "No ecosystem manifest files (package.json, go.mod, requirements.txt) detected.";
    const timestamp = new Date().toISOString();

    process.stdout.write(
      `[GIT_SCAN_START] [${timestamp}] Initializing deep static analysis for repository: ${JSON.stringify(repoUrl)}\n`,
    );

    if (abortSignal?.aborted) {
      throw new Error("SCAN_ABORTED");
    }

    if (!repoUrl.startsWith("https://")) {
      throw new Error("Security Violation: Only HTTPS git URLs are permitted.");
    }

    try {
      await this.validateNetworkTarget(repoUrl);
    } catch (validateErr) {
      process.stderr.write(
        `[GIT_SCAN_TARGET_REJECTED] Network target validation failed for ${JSON.stringify(repoUrl)}: ${inspect(validateErr, { depth: null })}\n`,
      );
      throw validateErr;
    }

    const scannerWarnings: string[] = [];

    const randomId = crypto.randomUUID();
    const tempDirName = `appsec-git-workspace-${randomId}`;
    const workspacePath = path.join(os.tmpdir(), tempDirName);
    const resolvedWorkspaceRoot = path.resolve(workspacePath);

    const semgrepIgnorePath = path.join(workspacePath, ".semgrepignore");
    const semgrepOutputPath = path.join(
      os.tmpdir(),
      `appsec-semgrep-${randomId}.json`,
    );
    const gitleaksOutputPath = path.join(
      os.tmpdir(),
      `appsec-gitleaks-${randomId}.json`,
    );
    const trivyOutputPath = path.join(
      os.tmpdir(),
      `appsec-trivy-${randomId}.json`,
    );

    try {
      try {
        const githubMatch = repoUrl.match(
          /github\.com[/:]([\w.\-]+)\/([\w.\-]+?)(?:\.git)?(?:[/?#]|$)/i,
        );
        if (githubMatch) {
          const ownerName = githubMatch[1];
          const repoName = githubMatch[2];
          process.stdout.write(
            `[GIT_SCAN_SIZE_CHECK] Querying GitHub API for repository size: ${ownerName}/${repoName}\n`,
          );
          const fetchSignal = abortSignal
            ? AbortSignal.any([abortSignal, AbortSignal.timeout(8000)])
            : AbortSignal.timeout(8000);
          const sizeRes = await fetch(
            `https://api.github.com/repos/${ownerName}/${repoName}`,
            {
              headers: { "User-Agent": "ai-rotten-lab-scanner/1.0" },
              signal: fetchSignal,
            },
          );
          if (sizeRes.ok) {
            const sizeJson: any = await sizeRes.json();
            const sizeKb = Number(sizeJson.size || 0);
            const sizeMb = sizeKb / 1024;
            process.stdout.write(
              `[GIT_SCAN_SIZE_CHECK] Reported repository size: ${sizeMb.toFixed(2)} MB\n`,
            );
            if (sizeKb > 500 * 1024) {
              throw new Error(
                `Repository too large for scan engine: ${sizeMb.toFixed(0)} MB (cap is 500 MB). Try a smaller repo or a sub-path.`,
              );
            }
          } else {
            const rateLimitRemaining = sizeRes.headers.get(
              "x-ratelimit-remaining",
            );
            const rateLimitReset = sizeRes.headers.get("x-ratelimit-reset");
            if (sizeRes.status === 403 && rateLimitRemaining === "0") {
              const resetEpoch = parseInt(rateLimitReset || "0", 10);
              const resetIso = resetEpoch
                ? new Date(resetEpoch * 1000).toISOString()
                : "unknown";
              process.stderr.write(
                `[GITHUB_RATE_LIMITED] Unauthenticated GitHub API exhausted (60/hr cap hit). Resets at ${resetIso}. Size pre-check skipped.\n`,
              );
              scannerWarnings.push(
                `GitHub API rate limit exhausted, so repository size could not be verified before cloning. Resets at ${resetIso}.`,
              );
            } else if (sizeRes.status === 404) {
              process.stderr.write(
                `[GIT_SCAN_SIZE_CHECK] GitHub API 404 — repo not found or is private. Proceeding to clone.\n`,
              );
            } else {
              process.stderr.write(
                `[GIT_SCAN_SIZE_CHECK] GitHub API replied ${sizeRes.status} — proceeding without size guard.\n`,
              );
              scannerWarnings.push(
                `GitHub API replied with status ${sizeRes.status}, so repository size could not be verified before cloning.`,
              );
            }
          }
        }
      } catch (sizeCheckErr: any) {
        if (abortSignal?.aborted) {
          throw new Error("SCAN_ABORTED");
        }
        if (sizeCheckErr.message?.includes("Repository too large")) {
          throw sizeCheckErr;
        }
        process.stderr.write(
          `[GIT_SCAN_SIZE_CHECK] Size pre-check failed softly: ${inspect(sizeCheckErr, { depth: null })}\n`,
        );
        scannerWarnings.push(
          "We could not check the repository size before downloading it, so it will be downloaded without a size check.",
        );
      }

      if (abortSignal?.aborted) {
        throw new Error("SCAN_ABORTED");
      }

      process.stdout.write(
        `[GIT_SCAN_CLONE] [${new Date().toISOString()}] Cloning repository via secure async child process into ephemeral workspace (symlinks disabled)...\n`,
      );

      try {
        await execFileAsync(
          "git",
          [
            "clone",
            "-c",
            "core.symlinks=false",
            "--depth",
            GIT_CLONE_DEPTH,
            repoUrl,
            workspacePath,
          ],
          abortSignal
            ? { timeout: 45000, signal: abortSignal, killSignal: "SIGKILL" }
            : { timeout: 45000, killSignal: "SIGKILL" },
        );
      } catch (cloneErr: any) {
        if (
          abortSignal?.aborted ||
          cloneErr?.code === "ABORT_ERR" ||
          cloneErr?.name === "AbortError"
        ) {
          throw new Error("SCAN_ABORTED");
        }
        process.stderr.write(
          `[GIT_SCAN_CLONE_ERROR] ${inspect(cloneErr, { depth: null })}\n`,
        );
        if (cloneErr?.code === "ENOENT") {
          throw new Error("Server is missing the 'git' binary.");
        }
        if (cloneErr?.killed === true || cloneErr?.signal === "SIGKILL") {
          throw new Error("Repository clone exceeded the 45-second timeout.");
        }
        const stderrText = String(cloneErr?.stderr || "").substring(0, 500);
        if (
          stderrText.includes("Repository not found") ||
          stderrText.includes("not found")
        ) {
          throw new Error(
            "GitHub returned 'Repository not found'. Either the repo doesn't exist or it's private.",
          );
        }
        throw new Error(
          "The repository could not be downloaded. Please check that the link is correct and that the repository is public, then try again.",
        );
      }

      if (abortSignal?.aborted) {
        throw new Error("SCAN_ABORTED");
      }

      process.stdout.write(
        `[GIT_SCAN_SIZE_VERIFY] [${new Date().toISOString()}] Measuring actual cloned workspace size on disk (backstop)...\n`,
      );
      const actualWorkspaceBytes =
        await this.calculateWorkspaceSizeBytes(workspacePath);
      const actualWorkspaceMb = actualWorkspaceBytes / (1024 * 1024);
      process.stdout.write(
        `[GIT_SCAN_SIZE_VERIFY] Actual cloned size on disk: ${actualWorkspaceMb.toFixed(2)} MB\n`,
      );
      if (actualWorkspaceBytes > GIT_SCAN_MAX_WORKSPACE_BYTES) {
        throw new Error(
          `Cloned repository is ${actualWorkspaceMb.toFixed(0)} MB on disk, exceeding the ${(GIT_SCAN_MAX_WORKSPACE_BYTES / (1024 * 1024)).toFixed(0)} MB cap.`,
        );
      }

      process.stdout.write(
        `[GIT_SCAN_CONTEXT] [${new Date().toISOString()}] Sweeping workspace directory for architecture framework manifests...\n`,
      );

      const manifests = [
        { path: "package.json", name: "Node.js" },
        { path: "go.mod", name: "Go language" },
        { path: "pyproject.toml", name: "Python (modern)" },
        { path: "requirements.txt", name: "Python dependencies" },
        { path: "Cargo.toml", name: "Rust" },
        { path: "pom.xml", name: "Java/Maven" },
        { path: "build.gradle", name: "Java/Gradle" },
        { path: "build.gradle.kts", name: "Kotlin/Gradle" },
        { path: "composer.json", name: "PHP" },
        { path: "Gemfile", name: "Ruby" },
      ];

      const collectedManifestSections: string[] = [];

      for (const manifest of manifests) {
        const fullPath = path.resolve(workspacePath, manifest.path);
        if (!fullPath.startsWith(resolvedWorkspaceRoot + path.sep)) {
          process.stderr.write(
            `[CONTEXT_SYMLINK_BLOCKED] Rejected path escaping workspace: ${fullPath}\n`,
          );
          continue;
        }

        try {
          const fileStat = await fsp.lstat(fullPath);
          if (fileStat.isSymbolicLink() || !fileStat.isFile()) {
            process.stderr.write(
              `[CONTEXT_SYMLINK_BLOCKED] Rejected non-regular file or symlink manifest: ${manifest.path}\n`,
            );
            scannerWarnings.push(
              `Skipped ${manifest.path} because it is a symbolic link or non-regular file.`,
            );
            continue;
          }

          const rawManifest = await fsp.readFile(fullPath, "utf8");
          const content = rawManifest.substring(0, 4096);
          collectedManifestSections.push(
            `${manifest.name} (${manifest.path}):\n${content}`,
          );
          process.stdout.write(
            `[GIT_SCAN_CONTEXT_FOUND] Captured ${manifest.path} metadata successfully.\n`,
          );
        } catch (e: any) {
          if (e?.code !== "ENOENT") {
            process.stderr.write(
              `[CONTEXT_ERR] Failed reading ${manifest.path}: ${inspect(e, { depth: null })}\n`,
            );
          }
        }
      }

      if (collectedManifestSections.length > 0) {
        discoveredContext = collectedManifestSections
          .join("\n\n---\n\n")
          .substring(0, 12288);
      }

      if (abortSignal?.aborted) {
        throw new Error("SCAN_ABORTED");
      }

      process.stdout.write(
        `[GIT_SCAN_IGNORE_CONFIG] Generating strict dynamic .semgrepignore file...\n`,
      );

      const ignoreContent = `
# 1. CRITICAL: Force Semgrep to respect the project's .gitignore
:include .gitignore

# 2. Package Managers & Environments
node_modules/
bower_components/
pnpm-lock.yaml
package-lock.json
yarn.lock
.env
.env.*
venv/
.venv/
python-packages/

# 3. Heavy Build, Framework & Cloud Bundles
.next/
.nuxt/
dist/
build/
out/
.cache/
.terraform/
.serverless/
.docusaurus/

# 4. Git, System, & IDE Noise
.git/
.svn/
.hg/
.vscode/
.idea/
.DS_Store
Thumbs.db

# 5. Compiled, Minified, Data, & Asset Files
*.min.js
*.map
*.bundle.js
*.jpg
*.jpeg
*.png
*.gif
*.svg
*.ico
*.pdf
*.zip
*.tar.gz
*.sqlite
*.db
`;
      fs.writeFileSync(semgrepIgnorePath, ignoreContent);

      process.stdout.write(
        `[GIT_SCAN_EXECUTE] [${new Date().toISOString()}] Invoking Parallel Scanner Engines (Semgrep, Gitleaks, Trivy)...\n`,
      );

      const execOptions = abortSignal
        ? {
            timeout: GIT_GITLEAKS_TRIVY_TIMEOUT_MS,
            maxBuffer: 4 * 1024 * 1024,
            signal: abortSignal,
            killSignal: "SIGKILL" as const,
          }
        : {
            timeout: GIT_GITLEAKS_TRIVY_TIMEOUT_MS,
            maxBuffer: 4 * 1024 * 1024,
            killSignal: "SIGKILL" as const,
          };

      const semgrepPromise = new Promise<void>((resolve, reject) => {
        if (abortSignal?.aborted) {
          reject(new Error("SCAN_ABORTED"));
          return;
        }

        let child: ChildProcessByStdio<null, Readable, Readable>;
        try {
          child = spawn(
            "semgrep",
            [
              "scan",
              "--json",
              "--quiet",
              "--config=p/owasp-top-ten",
              "--config=p/security-audit",
              "--config=p/javascript",
              "--config=p/typescript",
              "--config=p/nodejs",
              "--config=p/react",
              "--config=p/jwt",
              "--config=p/xss",
              "--config=p/sql-injection",
              "--config=p/command-injection",
              "--output",
              semgrepOutputPath,
              workspacePath,
            ],
            {
              detached: true,
              stdio: ["ignore", "pipe", "pipe"],
            },
          );
        } catch (spawnErr) {
          process.stderr.write(
            `[SEMGREP_SPAWN_ERROR] Failed to start the Semgrep process: ${inspect(spawnErr, { depth: null })}\n`,
          );
          reject(spawnErr);
          return;
        }

        let stderrExcerpt = "";
        let settled = false;

        const killProcessGroup = () => {
          if (child.pid !== undefined) {
            try {
              process.kill(-child.pid, "SIGKILL");
              return;
            } catch (pgErr: any) {
              if (pgErr?.code !== "ESRCH") {
                process.stderr.write(
                  `[SEMGREP_PGKILL_WARN] ${inspect(pgErr, { depth: null })}\n`,
                );
              }
            }
          }
          try {
            child.kill("SIGKILL");
          } catch (killErr) {
            process.stderr.write(
              `[SEMGREP_KILL_WARN] Failed to send SIGKILL to the Semgrep process: ${inspect(killErr, { depth: null })}\n`,
            );
          }
        };

        const cleanup = () => {
          clearTimeout(timeoutId);
          if (abortSignal) {
            abortSignal.removeEventListener("abort", onAbort);
          }
        };

        const onAbort = () => {
          if (settled) return;
          settled = true;
          cleanup();
          killProcessGroup();
          reject(new Error("SCAN_ABORTED"));
        };

        const timeoutId = setTimeout(() => {
          if (settled) return;
          settled = true;
          cleanup();
          killProcessGroup();
          reject(
            new Error(
              `Semgrep exceeded the ${GIT_SEMGREP_TIMEOUT_MS / 1000}-second timeout.`,
            ),
          );
        }, GIT_SEMGREP_TIMEOUT_MS);

        if (abortSignal) {
          abortSignal.addEventListener("abort", onAbort, { once: true });
        }

        child.stdout.resume();
        child.stderr.on("data", (chunk: Buffer | string) => {
          if (stderrExcerpt.length < 4096) {
            stderrExcerpt += chunk.toString();
          }
        });

        child.on("error", (spawnErr) => {
          if (settled) return;
          settled = true;
          cleanup();
          reject(spawnErr);
        });

        child.on("close", (code, signal) => {
          if (settled) return;
          settled = true;
          cleanup();
          if (code === 0) {
            resolve();
          } else {
            reject(
              new Error(
                `Semgrep exited with code=${code} signal=${signal}: ${stderrExcerpt.trim()}`,
              ),
            );
          }
        });
      });

      const scannerNames = ["semgrep", "gitleaks", "trivy"] as const;
      const scanPromises = [
        semgrepPromise,
        execFileAsync(
          "gitleaks",
          [
            "detect",
            "--source",
            workspacePath,
            "--report-path",
            gitleaksOutputPath,
            "--redact",
            "--exit-code",
            "0",
            "--report-format",
            "json",
          ],
          execOptions,
        ),
        execFileAsync(
          "trivy",
          [
            "fs",
            workspacePath,
            "--format",
            "json",
            "--output",
            trivyOutputPath,
            "--scanners",
            "vuln,misconfig",
          ],
          execOptions,
        ),
      ];

      const settledResults = await Promise.allSettled(scanPromises);
      for (let i = 0; i < settledResults.length; i++) {
        const result = settledResults[i];
        const scannerName = scannerNames[i] ?? "unknown";
        if (result && result.status === "rejected") {
          process.stderr.write(
            `[GIT_SCAN_ENGINE_ERROR] ${scannerName} rejected: ${inspect(result.reason, { depth: null })}\n`,
          );
        }
      }

      if (abortSignal?.aborted) {
        throw new Error("SCAN_ABORTED");
      }

      process.stdout.write(
        `[GIT_SCAN_PROCESSING] Parsing localized scanner JSON spools...\n`,
      );

      if (fs.existsSync(semgrepOutputPath)) {
        try {
          const semgrepRaw = await fsp.readFile(semgrepOutputPath, "utf8");
          if (semgrepRaw.trim().length > 0) {
            const semgrepResults = JSON.parse(semgrepRaw).results || [];
            process.stdout.write(
              `[SEMGREP_PARSER] Extracted ${semgrepResults.length} findings.\n`,
            );

            for (const targetFinding of semgrepResults) {
              const rawFilePath = targetFinding.path || "unknown_file";
              const relativePath = rawFilePath.replace(workspacePath + "/", "");
              const ruleIdName =
                targetFinding.check_id || "Generic Ast Violation Rule";
              const targetExtra = targetFinding.extra || {};

              let translatedSeverity: "Low" | "Medium" | "High" | "Critical" =
                "Medium";
              const rawSeverityString = String(
                targetExtra.severity || "",
              ).toUpperCase();

              if (rawSeverityString === "ERROR") translatedSeverity = "High";
              else if (rawSeverityString === "WARNING")
                translatedSeverity = "Medium";
              else if (rawSeverityString === "INFO") translatedSeverity = "Low";

              let expandedSnippet = `Details: ${targetExtra.message || "No description"}\n\nCode context:\n${targetExtra.lines || ""}`;
              try {
                const absoluteTargetFilePath = path.resolve(
                  workspacePath,
                  relativePath,
                );
                if (
                  absoluteTargetFilePath.startsWith(
                    resolvedWorkspaceRoot + path.sep,
                  )
                ) {
                  const targetStat = await fsp.lstat(absoluteTargetFilePath);
                  if (!targetStat.isSymbolicLink() && targetStat.isFile()) {
                    const rawFileContents = await fsp.readFile(
                      absoluteTargetFilePath,
                      "utf8",
                    );
                    const fileLines = rawFileContents.split("\n");

                    const targetLineNumber = targetFinding.start?.line || 1;

                    const startIndex = Math.max(0, targetLineNumber - 26);
                    const endIndex = Math.min(
                      fileLines.length,
                      targetLineNumber + 25,
                    );
                    const contextLines = fileLines.slice(startIndex, endIndex);

                    expandedSnippet = `Details: ${targetExtra.message || "No description"}\n\nExpanded Context Window (approx 50 lines):\n${contextLines.join("\n")}`;
                  } else {
                    process.stderr.write(
                      `[SEMGREP_SYMLINK_BLOCKED] Refused reading symlink or non-regular file for context: ${relativePath}\n`,
                    );
                  }
                }
              } catch (readErr: any) {
                if (readErr?.code !== "ENOENT") {
                  process.stderr.write(
                    `[SEMGREP_CONTEXT_ERROR] Failed to read disk for 50-line expansion on file ${relativePath}: ${inspect(readErr, { depth: null })}\n`,
                  );
                }
              }

              findings.push({
                file_path: relativePath,
                vulnerability_name: `Code Flaw: ${ruleIdName}`,
                severity: translatedSeverity,
                code_snippet: expandedSnippet,
              });
            }
          }
        } catch (e: any) {
          process.stderr.write(
            `[SEMGREP_PARSE_ERROR] Failed to parse Semgrep JSON: ${inspect(e, { depth: null })}\n`,
          );
          scannerWarnings.push(
            "Semgrep ran, but we could not read its output. Static analysis results may be incomplete for this scan.",
          );
        }
      } else {
        process.stderr.write(
          `[SEMGREP_MISSING] Semgrep produced no output file. It may have crashed or the binary is not installed.\n`,
        );
        scannerWarnings.push(
          "Semgrep did not produce any output. It may have crashed or be missing from this server — static analysis coverage for OWASP Top Ten / security-audit rules is incomplete for this scan.",
        );
      }

      if (fs.existsSync(gitleaksOutputPath)) {
        try {
          const gitleaksRaw = await fsp.readFile(gitleaksOutputPath, "utf8");
          if (gitleaksRaw.trim().length > 0) {
            const gitleaksResults = JSON.parse(gitleaksRaw) || [];
            process.stdout.write(
              `[GITLEAKS_PARSER] Extracted ${gitleaksResults.length} findings.\n`,
            );

            // Gitleaks lists the newest commit first: keep only the first result for
            // each rule + file pair and drop the older repeats from history.
            const seenGitleaksRuleFileKeys = new Set<string>();
            for (const leak of gitleaksResults) {
              const relativePath = (leak.File || "unknown_file").replace(
                workspacePath + "/",
                "",
              );
              const gitleaksRuleFileKey = `${leak.RuleID || "Unknown"}|${relativePath}`;
              if (seenGitleaksRuleFileKeys.has(gitleaksRuleFileKey)) {
                continue;
              }
              seenGitleaksRuleFileKeys.add(gitleaksRuleFileKey);

              const startLine = Number(leak.StartLine || 0);
              const endLine = Number(leak.EndLine || startLine);
              const isMultiLine = startLine > 0 && endLine > startLine;

              let redactedMatch = "[REDACTED]";
              if (
                !isMultiLine &&
                typeof leak.Match === "string" &&
                leak.Match.trim() !== ""
              ) {
                redactedMatch =
                  typeof leak.Secret === "string" &&
                  leak.Secret.length > 0 &&
                  leak.Secret !== "REDACTED"
                    ? leak.Match.replaceAll(leak.Secret, "[REDACTED]")
                    : leak.Match;
              }

              const lineRangeLabel = isMultiLine
                ? `${startLine}-${endLine} (multi-line secret redacted)`
                : `${startLine || "Unknown"}`;

              let expandedSnippet = `Rule ID: ${leak.RuleID || "Unknown"}\nFile: ${relativePath}\nLocated on Line: ${lineRangeLabel}\nRedacted Match: ${redactedMatch}`;
              if (typeof leak.Commit === "string" && leak.Commit !== "") {
                const shortCommitId = leak.Commit.substring(0, 8);
                expandedSnippet += `\nFound in commit ${shortCommitId}. It may have been deleted from the latest code but is still in git history: treat it as leaked and rotate it.`;
              }

              const leakRuleIdLower = String(leak.RuleID || "").toLowerCase();
              const leakDescriptionLower = String(
                leak.Description || "",
              ).toLowerCase();

              let leakSeverity: "Low" | "Medium" | "High" | "Critical" = "High";

              if (
                leakRuleIdLower.includes("aws") ||
                leakRuleIdLower.includes("private-key") ||
                leakRuleIdLower.includes("rsa") ||
                leakRuleIdLower.includes("database") ||
                leakRuleIdLower.includes("postgres") ||
                leakRuleIdLower.includes("mysql") ||
                leakRuleIdLower.includes("mongodb") ||
                leakDescriptionLower.includes("private key") ||
                leakDescriptionLower.includes("database")
              ) {
                leakSeverity = "Critical";
              } else if (
                leakRuleIdLower.includes("generic") ||
                leakRuleIdLower.includes("high-entropy") ||
                leakDescriptionLower.includes("generic")
              ) {
                leakSeverity = "Medium";
              }

              findings.push({
                file_path: relativePath,
                vulnerability_name: `Exposed Secret: ${leak.Description || "Hardcoded Key"}`,
                severity: leakSeverity,
                code_snippet: expandedSnippet,
              });
            }
          }
        } catch (e: any) {
          process.stderr.write(
            `[GITLEAKS_PARSE_ERROR] Failed to parse Gitleaks JSON: ${inspect(e, { depth: null })}\n`,
          );
          scannerWarnings.push(
            "Gitleaks ran, but we could not read its output. Secret-scanning results may be incomplete for this scan.",
          );
        }
      } else {
        process.stderr.write(
          `[GITLEAKS_MISSING] Gitleaks produced no output file. It may have crashed or the binary is not installed.\n`,
        );
        scannerWarnings.push(
          "Gitleaks did not produce any output. It may have crashed or be missing from this server — secret-scanning coverage is incomplete for this scan.",
        );
      }

      if (fs.existsSync(trivyOutputPath)) {
        try {
          const trivyRaw = await fsp.readFile(trivyOutputPath, "utf8");
          if (trivyRaw.trim().length > 0) {
            const trivyData = JSON.parse(trivyRaw);
            const trivyResults = trivyData.Results || [];
            let trivyCount = 0;

            for (const res of trivyResults) {
              const relativePath = (res.Target || "package_manifest").replace(
                workspacePath + "/",
                "",
              );
              for (const vuln of res.Vulnerabilities || []) {
                trivyCount++;
                let mappedSev: "Low" | "Medium" | "High" | "Critical" =
                  "Medium";
                const tSev = String(vuln.Severity || "").toUpperCase();

                if (tSev === "CRITICAL") mappedSev = "Critical";
                else if (tSev === "HIGH") mappedSev = "High";
                else if (tSev === "LOW" || tSev === "UNKNOWN")
                  mappedSev = "Low";

                let expandedSnippet = `Package: ${vuln.PkgName}\nInstalled Version: ${vuln.InstalledVersion}\nFixed in: ${vuln.FixedVersion || "No fix available"}\nDescription: ${vuln.Title || vuln.Description || "N/A"}`;
                try {
                  const absoluteTargetFilePath = path.resolve(
                    workspacePath,
                    relativePath,
                  );
                  if (
                    absoluteTargetFilePath.startsWith(
                      resolvedWorkspaceRoot + path.sep,
                    )
                  ) {
                    const targetStat = await fsp.lstat(absoluteTargetFilePath);
                    if (!targetStat.isSymbolicLink() && targetStat.isFile()) {
                      const rawFileContents = await fsp.readFile(
                        absoluteTargetFilePath,
                        "utf8",
                      );
                      const fileLines = rawFileContents.split("\n");

                      const contextLines = fileLines.slice(0, 50);
                      expandedSnippet += `\n\nManifest Context Window (First 50 lines):\n${contextLines.join("\n")}`;
                    } else {
                      process.stderr.write(
                        `[TRIVY_SYMLINK_BLOCKED] Refused reading symlink or non-regular file for manifest context: ${relativePath}\n`,
                      );
                    }
                  }
                } catch (readErr: any) {
                  if (readErr?.code !== "ENOENT") {
                    process.stderr.write(
                      `[TRIVY_CONTEXT_ERROR] Failed to read disk for manifest expansion on file ${relativePath}: ${inspect(readErr, { depth: null })}\n`,
                    );
                  }
                }

                findings.push({
                  file_path: relativePath,
                  vulnerability_name: `Vulnerable Dependency: ${vuln.PkgName} (${vuln.VulnerabilityID})`,
                  severity: mappedSev,
                  code_snippet: expandedSnippet,
                });
              }

              for (const misconfig of res.Misconfigurations || []) {
                if (String(misconfig.Status || "").toUpperCase() === "PASS") {
                  continue;
                }
                trivyCount++;
                let mappedMisconfigSev: "Low" | "Medium" | "High" | "Critical" =
                  "Medium";
                const mSev = String(misconfig.Severity || "").toUpperCase();

                if (mSev === "CRITICAL") mappedMisconfigSev = "Critical";
                else if (mSev === "HIGH") mappedMisconfigSev = "High";
                else if (mSev === "LOW" || mSev === "UNKNOWN")
                  mappedMisconfigSev = "Low";

                const misconfigStartLine = misconfig.CauseMetadata?.StartLine;
                const misconfigSnippet = `Check: ${misconfig.ID || "Unknown"}${misconfigStartLine ? ` (line ${misconfigStartLine})` : ""}\n${misconfig.Message || misconfig.Description || "No details provided."}\nResolution: ${misconfig.Resolution || "No resolution provided."}`;

                findings.push({
                  file_path: relativePath,
                  vulnerability_name: `Misconfiguration: ${misconfig.Title || misconfig.ID || "Unknown check"}`,
                  severity: mappedMisconfigSev,
                  code_snippet: misconfigSnippet,
                });
              }
            }
            process.stdout.write(
              `[TRIVY_PARSER] Extracted ${trivyCount} findings.\n`,
            );
          }
        } catch (e: any) {
          process.stderr.write(
            `[TRIVY_PARSE_ERROR] Failed to parse Trivy JSON: ${inspect(e, { depth: null })}\n`,
          );
          scannerWarnings.push(
            "Trivy ran, but we could not read its output. Dependency vulnerability results may be incomplete for this scan.",
          );
        }
      } else {
        process.stderr.write(
          `[TRIVY_MISSING] Trivy produced no output file. It may have crashed or the binary is not installed.\n`,
        );
        scannerWarnings.push(
          "Trivy did not produce any output. It may have crashed or be missing from this server — dependency vulnerability coverage is incomplete for this scan.",
        );
      }

      // =====================================================================
      // EXTRA FILE CHECKS (3.4). None of these may fail the scan: each check
      // logs the whole error and moves on. Secret file CONTENT is never shown.
      // =====================================================================
      if (abortSignal?.aborted) {
        throw new Error("SCAN_ABORTED");
      }
      process.stdout.write(
        `[REPO_CHECK_START] [${new Date().toISOString()}] Running repository file checks (committed secrets, database rules, Docker, CI and package.json).\n`,
      );

      const repoFiles: Array<{ relativePath: string; absolutePath: string; baseName: string }> = [];
      const repoFilePathSet = new Set<string>();
      let repoFileReadCount = 0;

      try {
        const walkedEntries = await fsp.readdir(workspacePath, {
          recursive: true,
          withFileTypes: true,
        });
        let walkedEntryCount = 0;
        for (const walkedEntry of walkedEntries) {
          walkedEntryCount++;
          if (walkedEntryCount > REPO_CHECK_MAX_WALK_ENTRIES) {
            process.stdout.write(
              `[REPO_CHECK_WALK_LIMIT] Stopped walking the repository after ${REPO_CHECK_MAX_WALK_ENTRIES} entries.\n`,
            );
            break;
          }
          if (!walkedEntry.isFile()) continue;
          const walkedAbsolutePath = path.join(walkedEntry.parentPath, walkedEntry.name);
          const walkedRelativePath = path
            .relative(workspacePath, walkedAbsolutePath)
            .split(path.sep)
            .join("/");
          const walkedPathWithSlashes = `/${walkedRelativePath}`;
          if (
            walkedPathWithSlashes.includes("/node_modules/") ||
            walkedPathWithSlashes.includes("/.git/")
          ) {
            continue;
          }
          repoFiles.push({
            relativePath: walkedRelativePath,
            absolutePath: walkedAbsolutePath,
            baseName: walkedEntry.name,
          });
          repoFilePathSet.add(walkedRelativePath);
        }
      } catch (walkErr) {
        if (abortSignal?.aborted) {
          throw new Error("SCAN_ABORTED");
        }
        process.stderr.write(
          `[REPO_CHECK_WALK] Walking the cloned repository for file checks failed: ${inspect(walkErr, { depth: null })}\n`,
        );
      }

      // --- a) Sensitive files committed ---
      try {
        for (const repoFile of repoFiles) {
          if (abortSignal?.aborted) {
            throw new Error("SCAN_ABORTED");
          }
          const baseNameLower = repoFile.baseName.toLowerCase();
          let sensitiveFindingName = "";
          let sensitiveFindingSeverity: "Low" | "Medium" | "High" | "Critical" = "High";

          const isEnvFile =
            (baseNameLower === ".env" || baseNameLower.startsWith(".env.")) &&
            !baseNameLower.endsWith(".example") &&
            !baseNameLower.endsWith(".sample") &&
            !baseNameLower.endsWith(".template") &&
            !baseNameLower.endsWith(".dist");
          const isPrivateKeyFile =
            baseNameLower.endsWith(".pem") ||
            baseNameLower.endsWith(".key") ||
            baseNameLower === "id_rsa" ||
            baseNameLower === "id_ed25519" ||
            baseNameLower.endsWith(".p12") ||
            baseNameLower.endsWith(".pfx") ||
            baseNameLower.endsWith(".jks") ||
            baseNameLower.endsWith(".keystore");
          const isServiceAccountFile =
            (baseNameLower.includes("firebase-adminsdk") && baseNameLower.endsWith(".json")) ||
            (baseNameLower.startsWith("serviceaccount") && baseNameLower.endsWith(".json")) ||
            baseNameLower === "credentials.json";
          const isOtherSensitiveFile =
            baseNameLower === ".htpasswd" ||
            baseNameLower === "terraform.tfstate" ||
            baseNameLower === "terraform.tfstate.backup" ||
            baseNameLower.endsWith(".sqlite") ||
            baseNameLower.endsWith(".db");

          if (isEnvFile) {
            sensitiveFindingName = "Environment File Committed to Repository";
            sensitiveFindingSeverity = "High";
          } else if (isPrivateKeyFile) {
            sensitiveFindingName = "Private Key File Committed to Repository";
            sensitiveFindingSeverity = "Critical";
          } else if (isServiceAccountFile) {
            sensitiveFindingName = "Service Account Credentials Committed";
            sensitiveFindingSeverity = "Critical";
          } else if (isOtherSensitiveFile) {
            sensitiveFindingName = "Sensitive File Committed to Repository";
            sensitiveFindingSeverity = "High";
          }

          if (sensitiveFindingName !== "") {
            let sensitiveFileSize = -1;
            try {
              const sensitiveFileStat = await fsp.stat(repoFile.absolutePath);
              sensitiveFileSize = sensitiveFileStat.size;
            } catch (sensitiveStatErr) {
              process.stderr.write(
                `[REPO_CHECK_SENSITIVE_FILES] Reading the size of ${JSON.stringify(repoFile.relativePath)} failed: ${inspect(sensitiveStatErr, { depth: null })}\n`,
              );
            }
            findings.push({
              file_path: repoFile.relativePath,
              vulnerability_name: sensitiveFindingName,
              severity: sensitiveFindingSeverity,
              code_snippet: `${repoFile.relativePath} (${sensitiveFileSize >= 0 ? `${sensitiveFileSize} bytes` : "size unknown"}). The file content is not shown.`,
            });
          }

          if (baseNameLower === ".npmrc") {
            if (repoFileReadCount >= REPO_CHECK_MAX_FILE_READS) continue;
            let npmrcText = "";
            try {
              const npmrcStat = await fsp.stat(repoFile.absolutePath);
              if (npmrcStat.size > REPO_CHECK_MAX_FILE_BYTES) continue;
              repoFileReadCount++;
              npmrcText = await fsp.readFile(repoFile.absolutePath, "utf8");
            } catch (npmrcReadErr) {
              process.stderr.write(
                `[REPO_CHECK_SENSITIVE_FILES] Reading ${JSON.stringify(repoFile.relativePath)} failed: ${inspect(npmrcReadErr, { depth: null })}\n`,
              );
              continue;
            }
            if (npmrcText.includes("_authToken")) {
              findings.push({
                file_path: repoFile.relativePath,
                vulnerability_name: "npm Token Committed",
                severity: "Critical",
                code_snippet: `${repoFile.relativePath} contains an _authToken entry. The token value is not shown.`,
              });
            }
          }
        }
      } catch (sensitiveFilesErr) {
        if (abortSignal?.aborted) {
          throw new Error("SCAN_ABORTED");
        }
        process.stderr.write(
          `[REPO_CHECK_SENSITIVE_FILES] Checking for committed sensitive files failed: ${inspect(sensitiveFilesErr, { depth: null })}\n`,
        );
      }

      // --- b) .gitignore protects .env files ---
      try {
        if (abortSignal?.aborted) {
          throw new Error("SCAN_ABORTED");
        }
        if (!repoFilePathSet.has(".gitignore")) {
          findings.push({
            file_path: ".gitignore",
            vulnerability_name: ".gitignore Does Not Protect .env Files",
            severity: "Medium",
            code_snippet:
              "The repository has no .gitignore at its root, so .env files can be committed by accident.",
          });
        } else if (repoFileReadCount < REPO_CHECK_MAX_FILE_READS) {
          const gitignoreAbsolutePath = path.join(workspacePath, ".gitignore");
          const gitignoreStat = await fsp.stat(gitignoreAbsolutePath);
          if (gitignoreStat.size <= REPO_CHECK_MAX_FILE_BYTES) {
            repoFileReadCount++;
            const gitignoreText = await fsp.readFile(gitignoreAbsolutePath, "utf8");
            const gitignoreLines = gitignoreText.split(/\r?\n/);
            let protectsEnvFiles = false;
            for (const gitignoreLine of gitignoreLines) {
              if (/^(?:\/|\*\*\/)?\.env/.test(gitignoreLine.trim())) {
                protectsEnvFiles = true;
              }
            }
            if (!protectsEnvFiles) {
              findings.push({
                file_path: ".gitignore",
                vulnerability_name: ".gitignore Does Not Protect .env Files",
                severity: "Medium",
                code_snippet:
                  "No line in .gitignore starts with .env, so .env files can be committed by accident.",
              });
            }
          }
        }
      } catch (gitignoreErr) {
        if (abortSignal?.aborted) {
          throw new Error("SCAN_ABORTED");
        }
        process.stderr.write(
          `[REPO_CHECK_GITIGNORE] Checking .gitignore failed: ${inspect(gitignoreErr, { depth: null })}\n`,
        );
      }

      // --- c) Secrets in public (browser) env variables ---
      try {
        for (const repoFile of repoFiles) {
          if (abortSignal?.aborted) {
            throw new Error("SCAN_ABORTED");
          }
          const baseNameLower = repoFile.baseName.toLowerCase();
          const isEnvLikeFile = baseNameLower.startsWith(".env");
          const isCodeFile =
            baseNameLower.endsWith(".ts") ||
            baseNameLower.endsWith(".tsx") ||
            baseNameLower.endsWith(".js") ||
            baseNameLower.endsWith(".jsx");
          if (!isEnvLikeFile && !isCodeFile) continue;
          if (repoFileReadCount >= REPO_CHECK_MAX_FILE_READS) break;

          let publicEnvFileText = "";
          try {
            const publicEnvFileStat = await fsp.stat(repoFile.absolutePath);
            if (publicEnvFileStat.size > REPO_CHECK_MAX_FILE_BYTES) continue;
            repoFileReadCount++;
            publicEnvFileText = await fsp.readFile(repoFile.absolutePath, "utf8");
          } catch (publicEnvReadErr) {
            process.stderr.write(
              `[REPO_CHECK_PUBLIC_ENV] Reading ${JSON.stringify(repoFile.relativePath)} failed: ${inspect(publicEnvReadErr, { depth: null })}\n`,
            );
            continue;
          }

          const exposedVariableNames = new Set<string>();
          for (const publicEnvMatch of publicEnvFileText.matchAll(
            /(NEXT_PUBLIC_|VITE_|REACT_APP_|EXPO_PUBLIC_|NUXT_PUBLIC_)[A-Z0-9_]*(SECRET|PRIVATE|SERVICE_ROLE|PASSWORD|ADMIN)[A-Z0-9_]*/g,
          )) {
            if (exposedVariableNames.size >= 10) break;
            exposedVariableNames.add(publicEnvMatch[0]);
          }
          if (exposedVariableNames.size > 0) {
            findings.push({
              file_path: repoFile.relativePath,
              vulnerability_name: "Secret Exposed to Browser via Public Env Variable",
              severity: "High",
              code_snippet: `Public (browser-visible) variable name(s): ${Array.from(exposedVariableNames).join(", ")}. Values are not shown.`,
            });
          }
        }
      } catch (publicEnvErr) {
        if (abortSignal?.aborted) {
          throw new Error("SCAN_ABORTED");
        }
        process.stderr.write(
          `[REPO_CHECK_PUBLIC_ENV] Checking public env variables failed: ${inspect(publicEnvErr, { depth: null })}\n`,
        );
      }

      // --- d) Supabase row-level security in SQL files ---
      try {
        const createdTables: Array<{ tableName: string; relativePath: string }> = [];
        const protectedTableNames = new Set<string>();
        let looksLikeSupabaseRepo = false;

        for (const repoFile of repoFiles) {
          const relativePathWithSlashes = `/${repoFile.relativePath}`;
          if (relativePathWithSlashes.includes("/supabase/")) {
            looksLikeSupabaseRepo = true;
          }
        }

        for (const repoFile of repoFiles) {
          if (abortSignal?.aborted) {
            throw new Error("SCAN_ABORTED");
          }
          if (!repoFile.baseName.toLowerCase().endsWith(".sql")) continue;
          if (repoFileReadCount >= REPO_CHECK_MAX_FILE_READS) break;

          let sqlFileText = "";
          try {
            const sqlFileStat = await fsp.stat(repoFile.absolutePath);
            if (sqlFileStat.size > REPO_CHECK_MAX_FILE_BYTES) continue;
            repoFileReadCount++;
            sqlFileText = await fsp.readFile(repoFile.absolutePath, "utf8");
          } catch (sqlReadErr) {
            process.stderr.write(
              `[REPO_CHECK_SUPABASE_RLS] Reading ${JSON.stringify(repoFile.relativePath)} failed: ${inspect(sqlReadErr, { depth: null })}\n`,
            );
            continue;
          }

          if (/auth\.uid|auth\.users|supabase/i.test(sqlFileText)) {
            looksLikeSupabaseRepo = true;
          }

          for (const createTableMatch of sqlFileText.matchAll(
            /create\s+table\s+(?:if\s+not\s+exists\s+)?(?:"?public"?\.)?"?([A-Za-z_][A-Za-z0-9_]*)"?/gi,
          )) {
            createdTables.push({
              tableName: (createTableMatch[1] ?? "").toLowerCase(),
              relativePath: repoFile.relativePath,
            });
          }

          for (const enableRlsMatch of sqlFileText.matchAll(
            /alter\s+table\s+(?:only\s+)?(?:"?public"?\.)?"?([A-Za-z_][A-Za-z0-9_]*)"?\s+enable\s+row\s+level\s+security/gi,
          )) {
            protectedTableNames.add((enableRlsMatch[1] ?? "").toLowerCase());
          }

          for (const openPolicyMatch of sqlFileText.matchAll(
            /create\s+policy[^;]*(using|with\s+check)\s*\(\s*true\s*\)/gi,
          )) {
            findings.push({
              file_path: repoFile.relativePath,
              vulnerability_name: "Row-Level Security Policy Allows Everyone",
              severity: "High",
              code_snippet: openPolicyMatch[0].replace(/\s+/g, " ").substring(0, 200),
            });
          }
        }

        if (looksLikeSupabaseRepo) {
          const reportedUnprotectedTables = new Set<string>();
          for (const createdTable of createdTables) {
            if (protectedTableNames.has(createdTable.tableName)) continue;
            if (reportedUnprotectedTables.has(createdTable.tableName)) continue;
            reportedUnprotectedTables.add(createdTable.tableName);
            findings.push({
              file_path: createdTable.relativePath,
              vulnerability_name: "Table Created Without Row-Level Security",
              severity: "High",
              code_snippet: `Table "${createdTable.tableName}" is created in ${createdTable.relativePath}, but no SQL file enables row level security on it.`,
            });
          }
        }
      } catch (supabaseRlsErr) {
        if (abortSignal?.aborted) {
          throw new Error("SCAN_ABORTED");
        }
        process.stderr.write(
          `[REPO_CHECK_SUPABASE_RLS] Checking Supabase row-level security failed: ${inspect(supabaseRlsErr, { depth: null })}\n`,
        );
      }

      // --- e) Firebase security rules ---
      try {
        for (const repoFile of repoFiles) {
          if (abortSignal?.aborted) {
            throw new Error("SCAN_ABORTED");
          }
          const baseNameLower = repoFile.baseName.toLowerCase();
          if (
            baseNameLower !== "firestore.rules" &&
            baseNameLower !== "storage.rules" &&
            baseNameLower !== "database.rules.json"
          ) {
            continue;
          }
          if (repoFileReadCount >= REPO_CHECK_MAX_FILE_READS) break;

          let firebaseRulesText = "";
          try {
            const firebaseRulesStat = await fsp.stat(repoFile.absolutePath);
            if (firebaseRulesStat.size > REPO_CHECK_MAX_FILE_BYTES) continue;
            repoFileReadCount++;
            firebaseRulesText = await fsp.readFile(repoFile.absolutePath, "utf8");
          } catch (firebaseRulesReadErr) {
            process.stderr.write(
              `[REPO_CHECK_FIREBASE_RULES] Reading ${JSON.stringify(repoFile.relativePath)} failed: ${inspect(firebaseRulesReadErr, { depth: null })}\n`,
            );
            continue;
          }

          const openAllowMatch =
            /allow\s+(?:read|write|read\s*,\s*write)\s*:\s*if\s+true/i.exec(firebaseRulesText);
          const openJsonRuleMatch = /"\.(?:read|write)"\s*:\s*(?:true|"true")/.exec(
            firebaseRulesText,
          );
          const openRuleMatch = openAllowMatch ?? openJsonRuleMatch;
          if (openRuleMatch) {
            findings.push({
              file_path: repoFile.relativePath,
              vulnerability_name: "Firebase Security Rules Open to Everyone",
              severity: "Critical",
              code_snippet: openRuleMatch[0].substring(0, 200),
            });
          }
        }
      } catch (firebaseRulesErr) {
        if (abortSignal?.aborted) {
          throw new Error("SCAN_ABORTED");
        }
        process.stderr.write(
          `[REPO_CHECK_FIREBASE_RULES] Checking Firebase rules failed: ${inspect(firebaseRulesErr, { depth: null })}\n`,
        );
      }

      // --- f) Dockerfiles ---
      try {
        for (const repoFile of repoFiles) {
          if (abortSignal?.aborted) {
            throw new Error("SCAN_ABORTED");
          }
          if (!repoFile.baseName.startsWith("Dockerfile")) continue;
          if (repoFileReadCount >= REPO_CHECK_MAX_FILE_READS) break;

          let dockerfileText = "";
          try {
            const dockerfileStat = await fsp.stat(repoFile.absolutePath);
            if (dockerfileStat.size > REPO_CHECK_MAX_FILE_BYTES) continue;
            repoFileReadCount++;
            dockerfileText = await fsp.readFile(repoFile.absolutePath, "utf8");
          } catch (dockerfileReadErr) {
            process.stderr.write(
              `[REPO_CHECK_DOCKERFILE] Reading ${JSON.stringify(repoFile.relativePath)} failed: ${inspect(dockerfileReadErr, { depth: null })}\n`,
            );
            continue;
          }

          const dockerfileLines = dockerfileText.split(/\r?\n/);
          let hasUserInstruction = false;
          const buildStageNames = new Set<string>();
          const unpinnedBaseImageLines: string[] = [];
          const pipedScriptLines: string[] = [];

          for (const rawDockerfileLine of dockerfileLines) {
            const dockerfileLine = rawDockerfileLine.trim();
            if (dockerfileLine === "" || dockerfileLine.startsWith("#")) continue;

            if (/^USER\s+\S+/i.test(dockerfileLine)) {
              hasUserInstruction = true;
            }

            const fromMatch = /^FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?/i.exec(
              dockerfileLine,
            );
            if (fromMatch) {
              const baseImage = fromMatch[1] ?? "";
              const stageAlias = fromMatch[2] ?? "";
              const isScratchImage = baseImage.toLowerCase() === "scratch";
              const isArgBasedImage = baseImage.includes("$");
              const isEarlierStage = buildStageNames.has(baseImage.toLowerCase());
              if (!isScratchImage && !isArgBasedImage && !isEarlierStage) {
                const hasDigest = baseImage.includes("@");
                const lastImageSegment = baseImage.split("/").pop() ?? "";
                const colonIndex = lastImageSegment.indexOf(":");
                const imageTag = colonIndex >= 0 ? lastImageSegment.substring(colonIndex + 1) : "";
                if (!hasDigest && (imageTag === "" || imageTag === "latest")) {
                  if (unpinnedBaseImageLines.length < 5) {
                    unpinnedBaseImageLines.push(dockerfileLine.substring(0, 150));
                  }
                }
              }
              if (stageAlias !== "") {
                buildStageNames.add(stageAlias.toLowerCase());
              }
            }

            if (/\b(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+)?(?:ba)?sh\b/.test(dockerfileLine)) {
              if (pipedScriptLines.length < 5) {
                pipedScriptLines.push(dockerfileLine.substring(0, 150));
              }
            }
          }

          if (!hasUserInstruction) {
            findings.push({
              file_path: repoFile.relativePath,
              vulnerability_name: "Container Runs as Root",
              severity: "Medium",
              code_snippet: `${repoFile.relativePath} has no USER instruction, so the container runs as root.`,
            });
          }
          if (unpinnedBaseImageLines.length > 0) {
            findings.push({
              file_path: repoFile.relativePath,
              vulnerability_name: "Docker Base Image Not Pinned",
              severity: "Low",
              code_snippet: unpinnedBaseImageLines.join("\n"),
            });
          }
          if (pipedScriptLines.length > 0) {
            findings.push({
              file_path: repoFile.relativePath,
              vulnerability_name: "Remote Script Piped to Shell in Dockerfile",
              severity: "Medium",
              code_snippet: pipedScriptLines.join("\n"),
            });
          }
        }
      } catch (dockerfileErr) {
        if (abortSignal?.aborted) {
          throw new Error("SCAN_ABORTED");
        }
        process.stderr.write(
          `[REPO_CHECK_DOCKERFILE] Checking Dockerfiles failed: ${inspect(dockerfileErr, { depth: null })}\n`,
        );
      }

      // --- g) GitHub workflows ---
      try {
        for (const repoFile of repoFiles) {
          if (abortSignal?.aborted) {
            throw new Error("SCAN_ABORTED");
          }
          if (!/^\.github\/workflows\/[^/]+\.ya?ml$/.test(repoFile.relativePath)) continue;
          if (repoFileReadCount >= REPO_CHECK_MAX_FILE_READS) break;

          let workflowText = "";
          try {
            const workflowStat = await fsp.stat(repoFile.absolutePath);
            if (workflowStat.size > REPO_CHECK_MAX_FILE_BYTES) continue;
            repoFileReadCount++;
            workflowText = await fsp.readFile(repoFile.absolutePath, "utf8");
          } catch (workflowReadErr) {
            process.stderr.write(
              `[REPO_CHECK_WORKFLOWS] Reading ${JSON.stringify(repoFile.relativePath)} failed: ${inspect(workflowReadErr, { depth: null })}\n`,
            );
            continue;
          }

          if (
            workflowText.includes("pull_request_target") &&
            /github\.event\.pull_request\.head\.(?:sha|ref)|github\.head_ref/.test(workflowText)
          ) {
            findings.push({
              file_path: repoFile.relativePath,
              vulnerability_name: "Risky pull_request_target Workflow",
              severity: "High",
              code_snippet:
                "This workflow runs on pull_request_target and checks out the pull request's own code, so code from a stranger's pull request can run with this repository's secrets.",
            });
          }

          const workflowLines = workflowText.split(/\r?\n/);
          const unpinnedActionLines: string[] = [];
          const injectionLines: string[] = [];
          let insideRunBlock = false;
          let runKeyIndent = -1;

          for (const workflowLine of workflowLines) {
            const lineIndent = workflowLine.length - workflowLine.trimStart().length;

            const usesMatch = /^\s*-?\s*uses:\s*["']?([^\s"'#]+)/.exec(workflowLine);
            if (usesMatch) {
              const actionReference = usesMatch[1] ?? "";
              if (!actionReference.startsWith("./") && !actionReference.startsWith("docker://")) {
                const atIndex = actionReference.lastIndexOf("@");
                const actionRef = atIndex >= 0 ? actionReference.substring(atIndex + 1) : "";
                if (!/^[0-9a-f]{40}$/.test(actionRef)) {
                  if (unpinnedActionLines.length < 5) {
                    unpinnedActionLines.push(actionReference.substring(0, 150));
                  }
                }
              }
            }

            if (insideRunBlock && workflowLine.trim() !== "" && lineIndent <= runKeyIndent) {
              insideRunBlock = false;
            }
            const runKeyMatch = /^(\s*)-?\s*run:/.exec(workflowLine);
            if (runKeyMatch) {
              insideRunBlock = true;
              runKeyIndent = lineIndent;
            }
            if (
              insideRunBlock &&
              /\$\{\{\s*github\.event\.(?:issue|pull_request|comment|head_commit)\b/.test(workflowLine)
            ) {
              if (injectionLines.length < 5) {
                injectionLines.push(workflowLine.trim().substring(0, 200));
              }
            }
          }

          if (unpinnedActionLines.length > 0) {
            findings.push({
              file_path: repoFile.relativePath,
              vulnerability_name: "GitHub Action Not Pinned to a Commit",
              severity: "Low",
              code_snippet: `Actions referenced by a tag or branch instead of a 40-character commit SHA: ${unpinnedActionLines.join(" , ")}`,
            });
          }
          if (injectionLines.length > 0) {
            findings.push({
              file_path: repoFile.relativePath,
              vulnerability_name: "Possible Script Injection in GitHub Workflow",
              severity: "High",
              code_snippet: injectionLines.join("\n"),
            });
          }
        }
      } catch (workflowErr) {
        if (abortSignal?.aborted) {
          throw new Error("SCAN_ABORTED");
        }
        process.stderr.write(
          `[REPO_CHECK_WORKFLOWS] Checking GitHub workflows failed: ${inspect(workflowErr, { depth: null })}\n`,
        );
      }

      // --- h) package.json ---
      try {
        for (const repoFile of repoFiles) {
          if (abortSignal?.aborted) {
            throw new Error("SCAN_ABORTED");
          }
          if (repoFile.baseName !== "package.json") continue;
          if (repoFileReadCount >= REPO_CHECK_MAX_FILE_READS) break;

          let packageJsonText = "";
          try {
            const packageJsonStat = await fsp.stat(repoFile.absolutePath);
            if (packageJsonStat.size > REPO_CHECK_MAX_FILE_BYTES) continue;
            repoFileReadCount++;
            packageJsonText = await fsp.readFile(repoFile.absolutePath, "utf8");
          } catch (packageJsonReadErr) {
            process.stderr.write(
              `[REPO_CHECK_PACKAGE_JSON] Reading ${JSON.stringify(repoFile.relativePath)} failed: ${inspect(packageJsonReadErr, { depth: null })}\n`,
            );
            continue;
          }

          let packageJson: any = null;
          try {
            packageJson = JSON.parse(packageJsonText);
          } catch (packageJsonParseErr) {
            process.stderr.write(
              `[REPO_CHECK_PACKAGE_JSON] Parsing ${JSON.stringify(repoFile.relativePath)} as JSON failed: ${inspect(packageJsonParseErr, { depth: null })}\n`,
            );
            continue;
          }
          if (!packageJson || typeof packageJson !== "object") continue;

          // A lockfile in the same folder or in any parent folder (monorepos keep one at the root).
          const packageFolderParts = repoFile.relativePath.split("/");
          packageFolderParts.pop();
          let hasLockfile = false;
          while (true) {
            const folderPrefix = packageFolderParts.length > 0 ? `${packageFolderParts.join("/")}/` : "";
            if (
              repoFilePathSet.has(`${folderPrefix}package-lock.json`) ||
              repoFilePathSet.has(`${folderPrefix}pnpm-lock.yaml`) ||
              repoFilePathSet.has(`${folderPrefix}yarn.lock`) ||
              repoFilePathSet.has(`${folderPrefix}bun.lock`) ||
              repoFilePathSet.has(`${folderPrefix}bun.lockb`)
            ) {
              hasLockfile = true;
              break;
            }
            if (packageFolderParts.length === 0) break;
            packageFolderParts.pop();
          }
          if (!hasLockfile) {
            findings.push({
              file_path: repoFile.relativePath,
              vulnerability_name: "No Lockfile (Dependencies Not Pinned)",
              severity: "Low",
              code_snippet: `${repoFile.relativePath} has no package-lock.json, pnpm-lock.yaml, yarn.lock, bun.lock or bun.lockb next to it or in a parent folder, so installs can pull different versions each time.`,
            });
          }

          const unpinnedDependencyEntries: string[] = [];
          const dependencyGroups = [
            packageJson.dependencies,
            packageJson.devDependencies,
            packageJson.optionalDependencies,
          ];
          for (const dependencyGroup of dependencyGroups) {
            if (!dependencyGroup || typeof dependencyGroup !== "object") continue;
            for (const [dependencyName, dependencyVersionRaw] of Object.entries(dependencyGroup)) {
              const dependencyVersion = String(dependencyVersionRaw).trim();
              if (
                dependencyVersion === "*" ||
                dependencyVersion === "latest" ||
                dependencyVersion.startsWith("git:") ||
                dependencyVersion.startsWith("git+") ||
                dependencyVersion.startsWith("github:") ||
                dependencyVersion.startsWith("http:") ||
                dependencyVersion.startsWith("https:")
              ) {
                if (unpinnedDependencyEntries.length < 10) {
                  unpinnedDependencyEntries.push(
                    `${dependencyName.substring(0, 80)}: ${dependencyVersion.substring(0, 80)}`,
                  );
                }
              }
            }
          }
          if (unpinnedDependencyEntries.length > 0) {
            findings.push({
              file_path: repoFile.relativePath,
              vulnerability_name: "Unpinned or Remote Dependency",
              severity: "Low",
              code_snippet: unpinnedDependencyEntries.join("\n"),
            });
          }

          const installScriptLines: string[] = [];
          if (packageJson.scripts && typeof packageJson.scripts === "object") {
            for (const installHookName of ["preinstall", "install", "postinstall"]) {
              const installHookCommand = packageJson.scripts[installHookName];
              if (
                typeof installHookCommand === "string" &&
                /\b(?:curl|wget|eval|base64)\b/.test(installHookCommand)
              ) {
                installScriptLines.push(`${installHookName}: ${installHookCommand.substring(0, 150)}`);
              }
            }
          }
          if (installScriptLines.length > 0) {
            findings.push({
              file_path: repoFile.relativePath,
              vulnerability_name: "Suspicious Install Script",
              severity: "High",
              code_snippet: installScriptLines.join("\n"),
            });
          }
        }
      } catch (packageJsonErr) {
        if (abortSignal?.aborted) {
          throw new Error("SCAN_ABORTED");
        }
        process.stderr.write(
          `[REPO_CHECK_PACKAGE_JSON] Checking package.json files failed: ${inspect(packageJsonErr, { depth: null })}\n`,
        );
      }

    } catch (err: any) {
      if (abortSignal?.aborted || err?.message === "SCAN_ABORTED") {
        throw new Error("SCAN_ABORTED");
      }
      process.stderr.write(
        `[GIT_SCAN_CRASH] [${new Date().toISOString()}] Git execution failure trace down: ${inspect(err, { depth: null })}\n`,
      );
      throw new Error(
        err?.message ||
          "Repository cloning or static analysis processing execution failed.",
      );
    } finally {
      const filesToClean = [
        semgrepIgnorePath,
        semgrepOutputPath,
        gitleaksOutputPath,
        trivyOutputPath,
      ];
      for (const filePath of filesToClean) {
        try {
          if (fs.existsSync(filePath)) fs.unlinkSync(filePath);
        } catch (cleanupErr: any) {
          process.stderr.write(
            `[DISK_WARNING] Failed to clean file ${filePath}: ${inspect(cleanupErr, { depth: null })}\n`,
          );
        }
      }

      try {
        if (fs.existsSync(workspacePath)) {
          process.stdout.write(
            `[GIT_SCAN_CLEANUP] [${new Date().toISOString()}] Purging ephemeral repository workspace folder structure...\n`,
          );
          fs.rmSync(workspacePath, { recursive: true, force: true });
        }
      } catch (cleanupErr: any) {
        process.stderr.write(
          `[DISK_WARNING] [${new Date().toISOString()}] Failed to clean temp repository workspace: ${inspect(cleanupErr, { depth: null })}\n`,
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

    const dedupedFindings: GitScanFinding[] = [];
    const seenFindingKeys = new Set<string>();
    for (const f of sortedFindings) {
      if (dedupedFindings.length >= 75) break;

      const dedupKey = `${f.vulnerability_name}|${f.file_path}|${f.code_snippet.substring(0, 40)}`;
      if (seenFindingKeys.has(dedupKey)) continue;
      seenFindingKeys.add(dedupKey);
      dedupedFindings.push(f);
    }

    process.stdout.write(
      `[GIT_SCAN_FINALIZE] [${new Date().toISOString()}] Multi-engine scan sweep complete. Findings: ${dedupedFindings.length} (deduped from ${findings.length})\n`,
    );

    return {
      findings: dedupedFindings,
      context: discoveredContext,
      warnings: scannerWarnings,
    };
  },
};
