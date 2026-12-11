//src/features/ai/core-scanners/zombieRecovery.service.ts
import { inspect } from "node:util";
import { pool } from "../../../db/psql.js";
import { redisClient } from "../../../db/redis.js";
import { geminiService } from "../gemini/gemini.service.js";
import { claudeService } from "../claude/claude.service.js";

export const zombieRecoveryService = {
  async resumeZombies(): Promise<void> {
    process.stdout.write(
      "[ZOMBIE_SWEEPER] Checking for interrupted AI scan jobs...\n",
    );

    const MAX_RECOVERY_ATTEMPTS = 3;
    const RESUME_BATCH_SIZE = 3;

    let stuckReports;
    try {
      const res = await pool.query(`
        SELECT id, target_url, scan_type, scanned_by, ai_provider, ai_model
        FROM scan_reports
        WHERE status IN ('pending', 'processing')
      `);
      stuckReports = res.rows;
    } catch (err: any) {
      process.stderr.write(
        `[ZOMBIE_SWEEPER_ERROR] Failed to query database: ${inspect(err, { depth: null })}\n`,
      );
      return;
    }

    if (stuckReports.length === 0) {
      process.stdout.write(
        "[ZOMBIE_SWEEPER] No stuck jobs found. Clean slate.\n",
      );
      return;
    }

    process.stdout.write(
      `[ZOMBIE_SWEEPER] Found ${stuckReports.length} stuck jobs (pending/processing). Claiming and resuming in batches of ${RESUME_BATCH_SIZE}...\n`,
    );

    const claimAndResumeOneReport = async (report: any): Promise<void> => {
      const leaseKey = `lock:zombie-recovery:report:${report.id}`;
      let leaseAcquired: unknown = null;
      try {
        leaseAcquired = await redisClient.set(leaseKey, "locked", {
          nx: true,
          ex: 600,
        });
      } catch (leaseErr: any) {
        process.stderr.write(
          `[ZOMBIE_LEASE_ERROR] Failed acquiring Redis lease for report ID ${report.id}: ${inspect(leaseErr, { depth: null })}\n`,
        );
        return;
      }

      if (!leaseAcquired) {
        process.stdout.write(
          `[ZOMBIE_SWEEPER] Report ID ${report.id} is already locked by another instance. Skipping.\n`,
        );
        return;
      }

      let claimResult;
      try {
        claimResult = await pool.query(
          `
          UPDATE scan_reports
          SET recovery_attempts = recovery_attempts + 1, updated_at = CURRENT_TIMESTAMP
          WHERE id = $1 AND status IN ('pending', 'processing')
          RETURNING recovery_attempts;
        `,
          [report.id],
        );
      } catch (claimErr: any) {
        process.stderr.write(
          `[ZOMBIE_CLAIM_ERROR] Failed to claim report ID ${report.id}: ${inspect(claimErr, { depth: null })}\n`,
        );
        return;
      }

      if (claimResult.rows.length === 0) {
        process.stdout.write(
          `[ZOMBIE_SWEEPER] Report ID ${report.id} was already claimed or completed by another instance. Skipping.\n`,
        );
        return;
      }

      const newAttemptCount = claimResult.rows[0].recovery_attempts;

      if (newAttemptCount > MAX_RECOVERY_ATTEMPTS) {
        process.stderr.write(
          `[ZOMBIE_GIVE_UP] Report ID ${report.id} has been resumed ${newAttemptCount} times and keeps getting stuck. Marking failed instead of resuming again.\n`,
        );
        try {
          await pool.query(
            `
            UPDATE scan_reports
            SET status = 'failed',
                status_message = 'Scan repeatedly failed to complete after server restarts and was abandoned.',
                engine_warnings = array_append(engine_warnings, 'Abandoned by zombie sweeper after exceeding max recovery attempts.'),
                updated_at = CURRENT_TIMESTAMP
            WHERE id = $1;
          `,
            [report.id],
          );
        } catch (giveUpErr: any) {
          process.stderr.write(
            `[ZOMBIE_GIVE_UP_DB_ERROR] Failed to mark report ID ${report.id} as failed: ${inspect(giveUpErr, { depth: null })}\n`,
          );
        }
        return;
      }

      process.stdout.write(
        `[ZOMBIE_SWEEPER] Claimed report ID ${report.id} (attempt ${newAttemptCount}/${MAX_RECOVERY_ATTEMPTS}). Resuming...\n`,
      );

      if (report.ai_provider === "gemini") {
        if (report.scan_type === "url") {
          try {
            await geminiService.runBackgroundUrlScan(
              report.id,
              report.target_url,
              report.scanned_by,
              report.ai_model,
            );
          } catch (err: any) {
            process.stderr.write(
              `[ZOMBIE_CRASH_GEMINI_URL] Failed to resume report ID ${report.id}: ${inspect(err, { depth: null })}\n`,
            );
          }
        } else {
          try {
            await geminiService.runBackgroundRepoScan(
              report.id,
              report.target_url,
              report.scanned_by,
              report.ai_model,
            );
          } catch (err: any) {
            process.stderr.write(
              `[ZOMBIE_CRASH_GEMINI_REPO] Failed to resume report ID ${report.id}: ${inspect(err, { depth: null })}\n`,
            );
          }
        }
      } else if (report.ai_provider === "claude") {
        if (report.scan_type === "url") {
          try {
            await claudeService.runBackgroundUrlScan(
              report.id,
              report.target_url,
              report.scanned_by,
              report.ai_model,
            );
          } catch (err: any) {
            process.stderr.write(
              `[ZOMBIE_CRASH_CLAUDE_URL] Failed to resume report ID ${report.id}: ${inspect(err, { depth: null })}\n`,
            );
          }
        } else {
          try {
            await claudeService.runBackgroundRepoScan(
              report.id,
              report.target_url,
              report.scanned_by,
              report.ai_model,
            );
          } catch (err: any) {
            process.stderr.write(
              `[ZOMBIE_CRASH_CLAUDE_REPO] Failed to resume report ID ${report.id}: ${inspect(err, { depth: null })}\n`,
            );
          }
        }
      }
    };

    for (
      let batchStart = 0;
      batchStart < stuckReports.length;
      batchStart += RESUME_BATCH_SIZE
    ) {
      const batch = stuckReports.slice(
        batchStart,
        batchStart + RESUME_BATCH_SIZE,
      );
      try {
        await Promise.all(
          batch.map((report) => claimAndResumeOneReport(report)),
        );
      } catch (batchErr) {
        process.stderr.write(
          `[ZOMBIE_SWEEPER_BATCH_ERROR] A batch of stuck jobs starting at index ${batchStart} failed to resume: ${inspect(batchErr, { depth: null })}\n`,
        );
        throw batchErr;
      }
    }

    process.stdout.write(
      `[ZOMBIE_SWEEPER] Finished processing all ${stuckReports.length} stuck jobs.\n`,
    );
  },
};
