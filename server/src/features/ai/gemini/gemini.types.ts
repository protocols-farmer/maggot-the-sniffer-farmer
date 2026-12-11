//src/features/ai/gemini/gemini.types.ts
import type { GeminiModelId } from "./gemini.config.js";
export type { GeminiModelId };
export interface ScanRequestDTO {
  targetUrl: string;
  secretAccessKey: string;
  model?: GeminiModelId;
}

export interface DatabaseScanReport {
  id: string;
  target_url: string;
  scan_type: "url" | "repo";
  ai_provider: string;
  ai_model: string;
  key_type?: "global" | "personal";
  status: "pending" | "processing" | "completed" | "failed" | "cancelled";
  status_message: string | null;
  engine_warnings: string[];
  scanned_by: string | null;
  total_chunks: number;
  completed_chunks: number;
  recovery_attempts?: number;
  created_at: Date;
  updated_at: Date;
}

export interface DatabaseScanFinding {
  id: string;
  report_id: string;
  file_path: string | null;
  vulnerability_name: string;
  severity: "Low" | "Medium" | "High" | "Critical";
  code_snippet: string | null;
  ai_explanation: string;
  how_to_trigger: string;
  ai_fix_suggestion: string;
  created_at: Date;
}

export interface TokenMetrics {
  prompt_tokens: number;
  completion_tokens: number;
  total_tokens: number;
}

export interface BulkGeminiFindingResponse {
  reference_id: number;
  explanation: string;
  how_to_trigger: string;
  how_to_fix: string;
}

export interface EnrichedScanReportResponse {
  report: DatabaseScanReport;
  findings: DatabaseScanFinding[];
  warnings: string[];
}

export interface PaginationMeta {
  currentPage: number;
  totalPages: number;
  totalItems: number;
  limit: number;
}
