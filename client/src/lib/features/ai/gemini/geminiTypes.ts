//src/lib/features/ai/gemini/geminiTypes.ts

export type SeverityLevel = "Low" | "Medium" | "High" | "Critical";

export type ScanStatus =
  "pending" | "processing" | "completed" | "failed" | "cancelled";

export const GEMINI_MODELS = {
  FLASH_LITE: "gemini-3.5-flash-lite",
  HYDROGEN: "gemini-4-hydrogen",
  NEON: "gemini-4-neon",
  CARBON: "gemini-4-carbon",
} as const;

export type GeminiModelId = (typeof GEMINI_MODELS)[keyof typeof GEMINI_MODELS];

export interface GeminiModelInfo {
  id: GeminiModelId;
  label: string;
  tagline: string;
  strengths: string;
  tradeoff: string;
}

export const GEMINI_MODEL_CATALOG: readonly GeminiModelInfo[] = [
  {
    id: GEMINI_MODELS.FLASH_LITE,
    label: "Flash-Lite 3.5",
    tagline: "Cheapest and fastest",
    strengths: "Quick scans of small repos and websites at the lowest cost.",
    tradeoff: "Least depth on complex, multi-file problems.",
  },
  {
    id: GEMINI_MODELS.HYDROGEN,
    label: "Hydrogen",
    tagline: "Fast everyday default",
    strengths: "Fast, well-rounded analysis for most scans.",
    tradeoff: "Less depth than Neon and Carbon on the hardest findings.",
  },
  {
    id: GEMINI_MODELS.NEON,
    label: "Neon",
    tagline: "Deeper reasoning",
    strengths: "Stronger reasoning across multi-file code and tricky logic.",
    tradeoff: "Slower than Hydrogen.",
  },
  {
    id: GEMINI_MODELS.CARBON,
    label: "Carbon",
    tagline: "Deepest analysis",
    strengths: "Spends the most thinking time to verify findings; built for security audits.",
    tradeoff: "The slowest of the four.",
  },
] as const;

export const DEFAULT_GEMINI_MODEL: GeminiModelId = GEMINI_MODELS.HYDROGEN;

export interface ScanRequestDTO {
  targetUrl: string;
  model?: GeminiModelId;
}

export interface GeminiFinding {
  id: string;
  report_id: string;
  file_path: string | null;
  vulnerability_name: string;
  level: SeverityLevel;
  code_snippet: string | null;
  explanation: string;
  how_to_trigger: string;
  how_to_fix: string;
  created_at: string;
}

export interface ScanReport {
  id: string;
  target_url: string;
  scan_type: "url" | "repo";
  ai_provider: string;
  ai_model: string;
  status: ScanStatus;
  status_message?: string;
  engine_warnings: string[];
  scanned_by: string | null;
  total_chunks: number;
  completed_chunks: number;
  recovery_attempts?: number;
  key_type?: "global" | "personal";
  created_at: string;
  updated_at: string;
}

export interface InitScanResponse {
  message: string;
  reportId: string;
}

export interface PaginationMeta {
  currentPage: number;
  totalPages: number;
  totalItems: number;
  limit: number;
}

export interface HistoryQueryParams {
  page?: number;
  limit?: number;
  type?: string;
  timeframe?: string;
}

export interface ReportQueryParams {
  reportId: string;
  page?: number;
  limit?: number;
}

export interface ScanResponse {
  message: string;
  data: {
    report: ScanReport;
    findings: GeminiFinding[];
    meta: PaginationMeta | null;
  };
}

export interface ScanHistoryResponse {
  message: string;
  data: ScanReport[];
  meta?: PaginationMeta;
}

export type ChatRole = "user" | "ai";

export interface ReportChatSession {
  id: string;
  report_id: string;
  finding_id: string;
  user_id: string;
  role: ChatRole;
  message: string;
  created_at: string;
  key_type?: "global" | "personal";
}

export interface ChatMessageRequestDTO {
  message: string;
  findingId: string;
  selectedModel?: string;
}

export interface ChatHistoryResponse {
  history: ReportChatSession[];
}
