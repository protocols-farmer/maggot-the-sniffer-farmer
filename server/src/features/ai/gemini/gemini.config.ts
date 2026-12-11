//src/features/ai/gemini/gemini.config.ts

export const GEMINI_MODELS = {
  FLASH_LITE: "gemini-3.5-flash-lite",
  HYDROGEN: "gemini-4-hydrogen",
  NEON: "gemini-4-neon",
  CARBON: "gemini-4-carbon",
} as const;

export type GeminiModelId = (typeof GEMINI_MODELS)[keyof typeof GEMINI_MODELS];

export const DEFAULT_GEMINI_MODEL: GeminiModelId = GEMINI_MODELS.HYDROGEN;

export const VALID_GEMINI_MODELS = Object.values(GEMINI_MODELS);
