//src/features/ai/claude/claude.config.ts
export const CLAUDE_MODELS = {
  SONNET_LATEST: "claude-sonnet-4-6",
  OPUS_LATEST: "claude-opus-4-7",
  HAIKU_LATEST: "claude-haiku-4-5",
} as const;

export type ClaudeModelId = (typeof CLAUDE_MODELS)[keyof typeof CLAUDE_MODELS];

export const DEFAULT_CLAUDE_MODEL: ClaudeModelId = CLAUDE_MODELS.SONNET_LATEST;

export const VALID_CLAUDE_MODELS = Object.values(CLAUDE_MODELS);
