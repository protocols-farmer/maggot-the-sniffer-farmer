//src/lib/features/ai/aiKeyStatus.ts
export type AiKeyStatusType =
  | "restricted"
  | "personal-only"
  | "global-fallback"
  | "personal-active"
  | "global-forced";

export interface AiKeyStatus {
  type: AiKeyStatusType;
  label: string;
  ctaText: string | null;
}

export function getAiKeyStatus(
  user: any,
  engine: "gemini" | "claude",
  globalAllowed?: boolean,
): AiKeyStatus {
  const isAdmin = user?.role === "admin" || user?.role === "super_admin";
  const canUseSystemKeys =
    user?.has_system_ai_access === true || isAdmin || globalAllowed === true;
  const hasPersonalKey =
    engine === "gemini" ? !!user?.hasGeminiKey : !!user?.hasClaudeKey;

  const preferSystem =
    user?.preferSystemAiKey === true || user?.prefer_system_ai_key === true;

  if (!hasPersonalKey && !canUseSystemKeys) {
    return {
      type: "restricted",
      label: "🔴 AI Access Restricted",
      ctaText: "Add personal key",
    };
  }

  if (hasPersonalKey && !canUseSystemKeys) {
    return {
      type: "personal-only",
      label: "🔵 Using Personal Key",
      ctaText: null,
    };
  }

  if (!hasPersonalKey && canUseSystemKeys) {
    return {
      type: "global-fallback",
      label: "🟢 Using Global App Key (Fallback)",
      ctaText: "Add personal key",
    };
  }

  if (preferSystem) {
    return {
      type: "global-forced",
      label: "🟠 Using Global App Key (Forced)",
      ctaText: "Switch to Personal Key",
    };
  }
  return {
    type: "personal-active",
    label: "🔵 Using Personal Key",
    ctaText: "Switch to Global Key",
  };
}
