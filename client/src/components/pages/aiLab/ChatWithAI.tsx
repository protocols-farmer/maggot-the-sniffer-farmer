//src/components/pages/aiLab/ChatWithAI.tsx

"use client";

import { useState, useRef, useEffect } from "react";
import { cn } from "@/lib/utils";
import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";

import { useSelector } from "react-redux";
import { RootState } from "@/lib/store";
import Link from "next/link";

import {
  useGetChatHistoryQuery,
  useSendChatMessageMutation,
} from "@/lib/features/ai/gemini/geminiApiSlice";
import {
  useGetClaudeChatHistoryQuery,
  useSendClaudeChatMessageMutation,
} from "@/lib/features/ai/claude/claudeApiSlice";
import { useGetMaintenanceQuery } from "@/lib/features/admin/adminApiSlice";
import {
  GEMINI_MODEL_CATALOG,
  GEMINI_MODELS,
} from "@/lib/features/ai/gemini/geminiTypes";
import {
  CLAUDE_MODEL_CATALOG,
  CLAUDE_MODELS,
} from "@/lib/features/ai/claude/claudeTypes";
import CornerFlourish from "@/components/shared/CornerFlourish";
import { getAiKeyStatus } from "@/lib/features/ai/aiKeyStatus";

const MAX_CHAT_CHARS = 4000;

interface ChatWithAIProps {
  reportId: string;
  engine: string;
  findingId: string;
}

export default function ChatWithAI({
  reportId,
  engine,
  findingId,
}: ChatWithAIProps) {
  const user = useSelector((state: RootState) => state.auth?.user);
  const { data: maintData } = useGetMaintenanceQuery();

  const normalizedEngine = engine === "claude" ? "claude" : "gemini";
  const globalAllowed =
    normalizedEngine === "claude"
      ? maintData?.settings?.allow_global_claude === true
      : maintData?.settings?.allow_global_gemini === true;

  const isAdmin = user?.role === "admin" || user?.role === "super_admin";
  const canUseSystemKeys =
    user?.has_system_ai_access === true || isAdmin || globalAllowed;

  const hasPersonalKey =
    normalizedEngine === "gemini" ? !!user?.hasGeminiKey : !!user?.hasClaudeKey;

  const keyStatus = getAiKeyStatus(user, normalizedEngine, globalAllowed);

  const [message, setMessage] = useState("");
  const [chatError, setChatError] = useState("");
  const [lastAttemptedMessage, setLastAttemptedMessage] = useState("");
  const [elapsedSeconds, setElapsedSeconds] = useState(0);
  const scrollRef = useRef<HTMLDivElement>(null);

  const availableModels =
    normalizedEngine === "claude" ? CLAUDE_MODEL_CATALOG : GEMINI_MODEL_CATALOG;

  const defaultModelId =
    normalizedEngine === "claude"
      ? CLAUDE_MODELS.HAIKU_LATEST
      : GEMINI_MODELS.FLASH_LITE;
  const [selectedModel, setSelectedModel] = useState<string>(defaultModelId);

  const { data: geminiData, isFetching: isGeminiFetching } =
    useGetChatHistoryQuery(
      { reportId, findingId },
      { skip: normalizedEngine !== "gemini" },
    );
  const [sendGeminiMessage, { isLoading: isGeminiSending }] =
    useSendChatMessageMutation();

  const { data: claudeData, isFetching: isClaudeFetching } =
    useGetClaudeChatHistoryQuery(
      { reportId, findingId },
      { skip: normalizedEngine !== "claude" },
    );
  const [sendClaudeMessage, { isLoading: isClaudeSending }] =
    useSendClaudeChatMessageMutation();

  const history =
    normalizedEngine === "claude" ? claudeData?.history : geminiData?.history;
  const isFetching =
    normalizedEngine === "claude" ? isClaudeFetching : isGeminiFetching;
  const isSending =
    normalizedEngine === "claude" ? isClaudeSending : isGeminiSending;

  useEffect(() => {
    if (scrollRef.current) {
      scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
    }
  }, [history, isSending]);

  useEffect(() => {
    let intervalId: NodeJS.Timeout;

    if (isSending) {
      intervalId = setInterval(() => {
        setElapsedSeconds((prev) => prev + 1);
      }, 1000);
    } else {
      setElapsedSeconds(0);
    }

    return () => clearInterval(intervalId);
  }, [isSending]);

  const handleSendMessage = async (msgOverride?: string | React.FormEvent) => {
    if (typeof msgOverride === "object" && "preventDefault" in msgOverride) {
      msgOverride.preventDefault();
      msgOverride = undefined;
    }

    const finalMessage = (
      typeof msgOverride === "string" ? msgOverride : message
    ).trim();
    if (!finalMessage || isSending) return;

    if (finalMessage.length > MAX_CHAT_CHARS) {
      setChatError(
        `Message is too long. Maximum allowed length is ${MAX_CHAT_CHARS} characters.`,
      );
      return;
    }

    setChatError("");
    setLastAttemptedMessage(finalMessage);

    const payload = {
      reportId,
      message: finalMessage,
      selectedModel,
      findingId,
    };

    try {
      if (normalizedEngine === "claude") {
        await sendClaudeMessage(payload).unwrap();
      } else {
        await sendGeminiMessage(payload).unwrap();
      }
      setMessage("");
      setLastAttemptedMessage("");
    } catch (err: any) {
      setChatError(
        err?.data?.error ||
          "Failed to send message. Check your connection and try again.",
      );
    }
  };

  const handleKeyDown = (e: React.KeyboardEvent<HTMLTextAreaElement>) => {
    if (e.key === "Enter" && !e.shiftKey) {
      e.preventDefault();
      handleSendMessage();
    }
  };

  return (
    <div className="relative border-3 border-double bg-background flex flex-col">
      <CornerFlourish className="-top-1 -left-1" />
      <CornerFlourish className="-top-1 -right-1 rotate-90" />

      <div className="border-b-3 border-double p-3 flex flex-col sm:flex-row justify-between items-start sm:items-center gap-4 bg-card">
        <div className="flex items-center gap-2">
          <div className="w-2 h-2 rounded-none bg-primary animate-pulse" />
          <h3 className="text-sm font-bold tracking-wider">AI Assistant</h3>
        </div>

        <div className="flex items-center gap-2 w-full sm:w-auto">
          <label className="text-sm font-bold opacity-80 whitespace-nowrap">
            Model:
          </label>
          <select
            value={selectedModel}
            onChange={(e) => setSelectedModel(e.target.value)}
            disabled={isSending}
            className="text-sm font-bold bg-background border-3 border-double px-2 py-1 outline-none w-full sm:w-auto focus:border-primary disabled:opacity-50 cursor-pointer"
          >
            {availableModels.map((m) => (
              <option key={m.id} value={m.id}>
                {m.label}
              </option>
            ))}
          </select>
        </div>
      </div>

      <div
        ref={scrollRef}
        className="h-64 overflow-y-auto p-4 flex flex-col gap-4 bg-background/50 scroll-smooth"
      >
        {isFetching && !history ? (
          <div className="text-sm font-bold text-center opacity-70 animate-pulse mt-8">
            Loading chat history...
          </div>
        ) : history?.length === 0 ? (
          <div className="text-sm font-bold text-center opacity-50 mt-8">
            Ask for remediation advice or an explanation of this finding.
          </div>
        ) : (
          history?.map((msg) => (
            <div
              key={msg.id}
              className={cn(
                "flex flex-col max-w-[90%]",
                msg.role === "user"
                  ? "self-end items-end"
                  : "self-start items-start",
              )}
            >
              <span className="text-sm font-bold opacity-50 mb-1">
                {msg.role === "user" ? "YOU" : `AI (${engine})`}
              </span>
              <div
                className={cn(
                  "border-3 border-double p-3 text-xs font-medium",
                  msg.role === "user"
                    ? "bg-card border-primary/50 text-foreground whitespace-pre-wrap"
                    : "bg-primary/5 border-primary text-primary",
                )}
              >
                {msg.role === "user" ? (
                  msg.message
                ) : (
                  <div className="prose prose-sm dark:prose-invert max-w-none prose-p:leading-snug prose-pre:bg-background prose-pre:border-2 prose-pre:border-primary/50 text-foreground">
                    <ReactMarkdown remarkPlugins={[remarkGfm]}>
                      {msg.message}
                    </ReactMarkdown>
                  </div>
                )}
              </div>
            </div>
          ))
        )}

        {isSending && (
          <div className="self-start flex flex-col max-w-[90%] w-full">
            <span className="text-sm font-bold opacity-50 mb-1">
              AI ({engine})
            </span>
            <div className="border-3 border-double border-primary text-primary bg-primary/10 p-3 text-xs font-bold flex flex-col gap-1 transition-colors">
              <span className="animate-pulse">
                {elapsedSeconds > 15
                  ? "Still working on a response..."
                  : "Generating reply..."}
              </span>
              <span className="opacity-80 font-medium">
                {elapsedSeconds > 15
                  ? "The AI provider is taking longer than usual. Please wait."
                  : "Sending your question to the AI model."}
              </span>
              <span className="opacity-60 mt-1 font-mono text-sm">
                Time elapsed: {elapsedSeconds}s
              </span>
            </div>
          </div>
        )}
      </div>

      <div className="border-t-3 border-double bg-background p-2">
        <div
          className={cn(
            "flex flex-col sm:flex-row items-start sm:items-center justify-between border-3 border-double p-2 gap-2",
            keyStatus.type === "restricted"
              ? "border-destructive bg-destructive/10"
              : "border-primary bg-primary/10",
          )}
        >
          <span
            className={cn(
              "text-xs font-bold flex items-center gap-2",
              keyStatus.type === "restricted"
                ? "text-destructive"
                : "text-primary",
            )}
          >
            {keyStatus.label}
          </span>
          {keyStatus.ctaText && (
            <Link
              href="/me"
              className={cn(
                "text-xs font-bold hover:underline",
                keyStatus.type === "restricted"
                  ? "text-destructive"
                  : "text-primary",
              )}
            >
              {keyStatus.ctaText} in settings
            </Link>
          )}
        </div>
      </div>

      <form
        onSubmit={handleSendMessage}
        className="border-t-3 border-double flex flex-col sm:flex-row bg-card"
      >
        <div className="flex-1 flex flex-col">
          <textarea
            value={message}
            onChange={(e) => setMessage(e.target.value)}
            onKeyDown={handleKeyDown}
            maxLength={MAX_CHAT_CHARS}
            placeholder="Ask about this vulnerability... (Shift+Enter for new line)"
            disabled={
              isSending || isFetching || (!hasPersonalKey && !canUseSystemKeys)
            }
            className="flex-1 bg-transparent border-none outline-none p-3 pb-1 text-xs resize-none min-h-12.5 disabled:opacity-50"
            rows={2}
          />
          <div className="px-3 pb-1.5 flex justify-end">
            <span
              className={cn(
                "text-[10px] font-bold font-mono",
                message.length >= MAX_CHAT_CHARS
                  ? "text-destructive"
                  : "opacity-60",
              )}
            >
              {message.length}/{MAX_CHAT_CHARS}
            </span>
          </div>
        </div>
        <button
          type="submit"
          disabled={
            isSending ||
            !message.trim() ||
            message.length > MAX_CHAT_CHARS ||
            (!hasPersonalKey && !canUseSystemKeys)
          }
          className="border-t-3 sm:border-t-0 sm:border-l-3 border-double px-4 py-3 sm:py-0 text-xs font-bold hover:bg-primary hover:text-primary-foreground disabled:opacity-50 disabled:hover:bg-card disabled:hover:text-foreground transition-colors cursor-pointer"
        >
          Send
        </button>
      </form>

      {chatError && (
        <div className="border-t-3 border-double border-destructive bg-destructive/10 p-3 flex flex-col sm:flex-row gap-3 justify-between items-start sm:items-center">
          <div className="text-destructive text-sm font-bold flex flex-col gap-1">
            <span>Could not send message:</span>
            <span>{chatError}</span>
          </div>

          {lastAttemptedMessage && (
            <button
              onClick={(e) => {
                e.preventDefault();
                handleSendMessage(lastAttemptedMessage);
              }}
              disabled={isSending}
              className="whitespace-nowrap border-3 border-double border-destructive text-destructive px-3 py-1 text-sm font-bold hover:bg-destructive hover:text-destructive-foreground transition-colors disabled:opacity-50 cursor-pointer"
            >
              Retry
            </button>
          )}
        </div>
      )}
    </div>
  );
}
