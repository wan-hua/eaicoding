import { turnChanges } from "@/lib/turn-changes";
import type { AgentTrace, ToolResult } from "@/types/llm";

export type BuildVerification = "not-run" | "passed" | "failed" | "after-change" | "unknown";

export interface AgentVerificationReceipt {
  changedFiles: number;
  build: BuildVerification;
  analysisCoverage: boolean | null;
  buildEvidence?: {
    sourcePath: string | null;
    sourceSha256: string | null;
    outputPath: string | null;
    outputSha256: string | null;
    modulePaths: string[];
  };
}

const BUILD_TOOLS = new Set([
  "compile_efile",
  "build_ecode_project",
  "closed_loop_build",
  "finish_project_closed_loop",
]);
const SOURCE_EDIT_TOOLS = new Set([
  "save_text_file",
  "apply_search_replace",
  "apply_batch_edit",
  "edit_window_controls",
]);

function record(value: unknown): Record<string, unknown> | null {
  return value && typeof value === "object" && !Array.isArray(value)
    ? value as Record<string, unknown>
    : null;
}

function buildSucceeded(result: ToolResult): boolean | null {
  if (!result.ok) return false;
  const content = record(result.content);
  if (!content) return null;
  const compiled = record(content.compiled);
  if (typeof compiled?.success === "boolean") return compiled.success;
  if (typeof content.success === "boolean") return content.success;
  return null;
}

function sourceChanged(result: ToolResult): boolean {
  const direct = result.sourceChanges ?? (result.sourceChange ? [result.sourceChange] : []);
  if (direct.some(change => change.before !== change.after)) return true;
  const fileChange = record(record(result.content)?.file_change);
  return fileChange?.change_kind === "modified"
    && typeof fileChange.before_hash === "string"
    && typeof fileChange.after_hash === "string"
    && fileChange.before_hash !== fileChange.after_hash;
}

function buildEvidence(value: unknown): AgentVerificationReceipt["buildEvidence"] {
  const content = record(value);
  if (!content) return undefined;
  const build = record(content.build);
  const compiled = record(content.compiled) ?? record(build?.compiled);
  const firstString = (...values: unknown[]) => values.find((item): item is string => typeof item === "string" && item.length > 0) ?? null;
  const rawModules = content.module_paths_used ?? build?.module_paths_used;
  const modulePaths = Array.isArray(rawModules) ? [...new Set(rawModules.filter((item): item is string => typeof item === "string"))] : [];
  const evidence = {
    sourcePath: firstString(content.source_path, compiled?.source_path, build?.source_path),
    sourceSha256: firstString(content.input_sha256, compiled?.input_sha256),
    outputPath: firstString(content.output_path, compiled?.output_path, build?.output_path),
    outputSha256: firstString(content.output_sha256, compiled?.output_sha256),
    modulePaths,
  };
  return evidence.sourcePath || evidence.sourceSha256 || evidence.outputPath || evidence.outputSha256 || modulePaths.length
    ? evidence
    : undefined;
}

export function buildAgentVerificationReceipt(trace: Pick<AgentTrace, "steps">): AgentVerificationReceipt | null {
  let lastSourceEditStep = -1;
  let latestBuild: { step: number; success: boolean | null; evidence?: AgentVerificationReceipt["buildEvidence"] } | null = null;
  let analysisCoverage: boolean | null = null;

  for (const step of trace.steps) {
    for (const call of step.toolCalls) {
      const result = step.toolResults.find(item => item.toolCallId === call.id);
      if (result && SOURCE_EDIT_TOOLS.has(call.name) && result.ok && sourceChanged(result)) {
        lastSourceEditStep = step.index;
      }
      if (BUILD_TOOLS.has(call.name)) {
        latestBuild = { step: step.index, success: result ? buildSucceeded(result) : null, evidence: result ? buildEvidence(result.content) : undefined };
      }
      if (result && ["analyze_ecode_project", "inspect_ecode_context"].includes(call.name)) {
        const coverage = record(record(result.content)?.coverage);
        if (typeof coverage?.complete === "boolean") analysisCoverage = coverage.complete;
      }
    }
  }

  const changedFiles = turnChanges(trace as AgentTrace).length;
  if (changedFiles === 0 && !latestBuild && analysisCoverage === null) return null;

  const build: BuildVerification = !latestBuild
    ? "not-run"
    : latestBuild.success === null
      ? "unknown"
      : !latestBuild.success
        ? "failed"
        : lastSourceEditStep >= latestBuild.step
          ? "after-change"
          : "passed";
  return {
    changedFiles,
    build,
    analysisCoverage,
    ...(latestBuild?.evidence ? { buildEvidence: latestBuild.evidence } : {}),
  };
}
