import assert from "node:assert/strict";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { build } from "esbuild";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const output = path.join(root, ".tmp", "agent-verification-test.mjs");
await build({
  entryPoints: [path.join(root, "src/lib/agent-verification.ts")],
  outfile: output,
  bundle: true,
  platform: "node",
  format: "esm",
  target: "node22",
});
const { buildAgentVerificationReceipt } = await import(`${pathToFileURL(output).href}?v=${Date.now()}`);
const call = (id, name) => ({ id, name, arguments: {} });
const result = (id, name, content, extra = {}) => ({
  toolCallId: id,
  toolName: name,
  ok: true,
  content,
  durationMs: 1,
  ...extra,
});
const step = (index, toolCalls, toolResults) => ({ index, toolCalls, toolResults });
const trace = steps => ({ steps });

const changed = { path: "D:/fixture/src/main.txt", before: "before", after: "after" };
let receipt = buildAgentVerificationReceipt(trace([
  step(0, [call("edit", "save_text_file")], [result("edit", "save_text_file", { success: true }, { sourceChange: changed })]),
  step(1, [call("build", "compile_efile")], [result("build", "compile_efile", { success: true })]),
]));
assert.deepEqual(receipt, { changedFiles: 1, build: "passed", analysisCoverage: null });

receipt = buildAgentVerificationReceipt(trace([
  step(0, [call("build", "compile_efile")], [result("build", "compile_efile", { success: true })]),
  step(1, [call("edit", "save_text_file")], [result("edit", "save_text_file", { success: true }, { sourceChange: changed })]),
]));
assert.equal(receipt.build, "after-change");

receipt = buildAgentVerificationReceipt(trace([
  step(0, [call("build", "build_ecode_project")], [result("build", "build_ecode_project", { success: true, compiled: { success: false } })]),
]));
assert.equal(receipt.build, "failed");

const sourceSha256 = "1".repeat(64);
const outputSha256 = "2".repeat(64);
receipt = buildAgentVerificationReceipt(trace([
  step(0, [call("compile", "compile_efile")], [result("compile", "compile_efile", {
    success: true,
    source_path: "D:/fixture/app.e",
    input_sha256: sourceSha256,
    output_path: "D:/fixture/app.exe",
    output_sha256: outputSha256,
    module_paths_used: ["D:/modules/utility.ec"],
  })]),
]));
assert.deepEqual(receipt.buildEvidence, {
  sourcePath: "D:/fixture/app.e",
  sourceSha256,
  outputPath: "D:/fixture/app.exe",
  outputSha256,
  modulePaths: ["D:/modules/utility.ec"],
});

for (const [toolName, content] of [
  ["build_ecode_project", {
    success: true,
    source_path: "D:/fixture/project.e",
    output_path: "D:/fixture/project.exe",
    module_paths_used: ["D:/modules/project.ec"],
    compiled: {
      success: true,
      source_path: "D:/fixture/project.e",
      output_path: "D:/fixture/project.exe",
      input_sha256: sourceSha256,
      output_sha256: outputSha256,
    },
  }],
  ["finish_project_closed_loop", {
    success: true,
    source_path: "D:/fixture/closed-loop.e",
    output_path: "D:/fixture/closed-loop.exe",
    build: {
      module_paths_used: ["D:/modules/closed-loop.ec"],
      compiled: {
        success: true,
        source_path: "D:/fixture/closed-loop.e",
        output_path: "D:/fixture/closed-loop.exe",
        input_sha256: sourceSha256,
        output_sha256: outputSha256,
      },
    },
  }],
  ["closed_loop_build", {
    success: true,
    source_path: "D:/fixture/generated.e",
    input_sha256: sourceSha256,
    output_path: "D:/fixture/generated.exe",
    output_sha256: outputSha256,
    module_paths_used: ["D:/modules/generated.ec"],
  }],
]) {
  const evidenceReceipt = buildAgentVerificationReceipt(trace([
    step(0, [call("build", toolName)], [result("build", toolName, content)]),
  ]));
  assert.equal(evidenceReceipt.build, "passed", `${toolName} reports a successful build`);
  assert.deepEqual(evidenceReceipt.buildEvidence, {
    sourcePath: content.source_path,
    sourceSha256,
    outputPath: content.output_path,
    outputSha256,
    modulePaths: toolName === "finish_project_closed_loop"
      ? content.build.module_paths_used
      : content.module_paths_used,
  }, `${toolName} preserves compiler provenance`);
}

receipt = buildAgentVerificationReceipt(trace([
  step(0, [call("analysis", "analyze_ecode_project")], [result("analysis", "analyze_ecode_project", { coverage: { complete: false } })]),
]));
assert.deepEqual(receipt, { changedFiles: 0, build: "not-run", analysisCoverage: false });
assert.equal(buildAgentVerificationReceipt(trace([])), null);
console.log("PASS task receipt reports changes, build freshness, build failure, scan coverage and no-evidence cases");
