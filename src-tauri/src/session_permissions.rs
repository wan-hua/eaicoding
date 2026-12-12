//! Session/call permission boundary. DSH permission presets da0d984, MIT © 2026 DeepSeek.
//! The UI owns mode selection; tool arguments cannot select or enlarge a scope.
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{LazyLock, Mutex},
};

#[derive(Clone, Copy, Debug, PartialEq)]
enum Mode {
    ReadOnly,
    WorkspaceWrite,
    Full,
}
impl Mode {
    fn parse(value: &Value) -> Result<Self, String> {
        match value.as_str() {
            Some("read-only") => Ok(Self::ReadOnly),
            Some("workspace-write") => Ok(Self::WorkspaceWrite),
            Some("danger-full-access") => Ok(Self::Full),
            _ => Err("无效权限模式".into()),
        }
    }
}
struct Call {
    revision: u64,
    read_only: bool,
    unconfined: bool,
    approved: bool,
    tool: String,
    arguments: Value,
    paths: Vec<PathBuf>,
}
struct Scope {
    root: PathBuf,
    mode: Mode,
    revision: u64,
    calls: HashMap<String, Call>,
}
static SCOPES: LazyLock<Mutex<HashMap<String, Scope>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
fn field<'a>(value: &'a Value, key: &str) -> Result<&'a str, String> {
    value[key]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("缺少权限字段：{key}"))
}
fn canonical(path: &Path) -> Result<PathBuf, String> {
    match std::fs::canonicalize(path) {
        Ok(path) => Ok(path),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let parent = path.parent().ok_or_else(|| error.to_string())?;
            let name = path.file_name().ok_or_else(|| error.to_string())?;
            Ok(canonical(parent)?.join(name))
        }
        Err(error) => Err(error.to_string()),
    }
}
fn inside(path: &Path, root: &Path) -> bool {
    #[cfg(windows)]
    {
        PathBuf::from(path.to_string_lossy().to_lowercase())
            .starts_with(PathBuf::from(root.to_string_lossy().to_lowercase()))
    }
    #[cfg(not(windows))]
    {
        path.starts_with(root)
    }
}
fn resolved(root: &Path, value: &str) -> Result<PathBuf, String> {
    canonical(&root.join(value))
}

/// Mirror lifecycle before forwarding to Node. Native dispatch rechecks the same current revision.
pub fn prepare_runtime(input: &Value) -> Result<(), String> {
    let operation = input["operation"].as_str().unwrap_or_default();
    if !operation.starts_with("scope.") {
        return Ok(());
    }
    let id = field(input, "scopeId")?;
    let mut scopes = SCOPES.lock().map_err(|_| "权限表无法锁定")?;
    if operation == "scope.open" {
        let root = Path::new(field(input, "workspaceRoot")?);
        if !root.is_absolute() {
            return Err("工作区必须是绝对路径".into());
        }
        let root = canonical(root)?;
        if !root.is_dir() {
            return Err("工作区不是目录".into());
        }
        if scopes.contains_key(id) {
            return Err("权限作用域已存在".into());
        }
        let mode = if input["readOnly"] == true {
            Mode::ReadOnly
        } else {
            Mode::parse(
                input
                    .get("permissionMode")
                    .unwrap_or(&json!("danger-full-access")),
            )?
        };
        scopes.insert(
            id.into(),
            Scope {
                root,
                mode,
                revision: 1,
                calls: HashMap::new(),
            },
        );
        crate::agent_terminal::open_scope(id)?;
        return Ok(());
    }
    if operation == "scope.close" {
        scopes.remove(id);
        drop(scopes);
        crate::agent_terminal::close_scope(id)?;
        return Ok(());
    }
    if operation == "scope.update" {
        let mode = Mode::parse(&input["permissionMode"])?;
        let revision = {
            let scope = scopes.get_mut(id).ok_or("原生权限作用域已失效")?;
            if scope.mode == mode {
                return Ok(());
            }
            // Bump the revision and drop every call permit before any teardown so a
            // stale permit can never validate against the new mode.
            scope.mode = mode;
            scope.revision += 1;
            scope.calls.clear();
            scope.revision
        };
        // Terminal teardown revokes leases and then joins the PTY reader/waiter
        // threads (terminate_and_wait can wait seconds). Never run it while SCOPES
        // is held: the WebView2 IPC callback validates permissions synchronously
        // with the same mutex, so holding it here stalls the UI host thread.
        drop(scopes);
        crate::agent_terminal::close_scope(id)?;
        // A concurrent scope.close/scope.update may own the terminal registry now;
        // reopen only while this revision is still current. open_scope is a plain
        // registry insert, so the documented SCOPES -> TERMINALS order still holds.
        let scopes = SCOPES.lock().map_err(|_| "权限表无法锁定")?;
        if scopes
            .get(id)
            .is_some_and(|scope| scope.revision == revision && scope.mode == mode)
        {
            crate::agent_terminal::open_scope(id)?;
        }
        return Ok(());
    }
    let scope = scopes.get_mut(id).ok_or("原生权限作用域已失效")?;
    match operation {
        "scope.call.open" => {
            let call_id = field(input, "callId")?;
            if scope.calls.contains_key(call_id) {
                return Err("调用权限 ID 重复".into());
            }
            let read_only = input["readOnly"] == true;
            if scope.mode == Mode::ReadOnly && !read_only {
                return Err("只读模式禁止修改、导出、编译和命令".into());
            }
            let mut paths = Vec::new();
            if let Some(items) = input["paths"].as_array() {
                for item in items {
                    if item["write"] == true {
                        paths.push(resolved(&scope.root, field(item, "path")?)?);
                    }
                }
            }
            scope.calls.insert(
                call_id.into(),
                Call {
                    revision: scope.revision,
                    read_only,
                    unconfined: input["unconfined"] == true,
                    approved: false,
                    tool: field(input, "toolName")?.into(),
                    arguments: input["arguments"].clone(),
                    paths,
                },
            );
        }
        "scope.call.approve" => {
            let call = scope
                .calls
                .get_mut(field(input, "callId")?)
                .ok_or("调用批准已失效")?;
            if scope.mode == Mode::ReadOnly
                || call.revision != scope.revision
                || call.tool != field(input, "toolName")?
                || call.arguments != input["arguments"]
            {
                return Err("批准已失效或调用参数改变".into());
            }
            call.approved = true;
        }
        "scope.call.close" => {
            scope.calls.remove(field(input, "callId")?);
        }
        _ => {}
    }
    Ok(())
}

pub(crate) fn reset_terminals() -> Result<(), String> {
    let ids = {
        let scopes = SCOPES.lock().map_err(|_| "权限表无法锁定")?;
        scopes.keys().cloned().collect::<Vec<_>>()
    };
    for id in ids {
        // close_scope joins PTY threads, so SCOPES stays unlocked around it; the
        // reopen is a plain registry insert and re-checks that the scope still lives.
        crate::agent_terminal::close_scope(&id)?;
        let scopes = SCOPES.lock().map_err(|_| "权限表无法锁定")?;
        if scopes.contains_key(id.as_str()) {
            crate::agent_terminal::open_scope(&id)?;
        }
    }
    Ok(())
}

const READ_COMMANDS: &[&str] = &[
    "summarize_ecode_project_for_agent",
    "read_project_snapshot",
    "diff_project_snapshot",
    "read_text_file_for_agent",
    "list_workspace_directory",
    "scan_easy_language_env",
    "probe_easy_language_env",
    "collect_workspace_instructions",
    "search_jingyi_module_rust",
];
const WRITE_COMMANDS: &[&str] = &[
    "parse_efile",
    "inspect_support_library",
    "snapshot_project",
    "restore_project_snapshot",
    "write_text_file",
    "apply_text_patch_for_agent",
    "export_efile_to_ecode",
    "generate_efile_from_ecode",
    "generate_efile_from_code",
    "generate_gui_project",
    "compile_efile",
];

/// A tool permission authorizes only the native commands that its executor can
/// issue. Most tools map 1:1; the explicit aliases below cover wrappers and
/// compound workflow tools that intentionally invoke several native commands.
fn native_write_command_matches_tool(tool: &str, command: &str) -> bool {
    if tool == command {
        return true;
    }
    match tool {
        "save_text_file" => command == "write_text_file",
        "apply_search_replace" => command == "apply_text_patch_for_agent",
        "build_ecode_project" => {
            matches!(command, "generate_efile_from_ecode" | "compile_efile")
        }
        "build_original_efile_baseline" => matches!(
            command,
            "export_efile_to_ecode" | "generate_efile_from_ecode" | "compile_efile"
        ),
        "start_project_closed_loop" => matches!(
            command,
            "parse_efile"
                | "export_efile_to_ecode"
                | "generate_efile_from_ecode"
                | "compile_efile"
                | "snapshot_project"
                | "write_text_file"
        ),
        "finish_project_closed_loop" => matches!(
            command,
            "generate_efile_from_ecode" | "compile_efile" | "write_text_file"
        ),
        _ => false,
    }
}

fn payload_has_only_fields(payload: &Value, allowed: &[&str]) -> bool {
    payload.as_object().is_some_and(|object| {
        object.keys().all(|key| {
            matches!(key.as_str(), "agentPermission" | "requestId" | "request_id")
                || allowed.contains(&key.as_str())
        })
    })
}

fn save_text_file_payload_matches(call: &Call, payload: &Value) -> bool {
    payload_has_only_fields(
        payload,
        &["filePath", "content", "encoding", "expectedHash"],
    ) && payload.get("filePath").is_some()
        && payload.get("content").is_some()
        && payload.get("encoding").is_some()
        && payload.get("expectedHash").is_some()
        && payload["filePath"] == call.arguments["path"]
        && payload["content"] == call.arguments["content"]
        && payload["encoding"] == call.arguments["encoding"]
        && payload["expectedHash"] == call.arguments["expected_hash"]
}

fn strip_one_line_ending_start(value: &str) -> &str {
    value
        .strip_prefix("\r\n")
        .or_else(|| value.strip_prefix('\n'))
        .unwrap_or(value)
}

fn strip_one_line_ending_end(value: &str) -> &str {
    value
        .strip_suffix("\r\n")
        .or_else(|| value.strip_suffix('\n'))
        .unwrap_or(value)
}

fn parsed_search_replace_patch(text: &str) -> Option<(String, String, String)> {
    let path = text.lines().find_map(|line| {
        line.get(..5)
            .filter(|prefix| prefix.eq_ignore_ascii_case("PATH:"))
            .map(|_| line[5..].trim())
            .filter(|path| !path.is_empty())
    })?;
    let search_marker = "<<<<<<< SEARCH";
    let replace_marker = ">>>>>>> REPLACE";
    let search_start = text.find(search_marker)? + search_marker.len();
    let separator = text.find("=======")?;
    let replace_end = text.find(replace_marker)?;
    if !(search_start < separator && separator < replace_end) {
        return None;
    }
    let search = strip_one_line_ending_end(strip_one_line_ending_start(
        &text[search_start..separator],
    ));
    let replace_start = separator + "=======".len();
    let replace = strip_one_line_ending_end(strip_one_line_ending_start(
        &text[replace_start..replace_end],
    ));
    Some((path.to_owned(), search.to_owned(), replace.to_owned()))
}

fn apply_search_replace_payload_matches(call: &Call, payload: &Value) -> bool {
    let fields = if let Some(patch) = call.arguments["patch"]
        .as_str()
        .filter(|patch| !patch.trim().is_empty())
    {
        parsed_search_replace_patch(patch)
    } else {
        call.arguments["path"]
            .as_str()
            .map(str::trim)
            .filter(|path| !path.is_empty())
            .map(|path| {
                (
                    path.to_owned(),
                    call.arguments["search"]
                        .as_str()
                        .unwrap_or_default()
                        .to_owned(),
                    call.arguments["replace"]
                        .as_str()
                        .unwrap_or_default()
                        .to_owned(),
                )
            })
    };
    let Some((path, search, replace)) = fields else {
        return false;
    };
    let optional_text = |key: &str| {
        call.arguments[key]
            .as_str()
            .map(str::trim)
            .filter(|value| !value.is_empty())
    };
    payload_has_only_fields(
        payload,
        &["filePath", "search", "replace", "expectedHash", "encoding"],
    ) && ["filePath", "search", "replace", "expectedHash", "encoding"]
        .iter()
        .all(|key| payload.get(*key).is_some())
        && payload["filePath"] == path
        && payload["search"] == search
        && payload["replace"] == replace
        && payload["expectedHash"]
            .as_str()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            == optional_text("expected_hash")
        && payload["encoding"]
            .as_str()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            == optional_text("encoding")
}

fn direct_write_payload_matches(call: &Call, command: &str, payload: &Value) -> bool {
    match (call.tool.as_str(), command) {
        ("parse_efile", "parse_efile") => {
            let path = call.arguments["file_path"].as_str().map(str::trim);
            payload_has_only_fields(payload, &["filePath"])
                && payload.get("filePath").is_some()
                && path.is_some_and(|path| !path.is_empty() && payload["filePath"] == path)
        }
        ("inspect_support_library", "inspect_support_library") => {
            let fne_path = call.arguments["fne_path"].as_str().map(str::trim);
            let query = call.arguments["query"]
                .as_str()
                .map(str::trim)
                .filter(|value| !value.is_empty());
            let max_items = call.arguments["max_items"].as_u64();
            payload_has_only_fields(payload, &["fnePath", "query", "maxItems"])
                && payload.get("fnePath").is_some()
                && payload.get("query").is_some()
                && payload.get("maxItems").is_some()
                && fne_path.is_some_and(|path| !path.is_empty() && payload["fnePath"] == path)
                && payload["query"]
                    .as_str()
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                    == query
                && payload["maxItems"].as_u64() == max_items
        }
        _ => true,
    }
}

/// Commands whose permission payload is path-heavy. Their full check canonicalizes
/// every source/destination on disk, which must not happen inside the synchronous
/// Wry WebView2 IPC callback. Each name here must accept
/// `agent_permission: Option<Value>` and await [`check_invoke_deferred`] before any
/// lock, side effect or other command work; a name without that hand-off would be
/// an unvalidated bypass, so keep this list and those signatures in sync.
const DEFERRED_PATH_COMMANDS: &[&str] = &[
    "apply_batch_edit_for_agent",
    "write_text_file",
    "apply_text_patch_for_agent",
    "read_window_controls_for_agent",
    "edit_window_controls_for_agent",
    "agent_terminal_open",
];

/// Cheap dispatch gate for the synchronous IPC callback. Only an exact path-heavy
/// command name carrying a real permission object defers its full check to the
/// command body; every other case runs the complete check here, unchanged. A null
/// or non-object token is never deferred, so it cannot deserialize into `None` and
/// skip validation later.
pub fn check_dispatch(command: &str, payload: &Value) -> Result<(), String> {
    if DEFERRED_PATH_COMMANDS.contains(&command)
        && payload.get("agentPermission").is_some_and(Value::is_object)
    {
        return Ok(());
    }
    check_invoke(command, payload)
}

/// Runs the full [`check_invoke`] on a blocking thread so path canonicalization
/// never blocks the WebView2 message loop. Join failures are reported as errors,
/// never treated as success.
pub async fn check_invoke_deferred(command: &'static str, payload: Value) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || check_invoke(command, &payload))
        .await
        .map_err(|error| format!("permission_check_task_failed: {error}"))?
}

/// Serialize a typed command argument back into the camelCase JSON the IPC layer
/// received, dropping null-valued object keys. The tool arguments recorded in the
/// call permit omit absent optionals, and the full check compares values exactly.
pub fn json_without_nulls<T: serde::Serialize>(value: &T) -> Result<Value, String> {
    fn strip(value: Value) -> Value {
        match value {
            Value::Object(object) => Value::Object(
                object
                    .into_iter()
                    .filter(|(_, item)| !item.is_null())
                    .map(|(key, item)| (key, strip(item)))
                    .collect(),
            ),
            Value::Array(items) => Value::Array(items.into_iter().map(strip).collect()),
            other => other,
        }
    }
    serde_json::to_value(value)
        .map(strip)
        .map_err(|error| format!("permission_payload_invalid: {error}"))
}

pub fn check_invoke(command: &str, payload: &Value) -> Result<(), String> {
    let Some(permission) = payload.get("agentPermission") else {
        if command.starts_with("agent_terminal_") {
            return Err("Agent终端需要有效调用许可".into());
        }
        if matches!(command, "read_window_controls_for_agent" | "edit_window_controls_for_agent") {
            return Err("窗口控件工具需要有效调用许可".into());
        }
        return Ok(());
    };
    let scopes = SCOPES.lock().map_err(|_| "权限表无法锁定")?;
    let scope = scopes
        .get(field(permission, "scopeId")?)
        .ok_or("原生权限作用域已失效")?;
    let call = scope
        .calls
        .get(field(permission, "callId")?)
        .ok_or("原生调用权限已失效")?;
    if call.revision != scope.revision {
        return Err("权限已改变，原调用许可失效".into());
    }
    if command == "read_window_controls_for_agent" || command == "edit_window_controls_for_agent" {
        let path = Path::new(field(payload, "filePath")?);
        let approved_path = Path::new(field(&call.arguments, "path")?);
        if !path.is_absolute() || !approved_path.is_absolute() || canonical(path)? != canonical(approved_path)? {
            return Err("窗口控件文件与调用许可不匹配".into());
        }
        if command == "read_window_controls_for_agent" {
            if call.tool != "read_window_controls"
                || payload["selector"] != call.arguments["selector"]
                || payload["offset"].as_u64().unwrap_or(0) != call.arguments["offset"].as_u64().unwrap_or(0)
                || payload["limit"].as_u64().unwrap_or(100) != call.arguments["limit"].as_u64().unwrap_or(100)
            {
                return Err("窗口读取参数与调用许可不匹配".into());
            }
            return Ok(());
        }
        let preview = call.tool == "preview_window_control_edit";
        let dry_run = payload["dryRun"].as_bool().ok_or("缺少窗口编辑 dryRun")?;
        if (!preview && call.tool != "edit_window_controls")
            || (preview && !dry_run)
            || (!preview && call.arguments["dry_run"].as_bool().unwrap_or(false) != dry_run)
            || payload["expectedHash"] != call.arguments["expected_hash"]
            || payload["operations"] != call.arguments["operations"]
        {
            return Err("窗口编辑参数与调用许可不匹配".into());
        }
        if !dry_run {
            if scope.mode == Mode::ReadOnly || call.read_only {
                return Err("只读模式禁止修改窗口控件".into());
            }
            let target = canonical(path)?;
            if !call.paths.contains(&target) {
                return Err("窗口编辑目标与调用许可不匹配".into());
            }
            if scope.mode == Mode::WorkspaceWrite && !inside(&target, &scope.root) && !call.approved {
                return Err("本次窗口编辑超出工作区，需要用户批准".into());
            }
        }
        return Ok(());
    }
    if command == "apply_batch_edit_for_agent" {
        let preview = call.tool == "preview_batch_edit";
        let dry_run = payload["dryRun"].as_bool().unwrap_or(false);
        if (!preview && call.tool != "apply_batch_edit")
            || (preview && !dry_run)
            || call.arguments["edits"] != payload["edits"]
            || (!preview && call.arguments["dry_run"].as_bool().unwrap_or(false) != dry_run)
        {
            return Err("批量编辑参数与调用许可不匹配".into());
        }
        if !preview && (scope.mode == Mode::ReadOnly || call.read_only) {
            return Err("只读模式禁止批量编辑".into());
        }
        let edits = payload["edits"].as_array().ok_or("缺少批量编辑清单")?;
        for edit in edits {
            for key in ["path", "destination"] {
                let Some(value) = edit.get(key).filter(|v| !v.is_null()) else {
                    continue;
                };
                let path = Path::new(value.as_str().ok_or("批量编辑路径无效")?);
                if !path.is_absolute() {
                    return Err("权限调用需要绝对文件路径".into());
                }
                let target = canonical(path)?;
                if !preview && !call.paths.contains(&target) {
                    return Err("批量编辑目标与调用许可不匹配".into());
                }
                if !preview
                    && scope.mode == Mode::WorkspaceWrite
                    && !inside(&target, &scope.root)
                    && !call.approved
                {
                    return Err("本次写入超出工作区，需要用户批准".into());
                }
            }
        }
        return Ok(());
    }
    if let Some(tool) = command
        .strip_prefix("agent_")
        .filter(|tool| tool.starts_with("terminal_"))
    {
        if call.tool != tool || payload["scopeId"] != permission["scopeId"] {
            return Err("终端作用域或工具许可不匹配".into());
        }
        let fields: &[(&str, &str)] = match tool {
            "terminal_open" => &[
                ("executable", "executable"),
                ("args", "args"),
                ("cwd", "cwd"),
                ("cols", "cols"),
                ("rows", "rows"),
            ],
            "terminal_read" => &[
                ("terminalId", "terminal_id"),
                ("offset", "offset"),
                ("limit", "limit"),
            ],
            "terminal_write" => &[("terminalId", "terminal_id"), ("data", "data")],
            "terminal_close" => &[("terminalId", "terminal_id")],
            "terminal_list" => &[],
            _ => return Err("未知Agent终端操作".into()),
        };
        for (native, model) in fields {
            if payload[*native] != call.arguments[*model] {
                return Err(format!("终端参数与调用许可不匹配：{model}"));
            }
        }
        if tool == "terminal_open"
            && canonical(Path::new(field(payload, "workspaceRoot")?))? != scope.root
        {
            return Err("终端工作区与作用域不匹配".into());
        }
        if ["terminal_read", "terminal_list"].contains(&tool) {
            return Ok(());
        }
        if scope.mode == Mode::ReadOnly || call.read_only {
            return Err("只读模式禁止终端写操作".into());
        }
        if tool != "terminal_close"
            && scope.mode == Mode::WorkspaceWrite
            && !(call.approved && call.unconfined)
        {
            return Err("本次终端操作需要用户批准".into());
        }
        return Ok(());
    }
    if READ_COMMANDS.contains(&command) {
        return Ok(());
    }
    if !WRITE_COMMANDS.contains(&command) {
        return Err(format!("调用许可未授权原生命令：{command}"));
    }
    if !native_write_command_matches_tool(&call.tool, command) {
        return Err("原生命令与调用许可不匹配".into());
    }
    if scope.mode == Mode::ReadOnly || call.read_only {
        return Err("只读模式禁止原生写入、导出和编译".into());
    }
    if call.tool == "save_text_file" && !save_text_file_payload_matches(call, payload) {
        return Err("写入参数与调用许可不匹配".into());
    }
    if call.tool == "apply_search_replace"
        && !apply_search_replace_payload_matches(call, payload)
    {
        return Err("补丁参数与调用许可不匹配".into());
    }
    if !direct_write_payload_matches(call, command, payload) {
        return Err("原生命令参数与调用许可不匹配".into());
    }
    let safe_file_write = (command == "write_text_file" && call.tool == "save_text_file")
        || (command == "apply_text_patch_for_agent" && call.tool == "apply_search_replace");
    if scope.mode == Mode::WorkspaceWrite {
        if !safe_file_write && !(call.approved && call.unconfined) {
            return Err("本次原生构建或外部操作需要用户批准".into());
        }
        if safe_file_write {
            let path = Path::new(field(payload, "filePath")?);
            if !path.is_absolute() {
                return Err("权限调用需要绝对文件路径".into());
            }
            let target = canonical(path)?;
            if !call.paths.contains(&target) {
                return Err("写入目标与批准调用不匹配".into());
            }
            if !inside(&target, &scope.root) && !call.approved {
                return Err("本次写入超出工作区，需要用户批准".into());
            }
            if call.tool == "save_text_file" && call.arguments["content"] != payload["content"] {
                return Err("写入内容与批准调用不匹配".into());
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    struct ToolScope {
        id: String,
        root: PathBuf,
    }
    impl ToolScope {
        fn new(mode: &str) -> Self {
            let id = format!("agent-tool-permission-{:016x}", rand::random::<u64>());
            let root = std::env::temp_dir().join(&id);
            std::fs::create_dir(&root).unwrap();
            prepare_runtime(&json!({"operation":"scope.open","scopeId":id,"workspaceRoot":root,"permissionMode":mode})).unwrap();
            Self { id, root }
        }
        fn call(
            &self,
            id: &str,
            tool: &str,
            arguments: Value,
            read_only: bool,
            unconfined: bool,
            paths: Value,
        ) {
            prepare_runtime(&json!({"operation":"scope.call.open","scopeId":self.id,"callId":id,"toolName":tool,"arguments":arguments,"readOnly":read_only,"unconfined":unconfined,"paths":paths})).unwrap();
        }
        fn permission(&self, call: &str) -> Value {
            json!({"scopeId":self.id,"callId":call})
        }
    }
    impl Drop for ToolScope {
        fn drop(&mut self) {
            let _ = prepare_runtime(&json!({"operation":"scope.close","scopeId":self.id}));
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }
    #[test]
    fn batch_permissions_bind_every_edit_and_move_destination() {
        let scope = ToolScope::new("workspace-write");
        let source = scope.root.join("a.txt");
        let destination = scope.root.join("b.txt");
        let edits = json!([{"path":source,"operation":"move","expected_hash":"a".repeat(64),"destination":destination}]);
        scope.call(
            "batch",
            "apply_batch_edit",
            json!({"edits":edits}),
            false,
            false,
            json!([{"path":source,"write":true},{"path":destination,"write":true}]),
        );
        let payload =
            json!({"agentPermission":scope.permission("batch"),"edits":edits,"dryRun":false});
        check_invoke("apply_batch_edit_for_agent", &payload).unwrap();
        for key in ["path", "destination", "expected_hash", "operation"] {
            let mut changed = payload.clone();
            changed["edits"][0][key] = json!("different");
            assert!(check_invoke("apply_batch_edit_for_agent", &changed).is_err());
        }
        scope.call(
            "missing-destination",
            "apply_batch_edit",
            json!({"edits":edits}),
            false,
            false,
            json!([{"path":source,"write":true}]),
        );
        let mut missing = payload.clone();
        missing["agentPermission"] = scope.permission("missing-destination");
        assert!(check_invoke("apply_batch_edit_for_agent", &missing).is_err());
        let mut changed = payload.clone();
        changed["dryRun"] = json!(true);
        assert!(check_invoke("apply_batch_edit_for_agent", &changed).is_err());
    }
    #[test]
    fn batch_preview_is_readonly_and_cannot_turn_into_commit() {
        let scope = ToolScope::new("read-only");
        let edits =
            json!([{"path":scope.root.join("new.txt"),"operation":"create","content":"preview"}]);
        scope.call(
            "preview",
            "preview_batch_edit",
            json!({"edits":edits}),
            true,
            false,
            json!([]),
        );
        let mut payload =
            json!({"agentPermission":scope.permission("preview"),"edits":edits,"dryRun":true});
        check_invoke("apply_batch_edit_for_agent", &payload).unwrap();
        payload["dryRun"] = json!(false);
        assert!(check_invoke("apply_batch_edit_for_agent", &payload).is_err());
    }
    #[test]
    fn deferred_path_dispatch_still_rejects_unapproved_canonical_paths() {
        let scope = ToolScope::new("workspace-write");
        let source = scope.root.join("a.txt");
        let destination = scope.root.join("b.txt");
        let edits = json!([{"path":source,"operation":"move","expected_hash":"a".repeat(64),"destination":destination}]);
        scope.call(
            "batch",
            "apply_batch_edit",
            json!({"edits":edits}),
            false,
            false,
            json!([{"path":source,"write":true},{"path":destination,"write":true}]),
        );
        let payload =
            json!({"agentPermission":scope.permission("batch"),"edits":edits,"dryRun":false});
        // Dispatch defers this exact path-heavy command, and the full check passes.
        check_dispatch("apply_batch_edit_for_agent", &payload).unwrap();
        check_invoke("apply_batch_edit_for_agent", &payload).unwrap();
        // A payload whose edits differ from the approved plan is rejected before
        // canonicalization, so the deferred path cannot smuggle another destination.
        let mut swapped = payload.clone();
        swapped["edits"][0]["destination"] = json!(scope.root.join("outside.txt"));
        assert_eq!(
            check_invoke("apply_batch_edit_for_agent", &swapped).unwrap_err(),
            "批量编辑参数与调用许可不匹配"
        );
        // The permit binds the plan, so the canonical destination check is reached
        // when a permit approves only the source: same edits, destination outside
        // the approved path list. Deterministic, no timing involved.
        scope.call(
            "batch-source-only",
            "apply_batch_edit",
            json!({"edits":payload["edits"]}),
            false,
            false,
            json!([{"path":source,"write":true}]),
        );
        let mut unapproved = payload.clone();
        unapproved["agentPermission"] = scope.permission("batch-source-only");
        assert_eq!(
            check_invoke("apply_batch_edit_for_agent", &unapproved).unwrap_err(),
            "批量编辑目标与调用许可不匹配"
        );
        // The deferred helper surfaces the same rejection off the IPC thread.
        assert_eq!(
            tauri::async_runtime::block_on(check_invoke_deferred(
                "apply_batch_edit_for_agent",
                unapproved.clone()
            ))
            .unwrap_err(),
            "批量编辑目标与调用许可不匹配"
        );
        // A plan whose own destination is not absolute fails the canonical preflight.
        let relative_edits = json!([{"path":source,"operation":"move","expected_hash":"a".repeat(64),"destination":"relative.txt"}]);
        scope.call(
            "batch-relative",
            "apply_batch_edit",
            json!({"edits":relative_edits}),
            false,
            false,
            json!([{"path":source,"write":true}]),
        );
        let relative = json!({"agentPermission":scope.permission("batch-relative"),"edits":relative_edits,"dryRun":false});
        assert_eq!(
            check_invoke("apply_batch_edit_for_agent", &relative).unwrap_err(),
            "权限调用需要绝对文件路径"
        );
    }

    #[test]
    fn dispatch_bypass_is_limited_to_exact_commands_and_real_tokens() {
        let scope = ToolScope::new("workspace-write");
        let path = scope.root.join("output.txt");
        scope.call(
            "save",
            "save_text_file",
            json!({"path":path,"content":"approved"}),
            false,
            false,
            json!([{"path":path,"write":true}]),
        );
        let payload = json!({"agentPermission":scope.permission("save"),"filePath":path,"content":"approved","encoding":null,"expectedHash":null});
        check_dispatch("write_text_file", &payload).unwrap();
        // The deferral is command-exact: the same valid token cannot carry another
        // native write through the dispatch gate.
        assert!(check_dispatch("compile_efile", &payload).is_err());
        // Without a token the synchronous check is unchanged, including commands
        // that always require a permit.
        assert!(
            check_dispatch("read_window_controls_for_agent", &json!({"filePath":path})).is_err()
        );
        assert!(check_dispatch("agent_terminal_open", &json!({"scopeId":scope.id})).is_err());
        check_dispatch("write_text_file", &json!({"filePath":path,"content":"ui"})).unwrap();
        // A null or non-object token is never deferred, so it cannot deserialize
        // into None inside the command and skip the full check.
        for invalid in [json!(null), json!("token"), json!(["scopeId"]), json!(7)] {
            let denied = json!({"agentPermission":invalid,"filePath":path,"content":"approved","encoding":null,"expectedHash":null});
            assert!(
                check_dispatch("write_text_file", &denied).is_err(),
                "{invalid}"
            );
            assert!(
                check_invoke("write_text_file", &denied).is_err(),
                "{invalid}"
            );
        }
    }

    #[test]
    fn terminal_calls_require_exact_scope_fields_and_current_approval() {
        let scope = ToolScope::new("workspace-write");
        let args = json!({"executable":"powershell.exe","args":["-NoProfile"],"cols":80});
        scope.call(
            "open",
            "terminal_open",
            args.clone(),
            false,
            true,
            json!([]),
        );
        let payload = json!({"agentPermission":scope.permission("open"),"scopeId":scope.id,"workspaceRoot":scope.root,"executable":"powershell.exe","args":["-NoProfile"],"cwd":null,"cols":80,"rows":null});
        assert!(check_invoke("agent_terminal_open", &payload).is_err());
        prepare_runtime(&json!({"operation":"scope.call.approve","scopeId":scope.id,"callId":"open","toolName":"terminal_open","arguments":args})).unwrap();
        check_invoke("agent_terminal_open", &payload).unwrap();
        for (key, value) in [
            ("scopeId", json!("foreign")),
            ("cols", json!(90)),
            ("workspaceRoot", json!(std::env::temp_dir())),
        ] {
            let mut changed = payload.clone();
            changed[key] = value;
            assert!(check_invoke("agent_terminal_open", &changed).is_err());
        }
        assert!(check_invoke("agent_terminal_list", &json!({"scopeId":scope.id})).is_err());
        scope.call(
            "read",
            "terminal_read",
            json!({"terminal_id":"opaque","limit":32}),
            true,
            false,
            json!([]),
        );
        check_invoke("agent_terminal_read", &json!({"agentPermission":scope.permission("read"),"scopeId":scope.id,"terminalId":"opaque","offset":null,"limit":32})).unwrap();
        prepare_runtime(
            &json!({"operation":"scope.update","scopeId":scope.id,"permissionMode":"read-only"}),
        )
        .unwrap();
        assert!(check_invoke("agent_terminal_open", &payload).is_err());
        scope.call("list", "terminal_list", json!({}), true, false, json!([]));
        check_invoke(
            "agent_terminal_list",
            &json!({"agentPermission":scope.permission("list"),"scopeId":scope.id}),
        )
        .unwrap();
    }
    #[test]
    fn window_edit_permissions_bind_the_entire_plan_in_every_mode() {
        for mode in ["workspace-write", "danger-full-access"] {
            let scope = ToolScope::new(mode);
            let source = scope.root.join("window.xml");
            let operations = json!([{"op":"delete","target":{"name":"B"}}]);
            let args = json!({"path":source,"expected_hash":"a".repeat(64),"operations":operations});
            scope.call("edit", "edit_window_controls", args.clone(), false, false, json!([{"path":source,"write":true}]));
            let payload = json!({"agentPermission":scope.permission("edit"),"filePath":source,"expectedHash":"a".repeat(64),"operations":operations,"dryRun":false});
            check_invoke("edit_window_controls_for_agent", &payload).unwrap();
            for (key,value) in [
                ("filePath", json!(scope.root.join("other.xml"))),
                ("expectedHash", json!("b".repeat(64))),
                ("operations", json!([{"op":"delete","target":{"name":"other"}}])),
                ("dryRun", json!(true)),
            ] {
                let mut changed = payload.clone(); changed[key] = value;
                assert!(check_invoke("edit_window_controls_for_agent", &changed).is_err(), "{key}");
            }
            scope.call("unplanned", "edit_window_controls", args, false, false, json!([]));
            let mut no_path = payload.clone(); no_path["agentPermission"] = scope.permission("unplanned");
            assert!(check_invoke("edit_window_controls_for_agent", &no_path).is_err());
            prepare_runtime(&json!({"operation":"scope.update","scopeId":scope.id,"permissionMode":"read-only"})).unwrap();
            assert!(check_invoke("edit_window_controls_for_agent", &payload).is_err());
        }
    }

    #[test]
    fn window_preview_and_read_cannot_be_reused_for_a_write() {
        for command in ["read_window_controls_for_agent", "edit_window_controls_for_agent"] {
            assert!(check_invoke(command, &json!({})).is_err());
        }
        let scope = ToolScope::new("read-only");
        let source = scope.root.join("window.xml");
        let operations = json!([{"op":"delete","target":{"name":"B"}}]);
        let args = json!({"path":source,"expected_hash":"a".repeat(64),"operations":operations});
        scope.call("preview", "preview_window_control_edit", args, true, false, json!([]));
        let mut payload = json!({"agentPermission":scope.permission("preview"),"filePath":source,"expectedHash":"a".repeat(64),"operations":operations,"dryRun":true});
        check_invoke("edit_window_controls_for_agent", &payload).unwrap();
        payload["dryRun"] = json!(false);
        assert!(check_invoke("edit_window_controls_for_agent", &payload).is_err());
        scope.call("read", "read_window_controls", json!({"path":source}), true, false, json!([]));
        let read = json!({"agentPermission":scope.permission("read"),"filePath":source,"selector":null,"offset":0,"limit":100});
        check_invoke("read_window_controls_for_agent", &read).unwrap();
        let mut changed = read.clone(); changed["selector"] = json!({"name":"other"});
        assert!(check_invoke("read_window_controls_for_agent", &changed).is_err());
        payload["agentPermission"] = scope.permission("read");
        assert!(check_invoke("edit_window_controls_for_agent", &payload).is_err());
    }

    #[test]
    fn external_window_write_requires_the_same_approved_plan() {
        let scope = ToolScope::new("workspace-write");
        let source = scope.root.parent().unwrap().join(format!("{}.xml",scope.id));
        let args = json!({"path":source,"expected_hash":"a".repeat(64),"operations":[{"op":"delete","target":{"name":"B"}}]});
        scope.call("external", "edit_window_controls", args.clone(), false, false, json!([{"path":source,"write":true}]));
        let payload = json!({"agentPermission":scope.permission("external"),"filePath":source,"expectedHash":args["expected_hash"],"operations":args["operations"],"dryRun":false});
        assert!(check_invoke("edit_window_controls_for_agent", &payload).is_err());
        prepare_runtime(&json!({"operation":"scope.call.approve","scopeId":scope.id,"callId":"external","toolName":"edit_window_controls","arguments":args})).unwrap();
        check_invoke("edit_window_controls_for_agent", &payload).unwrap();
    }

    #[test]
    fn native_scope_revision_and_arguments_are_enforced() {
        let temp = std::env::current_dir().unwrap().join(format!(
            "../.tmp/permission-native-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(temp.parent().unwrap()).unwrap();
        std::fs::create_dir(&temp).unwrap();
        let root = canonical(&temp).unwrap();
        let scope = "native-permission-fixture";
        let path = root.join("output.txt");
        let args = json!({"path":path,"content":"approved"});
        prepare_runtime(&json!({"operation":"scope.open","scopeId":scope,"workspaceRoot":root,"permissionMode":"workspace-write"})).unwrap();
        let call = json!({"operation":"scope.call.open","scopeId":scope,"callId":"one","toolName":"save_text_file","arguments":args,"readOnly":false,"unconfined":false,"paths":[{"path":path,"write":true}]});
        prepare_runtime(&call).unwrap();
        let payload = json!({"agentPermission":{"scopeId":scope,"callId":"one"},"filePath":path,"content":"approved","encoding":null,"expectedHash":null});
        check_invoke("write_text_file", &payload).unwrap();
        let mut changed = payload.clone();
        changed["content"] = json!("different");
        assert!(check_invoke("write_text_file", &changed).is_err());
        assert!(check_invoke("compile_efile", &payload).is_err());
        assert!(check_invoke("parse_efile", &payload).is_err());
        let outside = root.parent().unwrap().join("permission-native-outside.txt");
        let outside_args = json!({"path":outside,"content":"outside"});
        prepare_runtime(&json!({"operation":"scope.call.open","scopeId":scope,"callId":"external","toolName":"save_text_file","arguments":outside_args,"readOnly":false,"unconfined":false,"paths":[{"path":outside,"write":true}]})).unwrap();
        let outside_payload = json!({"agentPermission":{"scopeId":scope,"callId":"external"},"filePath":outside,"content":"outside","encoding":null,"expectedHash":null});
        assert!(check_invoke("write_text_file", &outside_payload).is_err());
        assert!(prepare_runtime(&json!({"operation":"scope.call.approve","scopeId":scope,"callId":"external","toolName":"save_text_file","arguments":{"path":outside,"content":"changed"}})).is_err());
        prepare_runtime(&json!({"operation":"scope.call.approve","scopeId":scope,"callId":"external","toolName":"save_text_file","arguments":outside_args})).unwrap();
        check_invoke("write_text_file", &outside_payload).unwrap();
        prepare_runtime(
            &json!({"operation":"scope.call.close","scopeId":scope,"callId":"external"}),
        )
        .unwrap();
        assert!(check_invoke("write_text_file", &outside_payload).is_err());
        prepare_runtime(
            &json!({"operation":"scope.update","scopeId":scope,"permissionMode":"read-only"}),
        )
        .unwrap();
        assert!(check_invoke("write_text_file", &payload).is_err());
        assert!(prepare_runtime(&json!({"operation":"scope.call.approve","scopeId":scope,"callId":"one","toolName":"save_text_file","arguments":args})).is_err());
        prepare_runtime(&json!({"operation":"scope.close","scopeId":scope})).unwrap();
        assert!(!SCOPES.lock().unwrap().contains_key(scope));
        assert_eq!(
            check_invoke("read_text_file_for_agent", &payload).unwrap_err(),
            "原生权限作用域已失效"
        );
        prepare_runtime(&json!({"operation":"scope.close","scopeId":scope})).unwrap();
        std::fs::remove_dir_all(temp).unwrap();
    }

    #[test]
    fn native_write_permission_binds_command_and_full_save_payload() {
        let scope = ToolScope::new("danger-full-access");
        let path = scope.root.join("output.txt");
        let args = json!({
            "path":path,
            "content":"approved",
            "expected_hash":"before",
            "encoding":"utf-8"
        });
        scope.call(
            "save",
            "save_text_file",
            args.clone(),
            false,
            false,
            json!([{"path":path,"write":true}]),
        );
        prepare_runtime(&json!({
            "operation":"scope.call.approve",
            "scopeId":scope.id,
            "callId":"save",
            "toolName":"save_text_file",
            "arguments":args
        }))
        .unwrap();

        let payload = json!({
            "agentPermission":scope.permission("save"),
            "filePath":path,
            "content":"approved",
            "expectedHash":"before",
            "encoding":"utf-8"
        });
        check_invoke("write_text_file", &payload).unwrap();

        // Even a fully approved token from a write tool cannot be replayed as a
        // different native write command in full-access mode.
        assert!(check_invoke("compile_efile", &payload).is_err());

        for (key, value) in [
            ("filePath", json!(scope.root.join("other.txt"))),
            ("content", json!("changed")),
            ("expectedHash", json!("different")),
            ("encoding", json!("gbk")),
        ] {
            let mut changed = payload.clone();
            changed[key] = value;
            assert!(check_invoke("write_text_file", &changed).is_err(), "{key}");
        }
        let mut extra = payload.clone();
        extra["requestId"] = json!("transport-only");
        check_invoke("write_text_file", &extra).unwrap();
        extra["unexpected"] = json!(true);
        assert!(check_invoke("write_text_file", &extra).is_err());
    }

    #[test]
    fn native_search_replace_permission_binds_command_and_patch_payload() {
        let scope = ToolScope::new("danger-full-access");
        let path = scope.root.join("patch.txt");
        let patch = format!(
            "PATH: {}\n<<<<<<< SEARCH\nbefore\n=======\nafter\n>>>>>>> REPLACE",
            path.display()
        );
        let args = json!({
            "patch":patch,
            "expected_hash":"a".repeat(64),
            "encoding":"utf-8"
        });
        scope.call(
            "patch",
            "apply_search_replace",
            args,
            false,
            false,
            json!([{"path":path,"write":true}]),
        );
        let payload = json!({
            "agentPermission":scope.permission("patch"),
            "filePath":path,
            "search":"before",
            "replace":"after",
            "expectedHash":"a".repeat(64),
            "encoding":"utf-8"
        });
        check_invoke("apply_text_patch_for_agent", &payload).unwrap();
        assert!(check_invoke("write_text_file", &payload).is_err());
        for (key, value) in [
            ("filePath", json!(scope.root.join("other.txt"))),
            ("search", json!("changed")),
            ("replace", json!("changed")),
            ("expectedHash", json!("b".repeat(64))),
            ("encoding", json!("gbk")),
        ] {
            let mut changed = payload.clone();
            changed[key] = value;
            assert!(check_invoke("apply_text_patch_for_agent", &changed).is_err(), "{key}");
        }
        let mut extra = payload.clone();
        extra["unexpected"] = json!(true);
        assert!(check_invoke("apply_text_patch_for_agent", &extra).is_err());
    }

    #[test]
    fn main_webview_native_commands_without_agent_permission_remain_compatible() {
        check_invoke("write_text_file", &json!({"filePath":"C:/ui.txt","content":"ui"}))
            .unwrap();
        check_invoke("compile_efile", &json!({})).unwrap();
        assert!(check_invoke("agent_terminal_open", &json!({})).is_err());
        assert!(check_invoke("read_window_controls_for_agent", &json!({})).is_err());
        assert!(check_invoke("edit_window_controls_for_agent", &json!({})).is_err());
    }
}
