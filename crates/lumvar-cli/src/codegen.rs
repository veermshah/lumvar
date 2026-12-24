//! `lumvar generate --lang python|ts`: compile-checked typed client wrappers
//! backed by `lumvar run --rpc` (NDJSON stdio tool bridge).

use crate::policy::{load_policy, PolicyArgs};
use lumvar_syntax::diag::render_all;
use lumvar_syntax::Source;
use lumvar_types::flow::{analyze_with, ToolLabels};
use lumvar_types::{Checked, Ty};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum GenLang {
    Python,
    Ts,
}

fn contains_non_boundary_ty(ck: &Checked, ty: &Ty) -> bool {
    match ty {
        Ty::Ctx { .. } | Ty::Tensor { .. } | Ty::Format(_) | Ty::Error => true,
        Ty::List(e, _) => contains_non_boundary_ty(ck, e),
        Ty::Tuple(ts) => ts.iter().any(|t| contains_non_boundary_ty(ck, t)),
        Ty::Record(n) => ck.schemas.get(n).map(|fs| fs.iter().any(|(_, ft)| contains_non_boundary_ty(ck, ft))).unwrap_or(false),
        Ty::Str(_) | Ty::Int | Ty::Float | Ty::Bool | Ty::Unit => false,
    }
}

fn sanitize_ident(s: &str) -> String {
    let mut out = String::new();
    for ch in s.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() || out.chars().next().is_some_and(|c| c.is_ascii_digit()) {
        out.insert(0, '_');
    }
    out
}

fn module_name(path: &Path) -> String {
    let stem = path.file_stem().map(|s| s.to_string_lossy().to_string()).unwrap_or_else(|| "agent".into());
    sanitize_ident(&stem)
}

fn to_pascal(s: &str) -> String {
    s.split('_')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let mut cs = p.chars();
            match cs.next() {
                Some(c) => c.to_ascii_uppercase().to_string() + cs.as_str(),
                None => String::new(),
            }
        })
        .collect()
}

fn to_camel(s: &str) -> String {
    let p = to_pascal(s);
    let mut cs = p.chars();
    match cs.next() {
        Some(c) => c.to_ascii_lowercase().to_string() + cs.as_str(),
        None => String::new(),
    }
}

fn security_comment(t: &ToolLabels) -> String {
    let mut tags = Vec::new();
    if t.privileged.value {
        tags.push("@privileged");
    }
    if t.egress.value {
        tags.push("@egress");
    }
    if t.returns_untrusted.value {
        tags.push("returns untrusted");
    } else {
        tags.push("returns trusted");
    }
    if t.returns_secret.value {
        tags.push("@secret");
    }
    tags.join(", ")
}

fn rel_path_string(from_dir: &Path, target: &Path) -> String {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let abs_from = if from_dir.is_absolute() { from_dir.to_path_buf() } else { cwd.join(from_dir) };
    let abs_target = if target.is_absolute() { target.to_path_buf() } else { cwd.join(target) };
    let abs_from = abs_from.canonicalize().unwrap_or(abs_from);
    let abs_target = abs_target.canonicalize().unwrap_or(abs_target);
    let fc: Vec<_> = abs_from.components().collect();
    let tc: Vec<_> = abs_target.components().collect();
    let mut common = 0;
    while common < fc.len() && common < tc.len() && fc[common] == tc[common] {
        common += 1;
    }
    let mut parts: Vec<String> = Vec::new();
    for _ in common..fc.len() {
        parts.push("..".into());
    }
    for c in &tc[common..] {
        parts.push(c.as_os_str().to_string_lossy().to_string());
    }
    if parts.is_empty() {
        abs_target.to_string_lossy().replace('\\', "/")
    } else {
        parts.join("/")
    }
}

fn py_escape(s: &str) -> String {
    serde_json::to_string(s).unwrap()
}

fn py_type(ty: &Ty) -> String {
    match ty {
        Ty::Str(_) => "str".into(),
        Ty::Int => "int".into(),
        Ty::Float => "float".into(),
        Ty::Bool => "bool".into(),
        Ty::Unit => "None".into(),
        Ty::Record(n) => n.clone(),
        Ty::List(e, _) => format!("list[{}]", py_type(e)),
        Ty::Tuple(ts) => format!("tuple[{}]", ts.iter().map(py_type).collect::<Vec<_>>().join(", ")),
        _ => "Any".into(),
    }
}

fn py_from_json(ty: &Ty, expr: &str) -> String {
    match ty {
        Ty::Record(n) => format!("{n}.from_dict({expr})"),
        Ty::List(e, _) => format!("[{} for _item in ({expr})]", py_from_json(e, "_item")),
        Ty::Tuple(ts) => {
            let items: Vec<String> = ts.iter().enumerate().map(|(i, t)| py_from_json(t, &format!("({expr})[{i}]"))).collect();
            format!("({})", items.join(", "))
        }
        Ty::Unit => "None".into(),
        _ => expr.to_string(),
    }
}

fn ts_type(ty: &Ty) -> String {
    match ty {
        Ty::Str(_) => "string".into(),
        Ty::Int | Ty::Float => "number".into(),
        Ty::Bool => "boolean".into(),
        Ty::Unit => "null".into(),
        Ty::Record(n) => n.clone(),
        Ty::List(e, _) => format!("{}[]", ts_type(e)),
        Ty::Tuple(ts) => format!("[{}]", ts.iter().map(ts_type).collect::<Vec<_>>().join(", ")),
        _ => "unknown".into(),
    }
}

const PY_RUNTIME: &str = r#""""Zero-dependency runtime bridge for generated Lumvar Python clients.

Invokes the local `lumvar` binary via `lumvar run --rpc` (bidirectional NDJSON
over stdio) so host Python functions (sync or async) handle tool calls directly
with full access to DB pools, auth context, and test fakes.
"""
from __future__ import annotations

import asyncio
import dataclasses
import inspect
import json
import os
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Generic, Mapping, Optional, Sequence, TypeVar

T = TypeVar("T")


class LumvarError(RuntimeError):
    """Raised when a Lumvar program fails closed or a tool raises an error."""

    def __init__(self, message: str, at: Optional[dict[str, Any]] = None, output: Optional[list[str]] = None):
        super().__init__(message)
        self.at = at
        self.output = output or []


@dataclass
class RunResult(Generic[T]):
    result: T
    output: list[str]
    tool_calls: list[dict[str, Any]]
    stats: dict[str, Any]
    planned: Optional[dict[str, Any]]
    engine: str


def _resolve_cmd() -> list[str]:
    override = os.environ.get("LUMVAR_BIN")
    if override:
        return [override]
    found = shutil.which("lumvar")
    if found:
        return [found]
    return [sys.executable, "-m", "lumvar"]


def _to_jsonable(value: Any) -> Any:
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return dataclasses.asdict(value)
    if isinstance(value, (list, tuple)):
        return [_to_jsonable(v) for v in value]
    if isinstance(value, dict):
        return {str(k): _to_jsonable(v) for k, v in value.items()}
    return value


def _build_args(
    program_path: str | Path,
    entry: str,
    args_dict: dict[str, Any],
    *,
    engine: str = "sim",
    model: Optional[str] = None,
    endpoint: Optional[str] = None,
    dialect: Optional[str] = None,
    mock_tools: bool = False,
    policy: Optional[str | Path] = None,
    require_policy: bool = False,
    extra_args: Optional[Sequence[str]] = None,
) -> list[str]:
    cmd = _resolve_cmd() + [
        "run",
        str(program_path),
        "--entry",
        entry,
        "--rpc",
        "--engine",
        engine,
        "--args-json",
        json.dumps(_to_jsonable(args_dict)),
    ]
    if model:
        cmd += ["--model", model]
    if endpoint:
        cmd += ["--endpoint", endpoint]
    if dialect:
        cmd += ["--dialect", dialect]
    if mock_tools:
        cmd.append("--mock-tools")
    if policy:
        cmd += ["--policy", str(policy)]
    if require_policy:
        cmd.append("--require-policy")
    if extra_args:
        cmd.extend(extra_args)
    return cmd


def _lookup_tool(tools: Any, name: str) -> Optional[Callable[..., Any]]:
    if tools is None:
        return None
    if isinstance(tools, Mapping):
        return tools.get(name)
    return getattr(tools, name, None)


def _decode_done(done: dict[str, Any], decode: Callable[[Any], T]) -> RunResult[T]:
    if not done.get("ok"):
        raise LumvarError(
            done.get("runtime_error") or "lumvar run failed",
            at=done.get("at"),
            output=done.get("output"),
        )
    return RunResult(
        result=decode(done.get("result")),
        output=list(done.get("output") or []),
        tool_calls=list(done.get("tool_calls") or []),
        stats=dict(done.get("stats") or {}),
        planned=done.get("planned"),
        engine=str(done.get("engine") or ""),
    )


def run_rpc(
    program_path: str | Path,
    entry: str,
    args_dict: dict[str, Any],
    *,
    tools: Any = None,
    approve: Optional[Callable[[str, Any], Any]] = None,
    decode: Callable[[Any], T] = lambda x: x,
    engine: str = "sim",
    model: Optional[str] = None,
    endpoint: Optional[str] = None,
    dialect: Optional[str] = None,
    mock_tools: bool = False,
    policy: Optional[str | Path] = None,
    require_policy: bool = False,
    extra_args: Optional[Sequence[str]] = None,
) -> RunResult[T]:
    cmd = _build_args(
        program_path,
        entry,
        args_dict,
        engine=engine,
        model=model,
        endpoint=endpoint,
        dialect=dialect,
        mock_tools=mock_tools,
        policy=policy,
        require_policy=require_policy,
        extra_args=extra_args,
    )
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        bufsize=1,
    )
    assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
    done: Optional[dict[str, Any]] = None
    try:
        for line in proc.stdout:
            line = line.strip()
            if not line:
                continue
            msg = json.loads(line)
            if msg.get("type") == "tool_call":
                call_id = msg["id"]
                name = msg["tool"]
                fn = _lookup_tool(tools, name)
                if fn is None:
                    reply = {"type": "tool_result", "id": call_id, "ok": False, "error": f"tool `{name}` is not bound in host Python client"}
                else:
                    try:
                        val = fn(**(msg.get("args") or {}))
                        if inspect.isawaitable(val):
                            reply = {"type": "tool_result", "id": call_id, "ok": False, "error": f"tool `{name}` is async; call the async wrapper `a{entry}(...)` instead"}
                        else:
                            reply = {"type": "tool_result", "id": call_id, "ok": True, "value": _to_jsonable(val)}
                    except Exception as exc:
                        reply = {"type": "tool_result", "id": call_id, "ok": False, "error": str(exc)}
                proc.stdin.write(json.dumps(reply) + "\n")
                proc.stdin.flush()
            elif msg.get("type") == "approve_request":
                req_id = msg["id"]
                if approve is None:
                    reply = {"type": "approve_result", "id": req_id, "approved": False}
                else:
                    try:
                        ok = bool(approve(msg.get("prompt", ""), msg.get("value")))
                    except Exception:
                        ok = False
                    reply = {"type": "approve_result", "id": req_id, "approved": ok}
                proc.stdin.write(json.dumps(reply) + "\n")
                proc.stdin.flush()
            elif msg.get("type") == "done":
                done = msg
                break
        proc.stdin.close()
        stderr = proc.stderr.read()
        code = proc.wait()
        if done is None:
            raise LumvarError(stderr.strip() or f"lumvar exited with code {code}")
        return _decode_done(done, decode)
    except Exception:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        raise


async def arun_rpc(
    program_path: str | Path,
    entry: str,
    args_dict: dict[str, Any],
    *,
    tools: Any = None,
    approve: Optional[Callable[[str, Any], Any]] = None,
    decode: Callable[[Any], T] = lambda x: x,
    engine: str = "sim",
    model: Optional[str] = None,
    endpoint: Optional[str] = None,
    dialect: Optional[str] = None,
    mock_tools: bool = False,
    policy: Optional[str | Path] = None,
    require_policy: bool = False,
    extra_args: Optional[Sequence[str]] = None,
) -> RunResult[T]:
    cmd = _build_args(
        program_path,
        entry,
        args_dict,
        engine=engine,
        model=model,
        endpoint=endpoint,
        dialect=dialect,
        mock_tools=mock_tools,
        policy=policy,
        require_policy=require_policy,
        extra_args=extra_args,
    )
    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
    done: Optional[dict[str, Any]] = None
    try:
        while True:
            raw = await proc.stdout.readline()
            if not raw:
                break
            line = raw.decode("utf-8").strip()
            if not line:
                continue
            msg = json.loads(line)
            if msg.get("type") == "tool_call":
                call_id = msg["id"]
                name = msg["tool"]
                fn = _lookup_tool(tools, name)
                if fn is None:
                    reply = {"type": "tool_result", "id": call_id, "ok": False, "error": f"tool `{name}` is not bound in host Python client"}
                else:
                    try:
                        val = fn(**(msg.get("args") or {}))
                        if inspect.isawaitable(val):
                            val = await val
                        reply = {"type": "tool_result", "id": call_id, "ok": True, "value": _to_jsonable(val)}
                    except Exception as exc:
                        reply = {"type": "tool_result", "id": call_id, "ok": False, "error": str(exc)}
                proc.stdin.write((json.dumps(reply) + "\n").encode("utf-8"))
                await proc.stdin.drain()
            elif msg.get("type") == "approve_request":
                req_id = msg["id"]
                if approve is None:
                    reply = {"type": "approve_result", "id": req_id, "approved": False}
                else:
                    try:
                        res = approve(msg.get("prompt", ""), msg.get("value"))
                        if inspect.isawaitable(res):
                            res = await res
                        ok = bool(res)
                    except Exception:
                        ok = False
                    reply = {"type": "approve_result", "id": req_id, "approved": ok}
                proc.stdin.write((json.dumps(reply) + "\n").encode("utf-8"))
                await proc.stdin.drain()
            elif msg.get("type") == "done":
                done = msg
                break
        proc.stdin.close()
        stderr = (await proc.stderr.read()).decode("utf-8", errors="replace")
        code = await proc.wait()
        if done is None:
            raise LumvarError(stderr.strip() or f"lumvar exited with code {code}")
        return _decode_done(done, decode)
    except Exception:
        if proc.returncode is None:
            proc.kill()
            await proc.wait()
        raise
"#;

const TS_RUNTIME: &str = r#"// Zero-dependency runtime bridge for generated Lumvar TypeScript clients.
// Invokes the local `lumvar` binary via `lumvar run --rpc` (bidirectional NDJSON
// over stdio) so host TypeScript/Node functions handle tool calls directly.

import { spawn } from "node:child_process";
import { createInterface } from "node:readline";

export class LumvarError extends Error {
  at?: { line: number; column: number } | null;
  output: string[];

  constructor(message: string, at?: { line: number; column: number } | null, output: string[] = []) {
    super(message);
    this.name = "LumvarError";
    this.at = at;
    this.output = output;
  }
}

export interface RunResult<T> {
  result: T;
  output: string[];
  toolCalls: Array<{ tool: string; args: unknown[] }>;
  stats: Record<string, unknown>;
  planned: Record<string, unknown> | null;
  engine: string;
}

export interface RunOptions {
  engine?: "sim" | "anthropic" | "openai" | "http";
  model?: string;
  endpoint?: string;
  dialect?: string;
  mockTools?: boolean;
  policy?: string;
  requirePolicy?: boolean;
  programPath?: string;
  extraArgs?: string[];
  approve?: (prompt: string, value: unknown) => boolean | Promise<boolean>;
}

type ToolMap = Record<string, ((args: Record<string, any>) => any) | undefined>;

export async function runRpc<T>(
  programPath: string,
  entry: string,
  argsDict: Record<string, unknown>,
  tools: ToolMap = {},
  options: RunOptions = {},
): Promise<RunResult<T>> {
  const bin = process.env.LUMVAR_BIN || "lumvar";
  const argv = [
    "run",
    options.programPath ?? programPath,
    "--entry",
    entry,
    "--rpc",
    "--engine",
    options.engine ?? "sim",
    "--args-json",
    JSON.stringify(argsDict),
  ];
  if (options.model) argv.push("--model", options.model);
  if (options.endpoint) argv.push("--endpoint", options.endpoint);
  if (options.dialect) argv.push("--dialect", options.dialect);
  if (options.mockTools) argv.push("--mock-tools");
  if (options.policy) argv.push("--policy", options.policy);
  if (options.requirePolicy) argv.push("--require-policy");
  if (options.extraArgs) argv.push(...options.extraArgs);

  const proc = spawn(bin, argv, { stdio: ["pipe", "pipe", "pipe"] });
  let stderr = "";
  proc.stderr.on("data", (chunk) => {
    stderr += chunk.toString("utf8");
  });

  const rl = createInterface({ input: proc.stdout });
  let done: Record<string, any> | null = null;

  try {
    for await (const raw of rl) {
      const line = raw.trim();
      if (!line) continue;
      const msg = JSON.parse(line);
      if (msg.type === "tool_call") {
        const fn = tools[msg.tool];
        let reply: Record<string, unknown>;
        if (!fn) {
          reply = {
            type: "tool_result",
            id: msg.id,
            ok: false,
            error: `tool \`${msg.tool}\` is not bound in host TypeScript client`,
          };
        } else {
          try {
            const value = await fn(msg.args ?? {});
            reply = { type: "tool_result", id: msg.id, ok: true, value: value === undefined ? null : value };
          } catch (err) {
            reply = {
              type: "tool_result",
              id: msg.id,
              ok: false,
              error: err instanceof Error ? err.message : String(err),
            };
          }
        }
        proc.stdin.write(JSON.stringify(reply) + "\n");
      } else if (msg.type === "approve_request") {
        let approved = false;
        if (options.approve) {
          try {
            approved = Boolean(await options.approve(String(msg.prompt ?? ""), msg.value));
          } catch {
            approved = false;
          }
        }
        proc.stdin.write(JSON.stringify({ type: "approve_result", id: msg.id, approved }) + "\n");
      } else if (msg.type === "done") {
        done = msg;
        break;
      }
    }
    proc.stdin.end();
    const exitCode: number = await new Promise((resolve, reject) => {
      proc.on("error", reject);
      proc.on("close", resolve);
    });
    if (!done) {
      throw new LumvarError(stderr.trim() || `lumvar exited with code ${exitCode}`);
    }
    if (!done.ok) {
      throw new LumvarError(done.runtime_error ?? "lumvar run failed", done.at, done.output ?? []);
    }
    return {
      result: done.result as T,
      output: done.output ?? [],
      toolCalls: done.tool_calls ?? [],
      stats: done.stats ?? {},
      planned: done.planned ?? null,
      engine: String(done.engine ?? ""),
    };
  } catch (err) {
    if (proc.exitCode === null) proc.kill();
    throw err;
  }
}
"#;

fn gen_python_module(rel_lum: &str, ck: &Checked, tool_labels: &HashMap<String, &ToolLabels>) -> String {
    let mut out = String::new();
    out.push_str(&format!("\"\"\"Generated by `lumvar generate --lang python` from `{rel_lum}`. Do not edit.\"\"\"\n"));
    out.push_str("from __future__ import annotations\n\n");
    out.push_str("from dataclasses import dataclass\n");
    out.push_str("from pathlib import Path\n");
    out.push_str("from typing import Any, Awaitable, Callable, Mapping, Optional, Protocol, Sequence, Union\n\n");
    out.push_str("from ._runtime import LumvarError, RunResult, arun_rpc, run_rpc\n\n");
    out.push_str(&format!("PROGRAM_PATH = (Path(__file__).resolve().parent / {}).resolve()\n\n", py_escape(rel_lum)));

    let mut schema_names: Vec<&String> = ck.schemas.keys().collect();
    schema_names.sort();
    for sname in schema_names {
        let fields = &ck.schemas[sname];
        out.push_str(&format!("@dataclass\nclass {sname}:\n"));
        if fields.is_empty() {
            out.push_str("    pass\n");
        } else {
            for (fn_, ft) in fields {
                out.push_str(&format!("    {fn_}: {}\n", py_type(ft)));
            }
        }
        out.push_str("\n    @classmethod\n    def from_dict(cls, data: Mapping[str, Any]) -> ");
        out.push_str(&format!("\"{sname}\":\n        return cls(\n"));
        for (fn_, ft) in fields {
            let val = py_from_json(ft, &format!("data[{:?}]", fn_));
            out.push_str(&format!("            {fn_}={val},\n"));
        }
        out.push_str("        )\n\n");
    }

    let mut tool_names: Vec<&String> = ck.tools.keys().collect();
    tool_names.sort();
    if !tool_names.is_empty() {
        out.push_str("class Tools(Protocol):\n");
        for tname in &tool_names {
            let sig = &ck.tools[*tname];
            let ps: Vec<String> = sig.params.iter().map(|(n, t)| format!("{n}: {}", py_type(t))).collect();
            let ret = py_type(&sig.ret);
            let comment = tool_labels.get(*tname).map(|l| security_comment(l)).unwrap_or_default();
            out.push_str(&format!("    def {tname}(self, {}) -> Union[{ret}, Awaitable[{ret}]]:\n", ps.join(", ")));
            if !comment.is_empty() {
                out.push_str(&format!("        \"\"\"Security: {comment}.\"\"\"\n"));
            }
            out.push_str("        ...\n\n");
        }
    }

    let entry_fns: Vec<&String> = ck
        .fn_order
        .iter()
        .filter(|n| {
            let f = &ck.fns[*n];
            !f.sig.params.iter().any(|(_, t)| contains_non_boundary_ty(ck, t)) && !contains_non_boundary_ty(ck, &f.sig.ret)
        })
        .collect();

    for fname in entry_fns {
        let info = &ck.fns[fname];
        let params: Vec<String> = info.sig.params.iter().map(|(n, t)| format!("{n}: {}", py_type(t))).collect();
        let ret = py_type(&info.sig.ret);
        let decode_expr = match &info.sig.ret {
            Ty::Unit => "lambda _v: None".into(),
            Ty::Record(_) | Ty::List(_, _) | Ty::Tuple(_) => format!("lambda _v: {}", py_from_json(&info.sig.ret, "_v")),
            _ => "lambda _v: _v".into(),
        };
        let args_map = info.sig.params.iter().map(|(n, _)| format!("{:?}: {n}", n)).collect::<Vec<_>>().join(", ");
        let sig_prefix = if params.is_empty() { String::new() } else { format!("{}, ", params.join(", ")) };
        let kw = "*,\n    tools: Optional[Tools | Mapping[str, Callable[..., Any]]] = None,\n    engine: str = \"sim\",\n    model: Optional[str] = None,\n    endpoint: Optional[str] = None,\n    dialect: Optional[str] = None,\n    mock_tools: bool = False,\n    policy: Optional[str | Path] = None,\n    require_policy: bool = False,\n    program_path: Optional[str | Path] = None,\n    extra_args: Optional[Sequence[str]] = None,";
        let sync_name = if fname.as_str() == "main" { "run_main".to_string() } else { fname.to_string() };
        let async_name = if fname.as_str() == "main" { "arun_main".to_string() } else { format!("a{fname}") };
        out.push_str(&format!(
            "def {sync_name}({sig_prefix}{kw}\n) -> RunResult[{ret}]:\n    return run_rpc(\n        program_path or PROGRAM_PATH,\n        {fname:?},\n        {{{args_map}}},\n        tools=tools,\n        decode={decode_expr},\n        engine=engine,\n        model=model,\n        endpoint=endpoint,\n        dialect=dialect,\n        mock_tools=mock_tools,\n        policy=policy,\n        require_policy=require_policy,\n        extra_args=extra_args,\n    )\n\n"
        ));
        out.push_str(&format!(
            "async def {async_name}({sig_prefix}{kw}\n) -> RunResult[{ret}]:\n    return await arun_rpc(\n        program_path or PROGRAM_PATH,\n        {fname:?},\n        {{{args_map}}},\n        tools=tools,\n        decode={decode_expr},\n        engine=engine,\n        model=model,\n        endpoint=endpoint,\n        dialect=dialect,\n        mock_tools=mock_tools,\n        policy=policy,\n        require_policy=require_policy,\n        extra_args=extra_args,\n    )\n\n"
        ));
    }

    out.push_str("__all__ = [\n    \"LumvarError\",\n    \"RunResult\",\n    \"PROGRAM_PATH\",\n");
    for sname in ck.schemas.keys() {
        out.push_str(&format!("    \"{sname}\",\n"));
    }
    if !tool_names.is_empty() {
        out.push_str("    \"Tools\",\n");
    }
    out.push_str("]\n");
    out
}

fn gen_ts_module(rel_lum: &str, ck: &Checked, tool_labels: &HashMap<String, &ToolLabels>) -> String {
    let mut out = String::new();
    out.push_str(&format!("// Generated by `lumvar generate --lang ts` from `{rel_lum}`. Do not edit.\n\n"));
    out.push_str("import { dirname, resolve } from \"node:path\";\n");
    out.push_str("import { fileURLToPath } from \"node:url\";\n");
    out.push_str("import { LumvarError, runRpc, type RunOptions, type RunResult } from \"./_runtime.js\";\n\n");
    out.push_str(&format!("export const PROGRAM_PATH = resolve(dirname(fileURLToPath(import.meta.url)), {});\n\n", serde_json::to_string(rel_lum).unwrap()));

    let mut schema_names: Vec<&String> = ck.schemas.keys().collect();
    schema_names.sort();
    for sname in schema_names {
        out.push_str(&format!("export interface {sname} {{\n"));
        for (fn_, ft) in &ck.schemas[sname] {
            out.push_str(&format!("  {fn_}: {};\n", ts_type(ft)));
        }
        out.push_str("}\n\n");
    }

    let mut tool_names: Vec<&String> = ck.tools.keys().collect();
    tool_names.sort();
    if !tool_names.is_empty() {
        out.push_str("export interface Tools {\n");
        for tname in &tool_names {
            let sig = &ck.tools[*tname];
            let ps: Vec<String> = sig.params.iter().map(|(n, t)| format!("{n}: {}", ts_type(t))).collect();
            let ret = ts_type(&sig.ret);
            if let Some(l) = tool_labels.get(*tname) {
                out.push_str(&format!("  /** Security: {} */\n", security_comment(l)));
            }
            out.push_str(&format!("  {tname}?: (args: {{ {} }}) => {ret} | Promise<{ret}>;\n", ps.join("; ")));
        }
        out.push_str("}\n\n");
    }

    let entry_fns: Vec<&String> = ck
        .fn_order
        .iter()
        .filter(|n| {
            let f = &ck.fns[*n];
            !f.sig.params.iter().any(|(_, t)| contains_non_boundary_ty(ck, t)) && !contains_non_boundary_ty(ck, &f.sig.ret)
        })
        .collect();

    for fname in entry_fns {
        let info = &ck.fns[fname];
        let ts_fn = if fname.as_str() == "main" { "runMain".to_string() } else { to_camel(fname) };
        let args_fields: Vec<String> = info.sig.params.iter().map(|(n, t)| format!("{n}: {}", ts_type(t))).collect();
        let ret = ts_type(&info.sig.ret);
        let tools_ty = if tool_names.is_empty() { "Record<string, never>" } else { "Tools" };
        if args_fields.is_empty() {
            out.push_str(&format!(
                "export async function {ts_fn}(\n  options: RunOptions & {{ tools?: {tools_ty} }} = {{}},\n): Promise<RunResult<{ret}>> {{\n  const {{ tools, ...rest }} = options;\n  return runRpc<{ret}>(PROGRAM_PATH, {fname:?}, {{}}, tools as any, rest);\n}}\n\n"
            ));
        } else {
            out.push_str(&format!(
                "export async function {ts_fn}(\n  args: {{ {} }},\n  options: RunOptions & {{ tools?: {tools_ty} }} = {{}},\n): Promise<RunResult<{ret}>> {{\n  const {{ tools, ...rest }} = options;\n  return runRpc<{ret}>(PROGRAM_PATH, {fname:?}, args as Record<string, unknown>, tools as any, rest);\n}}\n\n",
                args_fields.join("; ")
            ));
        }
    }

    out.push_str("export { LumvarError, type RunOptions, type RunResult };\n");
    out
}

pub fn generate(files: &[PathBuf], lang: GenLang, out_dir: &Path, policy: &PolicyArgs) -> Result<Result<Vec<PathBuf>, String>, String> {
    if files.is_empty() {
        return Err("no .lum files to generate from".into());
    }
    let mut compiled = Vec::new();
    for file in files {
        let text = std::fs::read_to_string(file).map_err(|e| format!("cannot read {}: {e}", file.display()))?;
        let src = Source::new(file.display().to_string(), text);
        let pol = load_policy(file, policy, None)?;
        let (prog, ck) = match lumvar_types::frontend_with(&src.text, &pol.opts) {
            Ok((p, c, warns)) => {
                if !warns.is_empty() {
                    eprint!("{}", render_all(&warns, &src));
                }
                (p, c)
            }
            Err(diags) => {
                eprint!("{}", render_all(&diags, &src));
                let n = diags.iter().filter(|d| d.is_error()).count();
                return Ok(Err(format!("{}: {n} error(s); fix before generating client code", file.display())));
            }
        };
        let (report, fdiags) = analyze_with(&prog, &ck, &pol.opts);
        if fdiags.iter().any(|d| d.is_error()) {
            eprint!("{}", render_all(&fdiags, &src));
            return Ok(Err(format!("{}: security audit failed; fix before generating client code", file.display())));
        }
        compiled.push((file.clone(), ck, report));
    }

    std::fs::create_dir_all(out_dir).map_err(|e| format!("cannot create {}: {e}", out_dir.display()))?;
    let mut written = Vec::new();
    match lang {
        GenLang::Python => {
            let rt = out_dir.join("_runtime.py");
            std::fs::write(&rt, PY_RUNTIME).map_err(|e| e.to_string())?;
            written.push(rt);
            let mut mods = Vec::new();
            for (file, ck, report) in &compiled {
                let m = module_name(file);
                let rel = rel_path_string(out_dir, file);
                let labels: HashMap<String, &ToolLabels> = report.tools.iter().map(|t| (t.name.clone(), t)).collect();
                let p = out_dir.join(format!("{m}.py"));
                std::fs::write(&p, gen_python_module(&rel, ck, &labels)).map_err(|e| e.to_string())?;
                written.push(p);
                mods.push(m);
            }
            let mut init = String::from("\"\"\"Generated Lumvar Python client package.\"\"\"\nfrom ._runtime import LumvarError, RunResult\n");
            for m in &mods {
                init.push_str(&format!("from . import {m}\n"));
            }
            init.push_str(&format!(
                "__all__ = [\"LumvarError\", \"RunResult\", {}]\n",
                mods.iter().map(|m| format!("{m:?}")).collect::<Vec<_>>().join(", ")
            ));
            let init_p = out_dir.join("__init__.py");
            std::fs::write(&init_p, init).map_err(|e| e.to_string())?;
            written.push(init_p);
        }
        GenLang::Ts => {
            let rt = out_dir.join("_runtime.ts");
            std::fs::write(&rt, TS_RUNTIME).map_err(|e| e.to_string())?;
            written.push(rt);
            let mut mods = Vec::new();
            for (file, ck, report) in &compiled {
                let m = module_name(file);
                let rel = rel_path_string(out_dir, file);
                let labels: HashMap<String, &ToolLabels> = report.tools.iter().map(|t| (t.name.clone(), t)).collect();
                let p = out_dir.join(format!("{m}.ts"));
                std::fs::write(&p, gen_ts_module(&rel, ck, &labels)).map_err(|e| e.to_string())?;
                written.push(p);
                mods.push(m);
            }
            let mut idx = String::from("// Generated Lumvar TypeScript client package.\nexport { LumvarError, type RunOptions, type RunResult } from \"./_runtime.js\";\n");
            for m in &mods {
                idx.push_str(&format!("export * as {m} from \"./{m}.js\";\n"));
            }
            let idx_p = out_dir.join("index.ts");
            std::fs::write(&idx_p, idx).map_err(|e| e.to_string())?;
            written.push(idx_p);
        }
    }
    Ok(Ok(written))
}
