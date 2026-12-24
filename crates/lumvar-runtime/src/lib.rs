//! Lumvar runtime: the paged context store, execution engines (simulated and
//! OpenAI-compatible HTTP), and the interpreter.

pub mod engine;
pub mod interp;
#[cfg(feature = "http")]
pub mod mcp_client;
pub mod store;

#[cfg(feature = "http")]
pub use engine::{http_engine, http_engine_with};
pub use engine::{fixture_engine, sim_engine, Dialect, Engine, EngineStats, FixtureBackend, HttpOptions, Prompt, ANTHROPIC_ENDPOINT, ANTHROPIC_VERSION, GEMINI_ENDPOINT};
pub use interp::{json_to_value, value_to_json, Interp, RuntimeError, ToolImpl, TraceEvent, Value};
#[cfg(feature = "http")]
pub use mcp_client::{sanitize_tool_name, McpAnnotations, McpClient, McpToolInfo};
