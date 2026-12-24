//! Lumvar runtime: the paged context store, execution engines (simulated and
//! OpenAI-compatible HTTP), and the interpreter.

pub mod engine;
pub mod interp;
pub mod store;

#[cfg(feature = "http")]
pub use engine::{http_engine, http_engine_with};
pub use engine::{sim_engine, Dialect, Engine, EngineStats, HttpOptions, Prompt, ANTHROPIC_ENDPOINT, ANTHROPIC_VERSION};
pub use interp::{json_to_value, value_to_json, Interp, RuntimeError, ToolImpl, Value};
