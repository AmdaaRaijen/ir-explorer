use serde_json::Value as JsonValue;
use std::collections::BTreeMap;
use std::sync::OnceLock;
use vrl::compiler::runtime::Runtime;
use vrl::compiler::state::RuntimeState;
use vrl::compiler::{compile, Function, Program, TargetValueRef, TimeZone};
use vrl::value::{Secrets, Value};
use wasm_bindgen::prelude::*;

fn stdlib() -> &'static Vec<Box<dyn Function>> {
    static STDLIB: OnceLock<Vec<Box<dyn Function>>> = OnceLock::new();
    STDLIB.get_or_init(vrl::stdlib::all)
}

fn compile_program(program_str: &str) -> Result<Program, String> {
    compile(program_str, stdlib())
        .map(|res| res.program)
        .map_err(|diags| vrl::diagnostic::Formatter::new(program_str, diags).to_string())
}

/// Validate a VRL script without allocating a handle. Returns empty string on success,
/// or the formatted VRL compiler diagnostic on error.
#[wasm_bindgen]
pub fn validate_vrl(program_str: &str) -> String {
    match compile_program(program_str) {
        Ok(_) => String::new(),
        Err(e) => e,
    }
}

/// Pre-compiled VRL program that reuses stdlib, compiled AST, and runtime across events.
#[wasm_bindgen]
pub struct CompiledVrl {
    program: Program,
    runtime: Runtime,
    tz: TimeZone,
}

#[wasm_bindgen]
impl CompiledVrl {
    #[wasm_bindgen(constructor)]
    pub fn new(program_str: &str) -> Result<CompiledVrl, JsValue> {
        let program = compile_program(program_str).map_err(|e| JsValue::from_str(&e))?;
        Ok(CompiledVrl {
            program,
            runtime: Runtime::new(RuntimeState::default()),
            tz: TimeZone::default(),
        })
    }

    fn run_one(&mut self, input_json: &str) -> Result<JsonValue, String> {
        let parsed: JsonValue =
            serde_json::from_str(input_json).map_err(|e| format!("Invalid input JSON: {e}"))?;
        let mut vrl_val = Value::from(parsed);
        let mut metadata = Value::Object(BTreeMap::new());
        let mut secrets = Secrets::new();
        let mut target = TargetValueRef {
            value: &mut vrl_val,
            metadata: &mut metadata,
            secrets: &mut secrets,
        };
        self.runtime.clear();
        self.runtime
            .resolve(&mut target, &self.program, &self.tz)
            .map_err(|e| e.to_string())?;
        // Strip large framing helper inputs (.csv / .json / .file) before serializing back across WASM
        if let Value::Object(map) = &mut vrl_val {
            map.remove("csv");
            map.remove("json");
            map.remove("file");
        }
        serde_json::to_value(&vrl_val).map_err(|e| format!("Serialize error: {e}"))
    }

    /// Evaluate one JSON event. Returns JSON: `{"ok":true,"v":{...}}` or `{"ok":false,"e":"..."}`.
    pub fn eval_one(&mut self, input_json: &str) -> String {
        match self.run_one(input_json) {
            Ok(v) => serde_json::json!({ "ok": true, "v": v }).to_string(),
            Err(e) => serde_json::json!({ "ok": false, "e": e }).to_string(),
        }
    }

    /// Evaluate a batch of newline-delimited JSON inputs in one WASM call.
    /// Returns NDJSON with one `{"ok":true,"v":...}` or `{"ok":false,"e":"..."}` per non-empty input line.
    pub fn eval_batch(&mut self, inputs_ndjson: &str) -> String {
        let mut out = String::with_capacity(inputs_ndjson.len().saturating_mul(2));
        let mut first = true;
        for line in inputs_ndjson.split('\n') {
            if line.is_empty() {
                continue;
            }
            if !first {
                out.push('\n');
            }
            first = false;
            match self.run_one(line) {
                Ok(v) => {
                    let s = serde_json::json!({ "ok": true, "v": v }).to_string();
                    out.push_str(&s);
                }
                Err(e) => {
                    let s = serde_json::json!({ "ok": false, "e": e }).to_string();
                    out.push_str(&s);
                }
            }
        }
        out
    }
}
