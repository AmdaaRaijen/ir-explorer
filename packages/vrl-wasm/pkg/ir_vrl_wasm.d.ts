/* tslint:disable */
/* eslint-disable */
/**
 * Validate a VRL script without allocating a handle. Returns empty string on success,
 * or the formatted VRL compiler diagnostic on error.
 */
export function validate_vrl(program_str: string): string;
/**
 * Pre-compiled VRL program that reuses stdlib, compiled AST, and runtime across events.
 */
export class CompiledVrl {
  free(): void;
  /**
   * Evaluate a batch of newline-delimited JSON inputs in one WASM call.
   * Returns NDJSON with one `{"ok":true,"v":...}` or `{"ok":false,"e":"..."}` per non-empty input line.
   */
  eval_batch(inputs_ndjson: string): string;
  constructor(program_str: string);
  /**
   * Evaluate one JSON event. Returns JSON: `{"ok":true,"v":{...}}` or `{"ok":false,"e":"..."}`.
   */
  eval_one(input_json: string): string;
}
