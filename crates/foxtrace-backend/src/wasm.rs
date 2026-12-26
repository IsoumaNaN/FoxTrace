use std::collections::HashMap;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use wasmi::{
    Config, Engine, Linker, Module, Store, StoreLimits, StoreLimitsBuilder, Val, ValType,
};
use wasmparser::{
    CompositeInnerType, ExternalKind, Operator, Parser, Payload, TypeRef, Validator,
};

use crate::error::ApiError;
use crate::store::read_blob_bytes;

const MAX_WASM_MODULE_BYTES: usize = 16 * 1024 * 1024;
const MAX_WAT_PREVIEW_BYTES: usize = 512 * 1024;
const DEFAULT_FUEL_LIMIT: u64 = 100_000;
const MAX_FUEL_LIMIT: u64 = 10_000_000;
const SANDBOX_MAX_MEMORY_BYTES: usize = 16 * 1024 * 1024;
const SANDBOX_MAX_TABLE_ELEMENTS: usize = 10_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WasmImportInfo {
    pub module: String,
    pub name: String,
    pub kind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WasmExportInfo {
    pub name: String,
    pub kind: String,
    pub index: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WasmFunctionInfo {
    pub index: u32,
    pub export_name: Option<String>,
    pub params: Vec<String>,
    pub results: Vec<String>,
    pub body_size: usize,
    pub has_br_table: bool,
    pub has_call_indirect: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WasmMemoryInfo {
    pub initial_pages: u64,
    pub maximum_pages: Option<u64>,
    pub memory64: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WasmTableInfo {
    pub element_type: String,
    pub initial: u64,
    pub maximum: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WasmGlobalInfo {
    pub val_type: String,
    pub mutable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WasmInspectResponse {
    pub sha256: String,
    pub byte_length: usize,
    pub valid: bool,
    pub validation_error: Option<String>,
    pub imports: Vec<WasmImportInfo>,
    pub exports: Vec<WasmExportInfo>,
    pub functions: Vec<WasmFunctionInfo>,
    pub memories: Vec<WasmMemoryInfo>,
    pub tables: Vec<WasmTableInfo>,
    pub globals: Vec<WasmGlobalInfo>,
    pub data_segments_count: usize,
    pub wat_preview: String,
    pub wat_truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WasmTypedVal {
    #[serde(rename = "type")]
    pub val_type: String,
    pub value: Value,
}

#[derive(Debug, Clone, Deserialize)]
pub struct WasmRunRequest {
    pub export_name: String,
    #[serde(default)]
    pub args: Vec<WasmTypedVal>,
    #[serde(default)]
    pub fuel_limit: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WasmRunResponse {
    pub ok: bool,
    pub export_name: String,
    pub results: Vec<WasmTypedVal>,
    pub fuel_consumed: u64,
    pub fuel_limit: u64,
    pub trap: Option<String>,
}

pub fn inspect_wasm_artifact(
    session_dir: &Path,
    sha256: &str,
    include_wat: bool,
) -> Result<WasmInspectResponse, ApiError> {
    let (bytes, truncated) = read_blob_bytes(session_dir, sha256, MAX_WASM_MODULE_BYTES)?;
    if truncated {
        return Err(ApiError::PayloadTooLarge(
            "wasm module exceeds 16 MiB static inspection limit".to_owned(),
        ));
    }
    Ok(inspect_wasm_bytes(sha256, &bytes, include_wat))
}

pub fn inspect_wasm_bytes(sha256: &str, bytes: &[u8], include_wat: bool) -> WasmInspectResponse {
    let mut validator = Validator::new();
    let parser = Parser::new(0);

    let mut valid = true;
    let mut validation_error: Option<String> = None;
    let mut type_sigs: Vec<(Vec<String>, Vec<String>)> = Vec::new();
    let mut imports = Vec::new();
    let mut imported_func_count: u32 = 0;
    let mut defined_func_type_indices: Vec<u32> = Vec::new();
    let mut exports = Vec::new();
    let mut export_func_names: HashMap<u32, String> = HashMap::new();
    let mut memories = Vec::new();
    let mut tables = Vec::new();
    let mut globals = Vec::new();
    let mut data_segments_count: usize = 0;
    let mut code_bodies: Vec<(usize, bool, bool)> = Vec::new();

    for payload_res in parser.parse_all(bytes) {
        let payload = match payload_res {
            Ok(p) => p,
            Err(err) => {
                valid = false;
                validation_error = Some(err.to_string());
                break;
            }
        };

        if valid
            && let Err(err) = validator.payload(&payload)
        {
            valid = false;
            validation_error = Some(err.to_string());
        }

        match payload {
            Payload::TypeSection(reader) => {
                for rec_res in reader {
                    let Ok(rec) = rec_res else {
                        continue;
                    };
                    for sub in rec.into_types() {
                        match &sub.composite_type.inner {
                            CompositeInnerType::Func(ft) => {
                                let params = ft.params().iter().map(|t| format!("{t:?}")).collect();
                                let results =
                                    ft.results().iter().map(|t| format!("{t:?}")).collect();
                                type_sigs.push((params, results));
                            }
                            _ => type_sigs.push((Vec::new(), Vec::new())),
                        }
                    }
                }
            }
            Payload::ImportSection(reader) => {
                for imp_res in reader.into_imports() {
                    let Ok(imp) = imp_res else {
                        continue;
                    };
                    let kind = match imp.ty {
                        TypeRef::Func(_) => {
                            imported_func_count = imported_func_count.saturating_add(1);
                            "func"
                        }
                        TypeRef::Table(_) => "table",
                        TypeRef::Memory(_) => "memory",
                        TypeRef::Global(_) => "global",
                        TypeRef::Tag(_) => "tag",
                        _ => "other",
                    };
                    imports.push(WasmImportInfo {
                        module: imp.module.to_owned(),
                        name: imp.name.to_owned(),
                        kind: kind.to_owned(),
                    });
                }
            }
            Payload::FunctionSection(reader) => {
                for type_idx in reader.into_iter().flatten() {
                    defined_func_type_indices.push(type_idx);
                }
            }
            Payload::TableSection(reader) => {
                for table in reader.into_iter().flatten() {
                    tables.push(WasmTableInfo {
                        element_type: format!("{:?}", table.ty.element_type),
                        initial: table.ty.initial,
                        maximum: table.ty.maximum,
                    });
                }
            }
            Payload::MemorySection(reader) => {
                for mem in reader.into_iter().flatten() {
                    memories.push(WasmMemoryInfo {
                        initial_pages: mem.initial,
                        maximum_pages: mem.maximum,
                        memory64: mem.memory64,
                    });
                }
            }
            Payload::GlobalSection(reader) => {
                for glob in reader.into_iter().flatten() {
                    globals.push(WasmGlobalInfo {
                        val_type: format!("{:?}", glob.ty.content_type),
                        mutable: glob.ty.mutable,
                    });
                }
            }
            Payload::ExportSection(reader) => {
                for exp_res in reader {
                    let Ok(exp) = exp_res else {
                        continue;
                    };
                    let kind = match exp.kind {
                        ExternalKind::Func => {
                            export_func_names.insert(exp.index, exp.name.to_owned());
                            "func"
                        }
                        ExternalKind::Table => "table",
                        ExternalKind::Memory => "memory",
                        ExternalKind::Global => "global",
                        ExternalKind::Tag => "tag",
                        _ => "other",
                    };
                    exports.push(WasmExportInfo {
                        name: exp.name.to_owned(),
                        kind: kind.to_owned(),
                        index: exp.index,
                    });
                }
            }
            Payload::DataSection(reader) => {
                data_segments_count = reader.count() as usize;
            }
            Payload::CodeSectionEntry(body) => {
                let range = body.range();
                let body_size =
                    usize::try_from(range.end.saturating_sub(range.start)).unwrap_or(usize::MAX);
                let mut has_br_table = false;
                let mut has_call_indirect = false;
                if let Ok(ops) = body.get_operators_reader() {
                    for op_res in ops {
                        match op_res {
                            Ok(Operator::BrTable { .. }) => has_br_table = true,
                            Ok(Operator::CallIndirect { .. }) => has_call_indirect = true,
                            Ok(_) => {}
                            Err(_) => break,
                        }
                    }
                }
                code_bodies.push((body_size, has_br_table, has_call_indirect));
            }
            _ => {}
        }
    }

    let mut functions = Vec::with_capacity(defined_func_type_indices.len());
    for (local_idx, type_idx) in defined_func_type_indices.iter().enumerate() {
        let abs_idx = imported_func_count.saturating_add(local_idx as u32);
        let (params, results) = type_sigs
            .get(*type_idx as usize)
            .cloned()
            .unwrap_or_default();
        let (body_size, has_br_table, has_call_indirect) =
            code_bodies.get(local_idx).copied().unwrap_or((0, false, false));
        functions.push(WasmFunctionInfo {
            index: abs_idx,
            export_name: export_func_names.get(&abs_idx).cloned(),
            params,
            results,
            body_size,
            has_br_table,
            has_call_indirect,
        });
    }

    let (wat_preview, wat_truncated) = if include_wat {
        match wasmprinter::print_bytes(bytes) {
            Ok(wat) => {
                if wat.len() > MAX_WAT_PREVIEW_BYTES {
                    let mut end = MAX_WAT_PREVIEW_BYTES;
                    while end > 0 && !wat.is_char_boundary(end) {
                        end -= 1;
                    }
                    (wat[..end].to_owned(), true)
                } else {
                    (wat, false)
                }
            }
            Err(_) => (String::new(), false),
        }
    } else {
        (String::new(), false)
    };

    WasmInspectResponse {
        sha256: sha256.to_owned(),
        byte_length: bytes.len(),
        valid,
        validation_error,
        imports,
        exports,
        functions,
        memories,
        tables,
        globals,
        data_segments_count,
        wat_preview,
        wat_truncated,
    }
}

pub fn run_wasm_artifact(
    session_dir: &Path,
    sha256: &str,
    req: &WasmRunRequest,
) -> Result<WasmRunResponse, ApiError> {
    let (bytes, truncated) = read_blob_bytes(session_dir, sha256, MAX_WASM_MODULE_BYTES)?;
    if truncated {
        return Err(ApiError::PayloadTooLarge(
            "wasm module exceeds 16 MiB execution limit".to_owned(),
        ));
    }
    run_wasm_bytes(&bytes, req)
}

fn value_as_i64(val: &Value) -> Option<i64> {
    val.as_i64()
        .or_else(|| val.as_str().and_then(|s| s.trim().parse::<i64>().ok()))
}

fn value_as_f64(val: &Value) -> Option<f64> {
    val.as_f64()
        .or_else(|| val.as_str().and_then(|s| s.trim().parse::<f64>().ok()))
}

fn parse_wasm_arg(arg: &WasmTypedVal) -> Result<Val, ApiError> {
    match arg.val_type.to_ascii_lowercase().as_str() {
        "i32" => {
            let n = value_as_i64(&arg.value).ok_or_else(|| {
                ApiError::BadRequest(format!("expected integer for i32 arg, got {}", arg.value))
            })?;
            Ok(Val::I32(n as i32))
        }
        "i64" => {
            let n = value_as_i64(&arg.value).ok_or_else(|| {
                ApiError::BadRequest(format!("expected integer for i64 arg, got {}", arg.value))
            })?;
            Ok(Val::I64(n))
        }
        "f32" => {
            let n = value_as_f64(&arg.value).ok_or_else(|| {
                ApiError::BadRequest(format!("expected number for f32 arg, got {}", arg.value))
            })?;
            Ok(Val::from(n as f32))
        }
        "f64" => {
            let n = value_as_f64(&arg.value).ok_or_else(|| {
                ApiError::BadRequest(format!("expected number for f64 arg, got {}", arg.value))
            })?;
            Ok(Val::from(n))
        }
        other => Err(ApiError::BadRequest(format!(
            "unsupported Wasm argument type '{other}' (supported: i32, i64, f32, f64)"
        ))),
    }
}

fn default_val_for_type(ty: &ValType) -> Result<Val, ApiError> {
    match ty {
        ValType::I32 => Ok(Val::I32(0)),
        ValType::I64 => Ok(Val::I64(0)),
        ValType::F32 => Ok(Val::from(0.0f32)),
        ValType::F64 => Ok(Val::from(0.0f64)),
        other => Err(ApiError::Unprocessable(format!(
            "unsupported Wasm result type {other:?}"
        ))),
    }
}

fn format_wasm_val(val: &Val) -> WasmTypedVal {
    match val {
        Val::I32(v) => WasmTypedVal {
            val_type: "i32".to_owned(),
            value: json!(v),
        },
        Val::I64(v) => WasmTypedVal {
            val_type: "i64".to_owned(),
            value: json!(v),
        },
        Val::F32(v) => {
            let f: f32 = v.to_float();
            WasmTypedVal {
                val_type: "f32".to_owned(),
                value: if f.is_finite() {
                    json!(f)
                } else {
                    json!(f.to_string())
                },
            }
        }
        Val::F64(v) => {
            let f: f64 = v.to_float();
            WasmTypedVal {
                val_type: "f64".to_owned(),
                value: if f.is_finite() {
                    json!(f)
                } else {
                    json!(f.to_string())
                },
            }
        }
        other => WasmTypedVal {
            val_type: "other".to_owned(),
            value: json!(format!("{other:?}")),
        },
    }
}

/// Executes an exported WebAssembly function in a strictly offline, zero-host-import
/// `wasmi` sandbox bounded by deterministic fuel and memory limits.
pub fn run_wasm_bytes(bytes: &[u8], req: &WasmRunRequest) -> Result<WasmRunResponse, ApiError> {
    if req.export_name.trim().is_empty() {
        return Err(ApiError::BadRequest("export_name must not be empty".to_owned()));
    }

    let fuel_limit = req
        .fuel_limit
        .unwrap_or(DEFAULT_FUEL_LIMIT)
        .clamp(1, MAX_FUEL_LIMIT);

    let mut config = Config::default();
    config.consume_fuel(true);
    let engine = Engine::new(&config);

    let module = Module::new(&engine, bytes)
        .map_err(|e| ApiError::Unprocessable(format!("failed to compile wasm module: {e}")))?;

    let limits = StoreLimitsBuilder::new()
        .memory_size(SANDBOX_MAX_MEMORY_BYTES)
        .table_elements(SANDBOX_MAX_TABLE_ELEMENTS)
        .instances(2)
        .memories(2)
        .tables(4)
        .build();

    let mut store = Store::new(&engine, limits);
    store.limiter(|lim| lim);
    store
        .set_fuel(fuel_limit)
        .map_err(|e| ApiError::Internal(format!("failed to set wasmi fuel: {e}")))?;

    // Empty linker: strictly zero host imports permitted.
    let linker = <Linker<StoreLimits>>::new(&engine);
    let instance = match linker.instantiate_and_start(&mut store, &module) {
        Ok(inst) => inst,
        Err(err) => {
            let remaining = store.get_fuel().unwrap_or(0);
            return Ok(WasmRunResponse {
                ok: false,
                export_name: req.export_name.clone(),
                results: Vec::new(),
                fuel_consumed: fuel_limit.saturating_sub(remaining),
                fuel_limit,
                trap: Some(format!("instantiation failed: {err}")),
            });
        }
    };

    let func = instance
        .get_func(&store, &req.export_name)
        .ok_or_else(|| {
            ApiError::NotFound(format!(
                "exported wasm function '{}' not found",
                req.export_name
            ))
        })?;

    let func_ty = func.ty(&store);
    if req.args.len() != func_ty.params().len() {
        return Err(ApiError::BadRequest(format!(
            "export '{}' expects {} argument(s), got {}",
            req.export_name,
            func_ty.params().len(),
            req.args.len()
        )));
    }

    let mut inputs = Vec::with_capacity(req.args.len());
    for arg in &req.args {
        inputs.push(parse_wasm_arg(arg)?);
    }

    let mut outputs = Vec::with_capacity(func_ty.results().len());
    for res_ty in func_ty.results() {
        outputs.push(default_val_for_type(res_ty)?);
    }

    match func.call(&mut store, &inputs, &mut outputs) {
        Ok(()) => {
            let remaining = store.get_fuel().unwrap_or(0);
            Ok(WasmRunResponse {
                ok: true,
                export_name: req.export_name.clone(),
                results: outputs.iter().map(format_wasm_val).collect(),
                fuel_consumed: fuel_limit.saturating_sub(remaining),
                fuel_limit,
                trap: None,
            })
        }
        Err(err) => {
            let remaining = store.get_fuel().unwrap_or(0);
            Ok(WasmRunResponse {
                ok: false,
                export_name: req.export_name.clone(),
                results: Vec::new(),
                fuel_consumed: fuel_limit.saturating_sub(remaining),
                fuel_limit,
                trap: Some(err.to_string()),
            })
        }
    }
}
