//! vmguard-protect — drive the binary-level pipeline end to end: take a
//! compiled PE and a function, lift it (`vmguard-lift`), compile it to VM
//! bytecode (`vmguard-compile`), and embed that bytecode into the image as a
//! new section (`vmguard-pe`). Phase P25.
//!
//! **Increment 1 scope (what is verifiable without Windows).** This increment
//! builds and proves the *injection + embedding* half: the compiled bytecode
//! of a real function is placed into a `.vmp0` section of a real PE, inside a
//! small self-describing blob, and the rewritten image still parses as a valid
//! PE. The native enter/exit **stub**, the embedded VM **runtime**, and the
//! **entry patch** that redirects the function to the VM are later increments;
//! until they land the original function is left intact (so the output is a
//! valid, still-runnable image with an extra data section), and the
//! "loads and runs under Windows" end-to-end check remains the documented debt
//! inherited from P21 (Wine cannot initialise in the build sandbox).
//!
//! **Blob format (`.vmp0`).** `b"VMP0"` · `version: u8` · `n_regs: u32 LE` ·
//! `code_len: u32 LE` · `code`. Self-describing so a future runtime can size
//! its register file and locate the bytecode without external metadata.

pub mod runtime;
pub mod stub;

use vm_core::x64vm::Program;
use vmguard_compile::{compile, CompileError};
use vmguard_lift::{lift, Lifted, Op};
use vmguard_pe::{Pe, PeError, SCN_CNT_INITIALIZED_DATA, SCN_MEM_READ};

/// Magic at the start of a `.vmp0` blob.
pub const BLOB_MAGIC: &[u8; 4] = b"VMP0";
/// Blob format version.
pub const BLOB_VERSION: u8 = 1;

#[derive(Debug)]
pub enum ProtectError {
    Pe(PeError),
    /// The function contained an instruction the lifter does not model (so it
    /// cannot be faithfully virtualized yet).
    NotFullyLifted(String),
    /// The lifted IR contained an op the compiler cannot lower yet.
    Compile(CompileError),
    /// No `RET` was found within the given window, so the function's extent is
    /// unknown.
    NoReturn,
    /// The function RVA does not map into any section's raw data.
    BadFunctionRva(u32),
}

impl std::fmt::Display for ProtectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProtectError::Pe(e) => write!(f, "PE error: {e}"),
            ProtectError::NotFullyLifted(s) => write!(f, "function not fully lifted: {s}"),
            ProtectError::Compile(e) => write!(f, "compile error: {e}"),
            ProtectError::NoReturn => write!(f, "no RET found in the function window"),
            ProtectError::BadFunctionRva(r) => write!(f, "function RVA {r:#x} not in a section"),
        }
    }
}
impl std::error::Error for ProtectError {}

impl From<PeError> for ProtectError {
    fn from(e: PeError) -> Self {
        ProtectError::Pe(e)
    }
}
impl From<CompileError> for ProtectError {
    fn from(e: CompileError) -> Self {
        ProtectError::Compile(e)
    }
}

/// Build a self-describing `.vmp0` blob from a compiled program.
pub fn make_blob(prog: &Program) -> Vec<u8> {
    let mut out = Vec::with_capacity(13 + prog.code.len());
    out.extend_from_slice(BLOB_MAGIC);
    out.push(BLOB_VERSION);
    out.extend_from_slice(&(prog.n_regs as u32).to_le_bytes());
    out.extend_from_slice(&(prog.code.len() as u32).to_le_bytes());
    out.extend_from_slice(&prog.code);
    out
}

/// Parse a `.vmp0` blob back into a [`Program`]. Returns `None` if the header
/// is malformed or truncated.
pub fn parse_blob(blob: &[u8]) -> Option<Program> {
    if blob.len() < 13 || &blob[0..4] != BLOB_MAGIC || blob[4] != BLOB_VERSION {
        return None;
    }
    let n_regs = u32::from_le_bytes([blob[5], blob[6], blob[7], blob[8]]) as usize;
    let code_len = u32::from_le_bytes([blob[9], blob[10], blob[11], blob[12]]) as usize;
    let code = blob.get(13..13 + code_len)?.to_vec();
    Some(Program { code, n_regs })
}

/// What `protect_function` did.
#[derive(Debug, Clone)]
pub struct ProtectReport {
    pub func_rva: u32,
    /// Instructions lifted for the function (up to and including its `RET`).
    pub ops_lifted: usize,
    /// Size of the emitted VM bytecode (without the blob header).
    pub bytecode_len: usize,
    /// Index of the new `.vmp0` section.
    pub vmp0_section: usize,
    /// RVA the `.vmp0` section was placed at.
    pub vmp0_rva: u32,
}

/// Lift the function at `func_rva` (reading up to `max_len` bytes), stopping at
/// its first `RET`, compile it to VM bytecode, and embed that bytecode as a
/// `.vmp0` section. Returns the rewritten image bytes and a report.
///
/// Increment 1 does **not** patch the entry or add the runtime, so the output
/// still runs the original function; what is proven here is that a real
/// function's correct bytecode is embedded in a still-valid PE.
pub fn protect_function(
    input: &[u8],
    func_rva: u32,
    max_len: usize,
) -> Result<(Vec<u8>, ProtectReport), ProtectError> {
    let mut pe = Pe::parse(input)?;
    let off = pe
        .rva_to_offset(func_rva)
        .ok_or(ProtectError::BadFunctionRva(func_rva))?;
    let end = (off + max_len).min(input.len());
    let window = &input[off..end];

    let ip = pe.opt.image_base + func_rva as u64;
    let full = lift(window, ip);

    // Truncate at the first RET: that is the function's end for this increment.
    let ret_idx = full
        .ops
        .iter()
        .position(|o| matches!(o, Op::Ret))
        .ok_or(ProtectError::NoReturn)?;
    let func = Lifted {
        ops: full.ops[..=ret_idx].to_vec(),
        addrs: full.addrs[..=ret_idx].to_vec(),
        fully_supported: full.ops[..=ret_idx]
            .iter()
            .all(|o| !matches!(o, Op::Unsupported(_))),
    };
    if !func.fully_supported {
        let bad = func
            .ops
            .iter()
            .find_map(|o| match o {
                Op::Unsupported(m) => Some(m.clone()),
                _ => None,
            })
            .unwrap_or_default();
        return Err(ProtectError::NotFullyLifted(bad));
    }

    let prog = compile(&func)?;
    let blob = make_blob(&prog);
    let bytecode_len = prog.code.len();

    let idx = pe.add_section(".vmp0", &blob, SCN_CNT_INITIALIZED_DATA | SCN_MEM_READ)?;
    let vmp0_rva = pe.sections[idx].virtual_address;

    let report = ProtectReport {
        func_rva,
        ops_lifted: func.ops.len(),
        bytecode_len,
        vmp0_section: idx,
        vmp0_rva,
    };
    Ok((pe.to_bytes(), report))
}
