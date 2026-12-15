//! The route-B VM **runtime entry** and the register/flag marshalling between
//! a native CPU context and the VM's register file.
//!
//! In the protected binary the native enter/exit stub (see [`crate::stub`])
//! captures the CPU state into a [`Ctx`] and calls [`vm_run`]; `vm_run` moves
//! that state into a `vm-core::x64vm::Vm`, runs the function's bytecode, and
//! writes the result back into the `Ctx`, which the stub restores. This module
//! is the Rust half of that boundary (the stub is the machine-code half).
//!
//! Flags: the CPU holds packed RFLAGS; the VM (per `vmguard-compile`) holds the
//! six arithmetic flags as individual 0/1 registers 16..=21 in CF,PF,AF,ZF,SF,
//! OF order. [`unpack_rflags`]/[`pack_rflags`] bridge the two, and are unit
//! tested exhaustively.

use vm_core::x64vm::{Program, Vm, VmError};

/// x86-64 RFLAGS bit positions for the six flags the VM models.
const CF_BIT: u32 = 0;
const PF_BIT: u32 = 2;
const AF_BIT: u32 = 4;
const ZF_BIT: u32 = 6;
const SF_BIT: u32 = 7;
const OF_BIT: u32 = 11;
const FLAG_BITS: [u32; 6] = [CF_BIT, PF_BIT, AF_BIT, ZF_BIT, SF_BIT, OF_BIT];
const FLAG_MASK: u64 =
    (1 << CF_BIT) | (1 << PF_BIT) | (1 << AF_BIT) | (1 << ZF_BIT) | (1 << SF_BIT) | (1 << OF_BIT);

/// The virtual register index where the VM's flags live (CF at 16 … OF at 21).
pub const FLAG_REG_BASE: usize = 16;

/// Native CPU context handed between the stub and [`vm_run`]. `#[repr(C)]` with
/// GPRs in x86 encoding order (RAX..R15), then packed RFLAGS, then the 16 XMM
/// registers as little-endian (low,high) `u64` pairs, so the hand-encoded stub
/// can address every field by a fixed byte offset.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Ctx {
    pub gpr: [u64; 16],
    pub rflags: u64,
    /// XMM0..XMM15, each as `[low64, high64]` — 16 registers × 2 = 32 words.
    pub xmm: [u64; 32],
}

/// Extract the six VM flags (CF,PF,AF,ZF,SF,OF, each 0/1) from packed RFLAGS.
pub fn unpack_rflags(rflags: u64) -> [u64; 6] {
    let mut out = [0u64; 6];
    for (o, &bit) in out.iter_mut().zip(FLAG_BITS.iter()) {
        *o = (rflags >> bit) & 1;
    }
    out
}

/// Fold the six VM flags back into `base` RFLAGS (clearing then setting the six
/// bits; all other bits of `base` are preserved).
pub fn pack_rflags(flags: &[u64; 6], base: u64) -> u64 {
    let mut r = base & !FLAG_MASK;
    for (&f, &bit) in flags.iter().zip(FLAG_BITS.iter()) {
        r |= (f & 1) << bit;
    }
    r
}

/// The runtime entry the stub calls. Reads the CPU state from `ctx`, runs the
/// `code`/`n_regs` program on a fresh VM, and writes the result back to `ctx`.
///
/// # Safety
/// `ctx` must point to a valid, writable [`Ctx`]; `code` must point to
/// `code_len` readable bytes. The stub upholds this. On a VM error the context
/// is left unchanged (a protected program should never produce invalid
/// bytecode; this avoids unwinding across the FFI boundary).
///
/// Memory-accessing functions are not yet supported here (the VM's memory is
/// empty and not mapped to the process); register-only functions run fully.
/// That mapping is a later P25 increment.
#[no_mangle]
pub unsafe extern "C" fn vm_run(ctx: *mut Ctx, code: *const u8, code_len: usize, n_regs: usize) {
    let ctx = &mut *ctx;
    let code = std::slice::from_raw_parts(code, code_len).to_vec();
    let prog = Program { code, n_regs };

    let mut vm = Vm::new(n_regs);
    // The virtualized function reads and writes its real stack and data, so the
    // VM accesses process memory directly.
    vm.raw_memory = true;
    vm.regs[..16].copy_from_slice(&ctx.gpr);
    let flags = unpack_rflags(ctx.rflags);
    vm.regs[FLAG_REG_BASE..FLAG_REG_BASE + 6].copy_from_slice(&flags);
    // XMM: pack each (low,high) u64 pair into the VM's 128-bit lane.
    for i in 0..16 {
        vm.xmm[i] = (ctx.xmm[2 * i] as u128) | ((ctx.xmm[2 * i + 1] as u128) << 64);
    }

    // Run, servicing the "compute a value and resume" VM-exits natively.
    // GPR encoding order: regs[0]=RAX, [1]=RCX, [2]=RDX, [3]=RBX.
    let mut res = vm.run(&prog);
    loop {
        match res {
            Ok(()) => break,
            Err(VmError::CpuidNative) => {
                let leaf = vm.regs[0] as u32;
                let sub = vm.regs[1] as u32;
                let r = core::arch::x86_64::__cpuid_count(leaf, sub);
                vm.regs[0] = r.eax as u64; // CPUID zero-extends each result to 64.
                vm.regs[3] = r.ebx as u64;
                vm.regs[1] = r.ecx as u64;
                vm.regs[2] = r.edx as u64;
                res = vm.resume(&prog);
            }
            Err(VmError::RdtscNative(with_pid)) => {
                let (tsc, aux) = if with_pid {
                    let mut aux = 0u32;
                    let t = core::arch::x86_64::__rdtscp(&mut aux);
                    (t, aux)
                } else {
                    (core::arch::x86_64::_rdtsc(), 0)
                };
                vm.regs[0] = tsc & 0xFFFF_FFFF; // EAX
                vm.regs[2] = tsc >> 32; // EDX
                if with_pid {
                    vm.regs[1] = aux as u64; // ECX = IA32_TSC_AUX
                }
                res = vm.resume(&prog);
            }
            Err(VmError::XgetbvNative) => {
                let xcr = vm.regs[1] as u32; // ECX selects the XCR.
                let val = core::arch::x86_64::_xgetbv(xcr);
                vm.regs[0] = val & 0xFFFF_FFFF; // EAX
                vm.regs[2] = val >> 32; // EDX
                res = vm.resume(&prog);
            }
            // CALL_NATIVE / JMP_NATIVE / faults are not serviced here yet.
            Err(_) => return, // leave ctx untouched rather than unwind across FFI
        }
    }

    ctx.gpr.copy_from_slice(&vm.regs[..16]);
    let mut out = [0u64; 6];
    out.copy_from_slice(&vm.regs[FLAG_REG_BASE..FLAG_REG_BASE + 6]);
    ctx.rflags = pack_rflags(&out, ctx.rflags);
    for i in 0..16 {
        ctx.xmm[2 * i] = vm.xmm[i] as u64;
        ctx.xmm[2 * i + 1] = (vm.xmm[i] >> 64) as u64;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flag_pack_unpack_roundtrips() {
        // Exhaustive over all 64 combinations of the six flags, with assorted
        // "other" bits in the base that must be preserved.
        for other in [0u64, 0x202, 0xFFFF_FFFF_FFFF_F000, 0xCAFE_0000_0000_0000] {
            for combo in 0u64..64 {
                let flags = [
                    combo & 1,
                    (combo >> 1) & 1,
                    (combo >> 2) & 1,
                    (combo >> 3) & 1,
                    (combo >> 4) & 1,
                    (combo >> 5) & 1,
                ];
                let base = other & !FLAG_MASK;
                let packed = pack_rflags(&flags, base);
                assert_eq!(unpack_rflags(packed), flags, "flags roundtrip");
                // non-flag bits preserved
                assert_eq!(packed & !FLAG_MASK, base, "base bits preserved");
            }
        }
    }
}
