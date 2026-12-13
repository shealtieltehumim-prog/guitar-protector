//! P25 increment 1 verification: embed a real function's VM bytecode into a
//! real PE and prove (a) the rewritten image still parses, (b) the embedded
//! `.vmp0` blob round-trips to exactly the compiler's program, and (c) that
//! embedded program, run on the VM, reproduces the function's semantics (so
//! what we embedded is correct, not just present).
//!
//! The PE is built by hand in-process (no external linker needed), so the test
//! is self-contained and reproducible.

use iced_x86::code_asm::*;
use vm_core::x64vm::Vm;
use vmguard_compile::{flag_regs, gpr_reg};
use vmguard_lift::{lift, Machine};
use vmguard_protect::{make_blob, parse_blob, protect_function};

const IMAGE_BASE: u64 = 0x1_4000_0000;
const SECT_ALIGN: u32 = 0x1000;
const FILE_ALIGN: u32 = 0x200;
const TEXT_RVA: u32 = 0x1000;

fn align_up(v: u32, a: u32) -> u32 {
    (v + a - 1) & !(a - 1)
}

/// Build a minimal valid PE32+ (x64) with a single `.text` section holding
/// `code`, entry point at the start of `.text`. Returns (bytes, entry_rva).
fn make_minimal_pe(code: &[u8]) -> (Vec<u8>, u32) {
    let e_lfanew = 0x40u32;
    let opt_size = 240u16; // PE32+ optional header incl 16 data dirs
    let sect_table = e_lfanew as usize + 4 + 20 + opt_size as usize; // = 0x148
    let headers_end = sect_table + 40;
    let size_of_headers = align_up(headers_end as u32, FILE_ALIGN); // 0x200
    let raw_size = align_up(code.len() as u32, FILE_ALIGN).max(FILE_ALIGN);
    let size_of_image = TEXT_RVA + align_up(code.len() as u32, SECT_ALIGN);

    let mut b = vec![0u8; size_of_headers as usize];
    // DOS header
    b[0] = b'M';
    b[1] = b'Z';
    b[0x3C..0x40].copy_from_slice(&e_lfanew.to_le_bytes());
    let nt = e_lfanew as usize;
    // PE signature
    b[nt..nt + 4].copy_from_slice(b"PE\0\0");
    // File header
    let fh = nt + 4;
    b[fh..fh + 2].copy_from_slice(&0x8664u16.to_le_bytes()); // Machine AMD64
    b[fh + 2..fh + 4].copy_from_slice(&1u16.to_le_bytes()); // NumberOfSections
    b[fh + 16..fh + 18].copy_from_slice(&opt_size.to_le_bytes());
    b[fh + 18..fh + 20].copy_from_slice(&0x22u16.to_le_bytes()); // EXECUTABLE|LARGE_ADDR
    // Optional header
    let o = fh + 20;
    b[o..o + 2].copy_from_slice(&0x20Bu16.to_le_bytes()); // PE32+
    b[o + 16..o + 20].copy_from_slice(&TEXT_RVA.to_le_bytes()); // entry
    b[o + 20..o + 24].copy_from_slice(&TEXT_RVA.to_le_bytes()); // base of code
    b[o + 24..o + 32].copy_from_slice(&IMAGE_BASE.to_le_bytes());
    b[o + 32..o + 36].copy_from_slice(&SECT_ALIGN.to_le_bytes());
    b[o + 36..o + 40].copy_from_slice(&FILE_ALIGN.to_le_bytes());
    b[o + 40..o + 42].copy_from_slice(&6u16.to_le_bytes()); // MajorOSVersion
    b[o + 48..o + 50].copy_from_slice(&6u16.to_le_bytes()); // MajorSubsystemVersion
    b[o + 56..o + 60].copy_from_slice(&size_of_image.to_le_bytes());
    b[o + 60..o + 64].copy_from_slice(&size_of_headers.to_le_bytes());
    b[o + 68..o + 70].copy_from_slice(&3u16.to_le_bytes()); // Subsystem=console
    b[o + 108..o + 112].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes
    // Section header
    let s = sect_table;
    b[s..s + 5].copy_from_slice(b".text");
    b[s + 8..s + 12].copy_from_slice(&(code.len() as u32).to_le_bytes()); // VirtualSize
    b[s + 12..s + 16].copy_from_slice(&TEXT_RVA.to_le_bytes()); // VirtualAddress
    b[s + 16..s + 20].copy_from_slice(&raw_size.to_le_bytes()); // SizeOfRawData
    b[s + 20..s + 24].copy_from_slice(&size_of_headers.to_le_bytes()); // PointerToRawData
    b[s + 36..s + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes()); // CODE|EXEC|READ

    // Raw section data
    b.resize(size_of_headers as usize + raw_size as usize, 0);
    b[size_of_headers as usize..size_of_headers as usize + code.len()].copy_from_slice(code);
    (b, TEXT_RVA)
}

/// A leaf function (no calls): rax = ((rdi + rsi) - 7) ^ rdi; ret.
fn leaf_code() -> Vec<u8> {
    let mut a = CodeAssembler::new(64).unwrap();
    a.mov(rax, rdi).unwrap();
    a.add(rax, rsi).unwrap();
    a.sub(rax, 7i32).unwrap();
    a.xor(rax, rdi).unwrap();
    a.ret().unwrap();
    a.assemble(IMAGE_BASE + TEXT_RVA as u64).unwrap()
}

#[test]
fn minimal_pe_parses() {
    let (bytes, _) = make_minimal_pe(&leaf_code());
    let pe = vmguard_pe::Pe::parse(&bytes).expect("minimal PE must parse");
    assert_eq!(pe.file_header.number_of_sections, 1);
    assert_eq!(pe.entry_point(), TEXT_RVA);
}

#[test]
fn protect_embeds_correct_bytecode() {
    let code = leaf_code();
    let (input, entry) = make_minimal_pe(&code);

    let (output, report) = protect_function(&input, entry, 256).expect("protect");

    // (a) rewritten image still parses, and gained the .vmp0 section.
    let pe = vmguard_pe::Pe::parse(&output).expect("protected PE must parse");
    assert_eq!(pe.file_header.number_of_sections, 2);
    let vmp0 = &pe.sections[report.vmp0_section];
    assert_eq!(vmp0.name_str(), ".vmp0");

    // (b) the embedded blob round-trips to exactly the compiler's program.
    let blob_off = vmp0.pointer_to_raw_data as usize;
    let blob = &output[blob_off..blob_off + vmp0.virtual_size as usize];
    let embedded = parse_blob(blob).expect("blob must parse");

    // Recompute the expected program from the same function and compare.
    let lifted = lift(&code, IMAGE_BASE + entry as u64);
    // Truncate at first ret, mirroring protect_function.
    let ret_idx = lifted.ops.iter().position(|o| matches!(o, vmguard_lift::Op::Ret)).unwrap();
    let func = vmguard_lift::Lifted {
        ops: lifted.ops[..=ret_idx].to_vec(),
        addrs: lifted.addrs[..=ret_idx].to_vec(),
        fully_supported: true,
    };
    let expected = vmguard_compile::compile(&func).unwrap();
    assert_eq!(embedded.code, expected.code, "embedded bytecode differs");
    assert_eq!(embedded.n_regs, expected.n_regs);
    assert_eq!(report.bytecode_len, expected.code.len());

    // (c) the embedded program actually reproduces the function's semantics.
    //     Run it on the VM and compare to the lifter Machine over random inputs.
    let mut seed = 0x1357_9BDFu64;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    for _ in 0..500 {
        let mut gpr = [0u64; 16];
        for g in gpr.iter_mut() {
            *g = next();
        }
        // Machine reference
        let mut m = Machine::new();
        m.gpr = gpr;
        assert!(m.run(&func.ops));
        // VM on the embedded program
        let mut vm = Vm::new(embedded.n_regs);
        #[allow(clippy::needless_range_loop)]
        for i in 0..16 {
            vm.regs[gpr_reg(i) as usize] = gpr[i];
        }
        for &fr in flag_regs().iter() {
            vm.regs[fr as usize] = 0;
        }
        vm.run(&embedded).unwrap();
        assert_eq!(
            vm.regs[gpr_reg(0) as usize], m.gpr[0],
            "embedded VM rax must match Machine"
        );
    }
}

#[test]
fn blob_roundtrip() {
    let code = leaf_code();
    let lifted = lift(&code, IMAGE_BASE + TEXT_RVA as u64);
    let ret_idx = lifted.ops.iter().position(|o| matches!(o, vmguard_lift::Op::Ret)).unwrap();
    let func = vmguard_lift::Lifted {
        ops: lifted.ops[..=ret_idx].to_vec(),
        addrs: lifted.addrs[..=ret_idx].to_vec(),
        fully_supported: true,
    };
    let prog = vmguard_compile::compile(&func).unwrap();
    let blob = make_blob(&prog);
    let back = parse_blob(&blob).unwrap();
    assert_eq!(back.code, prog.code);
    assert_eq!(back.n_regs, prog.n_regs);
    assert!(parse_blob(b"nope").is_none());
}
