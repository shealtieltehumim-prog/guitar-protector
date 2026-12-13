//! P21 verification tests for `vmguard-pe`.
//!
//! These build a minimal but structurally valid PE32+ image entirely in
//! memory, so the test is deterministic and needs no external toolchain in
//! CI. (A separate, out-of-band check in the repo's ROADMAP covers a *real*
//! mingw-compiled `.exe` round-tripped and run under Wine — the empirical
//! proof the project insists on; this file is the fast regression net.)

use vmguard_pe::*;

fn put_u16(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_le_bytes());
}
fn put_u32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}
fn put_u64(b: &mut [u8], off: usize, v: u64) {
    b[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

/// Build a two-section PE32+ image with internally consistent headers.
fn build_min_pe() -> Vec<u8> {
    const E_LFANEW: usize = 0x80;
    const FILE_ALIGN: u32 = 0x200;
    const SECT_ALIGN: u32 = 0x1000;
    const SIZE_OF_HEADERS: u32 = 0x200;
    const FILE_SIZE: usize = 0x600;

    let mut b = vec![0u8; FILE_SIZE];

    // DOS header.
    put_u16(&mut b, 0, DOS_MAGIC);
    put_u32(&mut b, 0x3C, E_LFANEW as u32);

    // NT signature.
    put_u32(&mut b, E_LFANEW, PE_SIGNATURE);

    // File header (at E_LFANEW + 4).
    let fh = E_LFANEW + 4;
    put_u16(&mut b, fh, MACHINE_AMD64);
    put_u16(&mut b, fh + 2, 2); // number of sections
    put_u16(&mut b, fh + 16, 240); // size of optional header
    put_u16(&mut b, fh + 18, 0x0022); // EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE

    // Optional header (at fh + 20).
    let o = fh + 20;
    put_u16(&mut b, o, OPT_MAGIC_PE32PLUS);
    put_u32(&mut b, o + 16, 0x1000); // entry point
    put_u64(&mut b, o + 24, 0x1_4000_0000); // image base
    put_u32(&mut b, o + 32, SECT_ALIGN);
    put_u32(&mut b, o + 36, FILE_ALIGN);
    put_u16(&mut b, o + 68, 3); // subsystem = console
    put_u32(&mut b, o + 56, 0x3000); // size of image
    put_u32(&mut b, o + 60, SIZE_OF_HEADERS);
    put_u32(&mut b, o + 108, NUM_DATA_DIRECTORIES as u32);

    // Section table (at o + 240).
    let st = o + 240;
    // .text
    b[st..st + 5].copy_from_slice(b".text");
    put_u32(&mut b, st + 8, 0x100); // virtual size
    put_u32(&mut b, st + 12, 0x1000); // VA
    put_u32(&mut b, st + 16, 0x200); // size of raw data
    put_u32(&mut b, st + 20, 0x200); // pointer to raw data
    put_u32(&mut b, st + 36, SCN_CNT_CODE | SCN_MEM_EXECUTE | SCN_MEM_READ);
    // .data
    let st2 = st + SECTION_HEADER_SIZE;
    b[st2..st2 + 5].copy_from_slice(b".data");
    put_u32(&mut b, st2 + 8, 0x100);
    put_u32(&mut b, st2 + 12, 0x2000);
    put_u32(&mut b, st2 + 16, 0x200);
    put_u32(&mut b, st2 + 20, 0x400);
    put_u32(&mut b, st2 + 36, SCN_CNT_INITIALIZED_DATA | SCN_MEM_READ | SCN_MEM_WRITE);

    // Some recognisable raw data in each section.
    for (i, byte) in b[0x200..0x400].iter_mut().enumerate() {
        *byte = (i & 0xFF) as u8;
    }
    for (i, byte) in b[0x400..0x600].iter_mut().enumerate() {
        *byte = (0xFF - (i & 0xFF)) as u8;
    }

    b
}

#[test]
fn parses_expected_fields() {
    let img = build_min_pe();
    let pe = Pe::parse(&img).expect("valid PE should parse");
    assert_eq!(pe.file_header.machine, MACHINE_AMD64);
    assert_eq!(pe.sections.len(), 2);
    assert_eq!(pe.entry_point(), 0x1000);
    assert_eq!(pe.opt.image_base, 0x1_4000_0000);
    assert_eq!(pe.sections[0].name_str(), ".text");
    assert_eq!(pe.sections[1].name_str(), ".data");
    assert_eq!(pe.opt.data_directories.len(), NUM_DATA_DIRECTORIES);
}

#[test]
fn roundtrip_is_byte_for_byte() {
    let img = build_min_pe();
    let pe = Pe::parse(&img).expect("parse");
    let out = pe.to_bytes();
    assert_eq!(out, img, "unmodified round-trip must be identical");
}

#[test]
fn rva_to_offset_maps_sections() {
    let img = build_min_pe();
    let pe = Pe::parse(&img).expect("parse");
    // Start of .text.
    assert_eq!(pe.rva_to_offset(0x1000), Some(0x200));
    // Middle of .data.
    assert_eq!(pe.rva_to_offset(0x2000 + 0x10), Some(0x400 + 0x10));
    // An RVA in no section.
    assert_eq!(pe.rva_to_offset(0x9999_0000), None);
}

#[test]
fn add_section_produces_valid_image() {
    let img = build_min_pe();
    let mut pe = Pe::parse(&img).expect("parse");
    let payload: Vec<u8> = (0..300u32).map(|i| (i & 0xFF) as u8).collect();
    let idx = pe
        .add_section(".vmp0", &payload, SCN_CNT_INITIALIZED_DATA | SCN_MEM_READ)
        .expect("add_section should succeed — there is header room");
    assert_eq!(idx, 2);

    let out = pe.to_bytes();
    // Re-parse the rewritten image: it must still be a valid PE with 3 sections.
    let re = Pe::parse(&out).expect("rewritten image must re-parse");
    assert_eq!(re.file_header.number_of_sections, 3);
    assert_eq!(re.sections.len(), 3);
    let s = &re.sections[2];
    assert_eq!(s.name_str(), ".vmp0");
    assert_eq!(s.virtual_size, 300);

    // Section alignment invariants.
    assert_eq!(s.virtual_address % re.opt.section_alignment, 0);
    assert_eq!(s.pointer_to_raw_data % re.opt.file_alignment, 0);
    assert_eq!(s.size_of_raw_data % re.opt.file_alignment, 0);
    assert!(s.size_of_raw_data >= 300);

    // The payload is physically present at its file offset.
    let off = s.pointer_to_raw_data as usize;
    assert_eq!(&out[off..off + 300], &payload[..]);

    // SizeOfImage grew to cover the new section; checksum was invalidated.
    assert!(re.opt.size_of_image as u64 >= s.virtual_address as u64 + 300);
    assert_eq!(re.opt.checksum, 0);
}

#[test]
fn hostile_inputs_error_without_panicking() {
    // Empty buffer.
    assert!(matches!(Pe::parse(&[]), Err(PeError::OutOfBounds { .. })));
    // Good DOS magic but e_lfanew points past the end.
    let mut b = vec![0u8; 64];
    put_u16(&mut b, 0, DOS_MAGIC);
    put_u32(&mut b, 0x3C, 0xFFFF_0000);
    assert!(matches!(Pe::parse(&b), Err(PeError::OutOfBounds { .. })));
    // Wrong DOS magic.
    let mut b2 = build_min_pe();
    put_u16(&mut b2, 0, 0x1234);
    assert!(matches!(Pe::parse(&b2), Err(PeError::BadDosMagic(_))));
    // Hostile section count (claims thousands of sections in a tiny file).
    let mut b3 = build_min_pe();
    let fh = 0x80 + 4;
    put_u16(&mut b3, fh + 2, 0xFFFF);
    assert!(matches!(Pe::parse(&b3), Err(PeError::Inconsistent(_))));
    // Non-AMD64 machine is rejected (x86-64 only).
    let mut b4 = build_min_pe();
    put_u16(&mut b4, fh, 0x014C); // i386
    assert!(matches!(Pe::parse(&b4), Err(PeError::NotAmd64(_))));
}
