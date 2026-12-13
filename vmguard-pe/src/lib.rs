//! vmguard-pe — a bounds-checked parser and rewriter for Windows PE32+
//! (x86-64) images.
//!
//! This is the first binary-level component of guitar-protector (phase
//! P21). Everything downstream — the lifter, the bytecode compiler, the
//! native stub generator — needs to read a compiled `.exe`/`.dll`, locate
//! and carve out functions, add new sections for VM bytecode and runtime,
//! and emit a loadable image back. A broken PE simply will not load, so
//! this module tolerates no sloppiness.
//!
//! Design decisions (see ROADMAP P21):
//!   * The parser keeps the **original bytes** as the source of truth.
//!     [`Pe::to_bytes`] starts from a clone of the original buffer and only
//!     overwrites the specific header fields it owns. Consequently an
//!     unmodified `parse → to_bytes` is **byte-for-byte identical** to the
//!     input (the round-trip invariant the tests assert), while a
//!     modification such as [`Pe::add_section`] changes exactly the bytes
//!     it must and nothing else. Overlay data, the DOS stub, the Rich
//!     header, inter-section padding and certificates are preserved
//!     untouched because they are never rewritten.
//!   * **The input is untrusted.** A malicious or corrupt PE will try to
//!     drive us out of bounds (huge `NumberOfSections`, `e_lfanew` past the
//!     end of the file, overlapping structures). Every field read goes
//!     through the bounds-checked [`Reader`] helpers and returns
//!     [`PeError`] instead of panicking.
//!
//! Only the structures P21 needs are modelled in full; deeper directories
//! (imports, relocations, TLS, exceptions, load-config) get their own
//! modules in later phases and are intentionally left as raw directory
//! entries here.

#![forbid(unsafe_code)]

use std::fmt;

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// `MZ` — the DOS header magic (`IMAGE_DOS_SIGNATURE`).
pub const DOS_MAGIC: u16 = 0x5A4D;
/// `PE\0\0` — the NT headers signature (`IMAGE_NT_SIGNATURE`).
pub const PE_SIGNATURE: u32 = 0x0000_4550;
/// `IMAGE_FILE_MACHINE_AMD64`. guitar-protector targets x86-64 only.
pub const MACHINE_AMD64: u16 = 0x8664;
/// `IMAGE_NT_OPTIONAL_HDR64_MAGIC` (PE32+).
pub const OPT_MAGIC_PE32PLUS: u16 = 0x020B;

/// Number of entries in the data-directory array for PE32+.
pub const NUM_DATA_DIRECTORIES: usize = 16;
/// Size of one `IMAGE_SECTION_HEADER` on disk.
pub const SECTION_HEADER_SIZE: usize = 40;
/// Size of one `IMAGE_DATA_DIRECTORY` on disk (RVA + size).
pub const DATA_DIRECTORY_SIZE: usize = 8;

// Section characteristics flags (subset used here).
pub const SCN_CNT_CODE: u32 = 0x0000_0020;
pub const SCN_CNT_INITIALIZED_DATA: u32 = 0x0000_0040;
pub const SCN_MEM_EXECUTE: u32 = 0x2000_0000;
pub const SCN_MEM_READ: u32 = 0x4000_0000;
pub const SCN_MEM_WRITE: u32 = 0x8000_0000;

/// Indices into the data directory array (`IMAGE_DIRECTORY_ENTRY_*`).
pub mod dir {
    pub const EXPORT: usize = 0;
    pub const IMPORT: usize = 1;
    pub const RESOURCE: usize = 2;
    pub const EXCEPTION: usize = 3;
    pub const SECURITY: usize = 4;
    pub const BASERELOC: usize = 5;
    pub const DEBUG: usize = 6;
    pub const ARCHITECTURE: usize = 7;
    pub const GLOBALPTR: usize = 8;
    pub const TLS: usize = 9;
    pub const LOAD_CONFIG: usize = 10;
    pub const BOUND_IMPORT: usize = 11;
    pub const IAT: usize = 12;
    pub const DELAY_IMPORT: usize = 13;
    pub const CLR: usize = 14;
    pub const RESERVED: usize = 15;
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeError {
    /// A read would have run past the end of the buffer.
    OutOfBounds { offset: usize, len: usize, size: usize },
    /// `e_magic` was not `MZ`.
    BadDosMagic(u16),
    /// The NT signature was not `PE\0\0`.
    BadPeSignature(u32),
    /// Not a PE32+ optional header.
    NotPe32Plus(u16),
    /// Machine is not AMD64 — guitar-protector is x86-64 only.
    NotAmd64(u16),
    /// A declared field (section count, header size) is implausible for the
    /// file size, i.e. the file is truncated or the field is hostile.
    Inconsistent(&'static str),
    /// There is no room in the header region for another section header, and
    /// header expansion is not implemented in P21.
    NoRoomForSection,
    /// An alignment field was zero or not a power of two.
    BadAlignment(&'static str),
}

impl fmt::Display for PeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PeError::OutOfBounds { offset, len, size } => write!(
                f,
                "read of {len} bytes at offset {offset} exceeds image size {size}"
            ),
            PeError::BadDosMagic(m) => write!(f, "bad DOS magic 0x{m:04X}, expected MZ"),
            PeError::BadPeSignature(s) => write!(f, "bad PE signature 0x{s:08X}"),
            PeError::NotPe32Plus(m) => write!(f, "optional header magic 0x{m:04X} is not PE32+"),
            PeError::NotAmd64(m) => write!(f, "machine 0x{m:04X} is not AMD64"),
            PeError::Inconsistent(w) => write!(f, "inconsistent/hostile field: {w}"),
            PeError::NoRoomForSection => write!(f, "no room in headers for another section"),
            PeError::BadAlignment(w) => write!(f, "bad alignment field: {w}"),
        }
    }
}

impl std::error::Error for PeError {}

pub type Result<T> = std::result::Result<T, PeError>;

// ---------------------------------------------------------------------------
// Little-endian bounds-checked reader
// ---------------------------------------------------------------------------

/// A cursor over the image bytes that refuses every out-of-bounds read.
struct Reader<'a> {
    data: &'a [u8],
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Reader { data }
    }

    fn slice(&self, offset: usize, len: usize) -> Result<&'a [u8]> {
        let end = offset.checked_add(len).ok_or(PeError::OutOfBounds {
            offset,
            len,
            size: self.data.len(),
        })?;
        self.data.get(offset..end).ok_or(PeError::OutOfBounds {
            offset,
            len,
            size: self.data.len(),
        })
    }

    fn u8(&self, offset: usize) -> Result<u8> {
        Ok(self.slice(offset, 1)?[0])
    }
    fn u16(&self, offset: usize) -> Result<u16> {
        let b = self.slice(offset, 2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }
    fn u32(&self, offset: usize) -> Result<u32> {
        let b = self.slice(offset, 4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn u64(&self, offset: usize) -> Result<u64> {
        let b = self.slice(offset, 8)?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }
}

/// Write a little-endian value into `buf` at `offset`. The offset is always
/// one we parsed from this very buffer, so it is in range; we assert rather
/// than return a Result to keep [`Pe::to_bytes`] infallible.
fn put_u16(buf: &mut [u8], offset: usize, v: u16) {
    buf[offset..offset + 2].copy_from_slice(&v.to_le_bytes());
}
fn put_u32(buf: &mut [u8], offset: usize, v: u32) {
    buf[offset..offset + 4].copy_from_slice(&v.to_le_bytes());
}
fn put_u64(buf: &mut [u8], offset: usize, v: u64) {
    buf[offset..offset + 8].copy_from_slice(&v.to_le_bytes());
}

/// Round `value` up to the next multiple of `align` (a power of two).
fn align_up(value: u64, align: u64) -> u64 {
    debug_assert!(align.is_power_of_two());
    (value + align - 1) & !(align - 1)
}

// ---------------------------------------------------------------------------
// Header structures
// ---------------------------------------------------------------------------

/// `IMAGE_FILE_HEADER`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileHeader {
    pub machine: u16,
    pub number_of_sections: u16,
    pub time_date_stamp: u32,
    pub pointer_to_symbol_table: u32,
    pub number_of_symbols: u32,
    pub size_of_optional_header: u16,
    pub characteristics: u16,
}

/// One `IMAGE_DATA_DIRECTORY` (RVA + size).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DataDirectory {
    pub virtual_address: u32,
    pub size: u32,
}

/// `IMAGE_OPTIONAL_HEADER64` (the fixed part plus the 16 data directories).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OptionalHeader64 {
    pub magic: u16,
    pub major_linker_version: u8,
    pub minor_linker_version: u8,
    pub size_of_code: u32,
    pub size_of_initialized_data: u32,
    pub size_of_uninitialized_data: u32,
    pub address_of_entry_point: u32,
    pub base_of_code: u32,
    pub image_base: u64,
    pub section_alignment: u32,
    pub file_alignment: u32,
    pub major_os_version: u16,
    pub minor_os_version: u16,
    pub major_image_version: u16,
    pub minor_image_version: u16,
    pub major_subsystem_version: u16,
    pub minor_subsystem_version: u16,
    pub win32_version_value: u32,
    pub size_of_image: u32,
    pub size_of_headers: u32,
    pub checksum: u32,
    pub subsystem: u16,
    pub dll_characteristics: u16,
    pub size_of_stack_reserve: u64,
    pub size_of_stack_commit: u64,
    pub size_of_heap_reserve: u64,
    pub size_of_heap_commit: u64,
    pub loader_flags: u32,
    pub number_of_rva_and_sizes: u32,
    pub data_directories: Vec<DataDirectory>,
}

/// `IMAGE_SECTION_HEADER`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SectionHeader {
    /// The raw 8-byte name field (may be non-UTF-8 / not NUL-terminated).
    pub name: [u8; 8],
    pub virtual_size: u32,
    pub virtual_address: u32,
    pub size_of_raw_data: u32,
    pub pointer_to_raw_data: u32,
    pub pointer_to_relocations: u32,
    pub pointer_to_line_numbers: u32,
    pub number_of_relocations: u16,
    pub number_of_line_numbers: u16,
    pub characteristics: u32,
    /// Byte offset of this header within the image (used for write-back).
    off: usize,
}

impl SectionHeader {
    /// The section name as a lossy string with trailing NULs trimmed.
    pub fn name_str(&self) -> String {
        let end = self.name.iter().position(|&b| b == 0).unwrap_or(8);
        String::from_utf8_lossy(&self.name[..end]).into_owned()
    }
}

// ---------------------------------------------------------------------------
// The parsed image
// ---------------------------------------------------------------------------

/// A parsed PE32+ image. Holds the original bytes plus the offsets needed to
/// write header fields back in place.
#[derive(Debug, Clone)]
pub struct Pe {
    raw: Vec<u8>,
    e_lfanew: u32,
    pub file_header: FileHeader,
    pub opt: OptionalHeader64,
    pub sections: Vec<SectionHeader>,
    off_file_header: usize,
    off_optional_header: usize,
    off_section_table: usize,
}

impl Pe {
    /// Parse a PE32+ (x86-64) image. Every field is bounds-checked against
    /// the buffer length; a truncated or hostile file yields [`PeError`]
    /// rather than a panic.
    pub fn parse(bytes: &[u8]) -> Result<Pe> {
        let r = Reader::new(bytes);

        // --- DOS header ---
        let e_magic = r.u16(0)?;
        if e_magic != DOS_MAGIC {
            return Err(PeError::BadDosMagic(e_magic));
        }
        let e_lfanew = r.u32(0x3C)?;
        let nt = e_lfanew as usize;

        // --- NT signature ---
        let signature = r.u32(nt)?;
        if signature != PE_SIGNATURE {
            return Err(PeError::BadPeSignature(signature));
        }

        // --- File header ---
        let off_fh = nt + 4;
        let file_header = FileHeader {
            machine: r.u16(off_fh)?,
            number_of_sections: r.u16(off_fh + 2)?,
            time_date_stamp: r.u32(off_fh + 4)?,
            pointer_to_symbol_table: r.u32(off_fh + 8)?,
            number_of_symbols: r.u32(off_fh + 12)?,
            size_of_optional_header: r.u16(off_fh + 16)?,
            characteristics: r.u16(off_fh + 18)?,
        };
        if file_header.machine != MACHINE_AMD64 {
            return Err(PeError::NotAmd64(file_header.machine));
        }

        // --- Optional header ---
        let off_opt = off_fh + 20;
        let magic = r.u16(off_opt)?;
        if magic != OPT_MAGIC_PE32PLUS {
            return Err(PeError::NotPe32Plus(magic));
        }
        let number_of_rva_and_sizes = r.u32(off_opt + 108)?;
        // Clamp the directory count so a hostile value cannot drive us OOB;
        // the real array can never exceed 16 for PE32+.
        let ndir = (number_of_rva_and_sizes as usize).min(NUM_DATA_DIRECTORIES);
        let mut data_directories = Vec::with_capacity(ndir);
        for i in 0..ndir {
            let base = off_opt + 112 + i * DATA_DIRECTORY_SIZE;
            data_directories.push(DataDirectory {
                virtual_address: r.u32(base)?,
                size: r.u32(base + 4)?,
            });
        }

        let opt = OptionalHeader64 {
            magic,
            major_linker_version: r.u8(off_opt + 2)?,
            minor_linker_version: r.u8(off_opt + 3)?,
            size_of_code: r.u32(off_opt + 4)?,
            size_of_initialized_data: r.u32(off_opt + 8)?,
            size_of_uninitialized_data: r.u32(off_opt + 12)?,
            address_of_entry_point: r.u32(off_opt + 16)?,
            base_of_code: r.u32(off_opt + 20)?,
            image_base: r.u64(off_opt + 24)?,
            section_alignment: r.u32(off_opt + 32)?,
            file_alignment: r.u32(off_opt + 36)?,
            major_os_version: r.u16(off_opt + 40)?,
            minor_os_version: r.u16(off_opt + 42)?,
            major_image_version: r.u16(off_opt + 44)?,
            minor_image_version: r.u16(off_opt + 46)?,
            major_subsystem_version: r.u16(off_opt + 48)?,
            minor_subsystem_version: r.u16(off_opt + 50)?,
            win32_version_value: r.u32(off_opt + 52)?,
            size_of_image: r.u32(off_opt + 56)?,
            size_of_headers: r.u32(off_opt + 60)?,
            checksum: r.u32(off_opt + 64)?,
            subsystem: r.u16(off_opt + 68)?,
            dll_characteristics: r.u16(off_opt + 70)?,
            size_of_stack_reserve: r.u64(off_opt + 72)?,
            size_of_stack_commit: r.u64(off_opt + 80)?,
            size_of_heap_reserve: r.u64(off_opt + 88)?,
            size_of_heap_commit: r.u64(off_opt + 96)?,
            loader_flags: r.u32(off_opt + 104)?,
            number_of_rva_and_sizes,
            data_directories,
        };

        if opt.section_alignment == 0 || !opt.section_alignment.is_power_of_two() {
            return Err(PeError::BadAlignment("section_alignment"));
        }
        if opt.file_alignment == 0 || !opt.file_alignment.is_power_of_two() {
            return Err(PeError::BadAlignment("file_alignment"));
        }

        // --- Section table ---
        // It immediately follows the optional header, whose declared size the
        // loader trusts, so we honour SizeOfOptionalHeader rather than assume
        // the fixed 240-byte layout.
        let off_sections = off_opt + file_header.size_of_optional_header as usize;
        let nsec = file_header.number_of_sections as usize;
        // A section table bigger than the file is a corrupt/hostile header.
        let table_end = off_sections
            .checked_add(nsec * SECTION_HEADER_SIZE)
            .ok_or(PeError::Inconsistent("section table overflows usize"))?;
        if table_end > bytes.len() {
            return Err(PeError::Inconsistent("section table past end of file"));
        }

        let mut sections = Vec::with_capacity(nsec);
        for i in 0..nsec {
            let base = off_sections + i * SECTION_HEADER_SIZE;
            let mut name = [0u8; 8];
            name.copy_from_slice(r.slice(base, 8)?);
            sections.push(SectionHeader {
                name,
                virtual_size: r.u32(base + 8)?,
                virtual_address: r.u32(base + 12)?,
                size_of_raw_data: r.u32(base + 16)?,
                pointer_to_raw_data: r.u32(base + 20)?,
                pointer_to_relocations: r.u32(base + 24)?,
                pointer_to_line_numbers: r.u32(base + 28)?,
                number_of_relocations: r.u16(base + 32)?,
                number_of_line_numbers: r.u16(base + 34)?,
                characteristics: r.u32(base + 36)?,
                off: base,
            });
        }

        Ok(Pe {
            raw: bytes.to_vec(),
            e_lfanew,
            file_header,
            opt,
            sections,
            off_file_header: off_fh,
            off_optional_header: off_opt,
            off_section_table: off_sections,
        })
    }

    /// The RVA of the entry point.
    pub fn entry_point(&self) -> u32 {
        self.opt.address_of_entry_point
    }

    /// Borrow the original image bytes.
    pub fn bytes(&self) -> &[u8] {
        &self.raw
    }

    /// Translate a relative virtual address to a file offset, if it lands in
    /// a section's raw data. Returns `None` for RVAs in headers-only or
    /// uninitialised (BSS) regions.
    pub fn rva_to_offset(&self, rva: u32) -> Option<usize> {
        for s in &self.sections {
            let start = s.virtual_address;
            let end = start.wrapping_add(s.virtual_size.max(s.size_of_raw_data));
            if rva >= start && rva < end {
                let delta = rva - start;
                if delta < s.size_of_raw_data {
                    return Some(s.pointer_to_raw_data as usize + delta as usize);
                }
                return None; // inside the section but in its BSS tail
            }
        }
        None
    }

    /// Serialize the image. Starting from a clone of the original bytes, only
    /// the header fields this struct owns are written back, so an unmodified
    /// image round-trips byte-for-byte and a modified one changes only what
    /// it must.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = self.raw.clone();

        // DOS: e_lfanew (unchanged, but keep the write path honest).
        put_u32(&mut buf, 0x3C, self.e_lfanew);

        // File header.
        let fh = self.off_file_header;
        put_u16(&mut buf, fh, self.file_header.machine);
        put_u16(&mut buf, fh + 2, self.file_header.number_of_sections);
        put_u32(&mut buf, fh + 4, self.file_header.time_date_stamp);
        put_u32(&mut buf, fh + 8, self.file_header.pointer_to_symbol_table);
        put_u32(&mut buf, fh + 12, self.file_header.number_of_symbols);
        put_u16(&mut buf, fh + 16, self.file_header.size_of_optional_header);
        put_u16(&mut buf, fh + 18, self.file_header.characteristics);

        // Optional header.
        let o = self.off_optional_header;
        put_u16(&mut buf, o, self.opt.magic);
        buf[o + 2] = self.opt.major_linker_version;
        buf[o + 3] = self.opt.minor_linker_version;
        put_u32(&mut buf, o + 4, self.opt.size_of_code);
        put_u32(&mut buf, o + 8, self.opt.size_of_initialized_data);
        put_u32(&mut buf, o + 12, self.opt.size_of_uninitialized_data);
        put_u32(&mut buf, o + 16, self.opt.address_of_entry_point);
        put_u32(&mut buf, o + 20, self.opt.base_of_code);
        put_u64(&mut buf, o + 24, self.opt.image_base);
        put_u32(&mut buf, o + 32, self.opt.section_alignment);
        put_u32(&mut buf, o + 36, self.opt.file_alignment);
        put_u16(&mut buf, o + 40, self.opt.major_os_version);
        put_u16(&mut buf, o + 42, self.opt.minor_os_version);
        put_u16(&mut buf, o + 44, self.opt.major_image_version);
        put_u16(&mut buf, o + 46, self.opt.minor_image_version);
        put_u16(&mut buf, o + 48, self.opt.major_subsystem_version);
        put_u16(&mut buf, o + 50, self.opt.minor_subsystem_version);
        put_u32(&mut buf, o + 52, self.opt.win32_version_value);
        put_u32(&mut buf, o + 56, self.opt.size_of_image);
        put_u32(&mut buf, o + 60, self.opt.size_of_headers);
        put_u32(&mut buf, o + 64, self.opt.checksum);
        put_u16(&mut buf, o + 68, self.opt.subsystem);
        put_u16(&mut buf, o + 70, self.opt.dll_characteristics);
        put_u64(&mut buf, o + 72, self.opt.size_of_stack_reserve);
        put_u64(&mut buf, o + 80, self.opt.size_of_stack_commit);
        put_u64(&mut buf, o + 88, self.opt.size_of_heap_reserve);
        put_u64(&mut buf, o + 96, self.opt.size_of_heap_commit);
        put_u32(&mut buf, o + 104, self.opt.loader_flags);
        put_u32(&mut buf, o + 108, self.opt.number_of_rva_and_sizes);
        for (i, d) in self.opt.data_directories.iter().enumerate() {
            let base = o + 112 + i * DATA_DIRECTORY_SIZE;
            put_u32(&mut buf, base, d.virtual_address);
            put_u32(&mut buf, base + 4, d.size);
        }

        // Section table.
        for s in &self.sections {
            let b = s.off;
            buf[b..b + 8].copy_from_slice(&s.name);
            put_u32(&mut buf, b + 8, s.virtual_size);
            put_u32(&mut buf, b + 12, s.virtual_address);
            put_u32(&mut buf, b + 16, s.size_of_raw_data);
            put_u32(&mut buf, b + 20, s.pointer_to_raw_data);
            put_u32(&mut buf, b + 24, s.pointer_to_relocations);
            put_u32(&mut buf, b + 28, s.pointer_to_line_numbers);
            put_u16(&mut buf, b + 32, s.number_of_relocations);
            put_u16(&mut buf, b + 34, s.number_of_line_numbers);
            put_u32(&mut buf, b + 36, s.characteristics);
        }

        buf
    }

    /// Append a new section carrying `data`, returning its index.
    ///
    /// This is the operation the packer and VM-runtime injector need: it adds
    /// a `.vmp0`/`.vmp1`-style section to the end of the image. It updates
    /// `NumberOfSections`, `SizeOfImage`, lays the raw data out at a
    /// file-aligned offset at the end of the file, and writes a new section
    /// header into the free space after the existing table. Header expansion
    /// (when that free space is exhausted) is deferred to a later phase and
    /// reported as [`PeError::NoRoomForSection`] here.
    ///
    /// `name` is truncated/padded to 8 bytes. The `CheckSum` is zeroed because
    /// any content change invalidates it; recomputation lives in a later
    /// phase (and only matters for drivers and some system DLLs).
    pub fn add_section(&mut self, name: &str, data: &[u8], characteristics: u32) -> Result<usize> {
        let file_align = self.opt.file_alignment as u64;
        let sect_align = self.opt.section_alignment as u64;

        // 1. Room for one more section header, before SizeOfHeaders.
        let new_header_off = self.off_section_table + self.sections.len() * SECTION_HEADER_SIZE;
        if new_header_off + SECTION_HEADER_SIZE > self.opt.size_of_headers as usize {
            return Err(PeError::NoRoomForSection);
        }

        // 2. Virtual address: past the furthest extent of every section.
        let max_rva_end = self
            .sections
            .iter()
            .map(|s| s.virtual_address as u64 + s.virtual_size.max(s.size_of_raw_data) as u64)
            .max()
            .unwrap_or(self.opt.size_of_headers as u64);
        let new_va = align_up(max_rva_end, sect_align);

        // 3. Raw data: appended at a file-aligned offset at end of file.
        let ptr_raw = align_up(self.raw.len() as u64, file_align);
        let raw_size = align_up(data.len() as u64, file_align);

        // Guard against a 32-bit field overflow on a pathologically large image.
        if ptr_raw + raw_size > u32::MAX as u64 || new_va + raw_size > u32::MAX as u64 {
            return Err(PeError::Inconsistent("new section exceeds 32-bit offset range"));
        }

        // 4. Physically grow the buffer: pad to ptr_raw, write data, pad to raw_size.
        self.raw.resize(ptr_raw as usize, 0);
        self.raw.extend_from_slice(data);
        self.raw.resize((ptr_raw + raw_size) as usize, 0);

        // 5. Build and record the header.
        let mut name_bytes = [0u8; 8];
        let nb = name.as_bytes();
        let n = nb.len().min(8);
        name_bytes[..n].copy_from_slice(&nb[..n]);

        let header = SectionHeader {
            name: name_bytes,
            virtual_size: data.len() as u32,
            virtual_address: new_va as u32,
            size_of_raw_data: raw_size as u32,
            pointer_to_raw_data: ptr_raw as u32,
            pointer_to_relocations: 0,
            pointer_to_line_numbers: 0,
            number_of_relocations: 0,
            number_of_line_numbers: 0,
            characteristics,
            off: new_header_off,
        };
        self.sections.push(header);

        // 6. Fix up the headers that describe the new layout.
        self.file_header.number_of_sections = self.sections.len() as u16;
        self.opt.size_of_image = align_up(new_va + data.len() as u64, sect_align) as u32;
        self.opt.checksum = 0;

        Ok(self.sections.len() - 1)
    }
}
