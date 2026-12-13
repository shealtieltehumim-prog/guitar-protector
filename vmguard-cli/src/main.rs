//! `vmguard` — the guitar-protector command-line tool.
//!
//! At phase P21 it does the groundwork the protector is built on: inspect a
//! PE32+ image and rewrite it. As later phases land (lifting, VM compilation,
//! packing) they are wired in here behind the `protect` subcommand.

use std::process::ExitCode;

use vmguard_lift::{lift, Op};
use vmguard_pe::{Pe, SCN_CNT_INITIALIZED_DATA, SCN_MEM_READ};

fn usage() -> &'static str {
    "vmguard — guitar-protector (x86-64 PE protector)\n\
     \n\
     USAGE:\n\
     \x20 vmguard info       <in.exe>\n\
     \x20 vmguard roundtrip  <in.exe> <out.exe>\n\
     \x20 vmguard addsection <in.exe> <out.exe> <name> <nbytes>\n\
     \x20 vmguard lift       <in.exe> [maxbytes]\n\
     \x20 vmguard protect    <in.exe> <out.exe> [func_rva_hex] [maxlen]\n\
     \n\
     `roundtrip` must reproduce the input byte-for-byte; `addsection` appends\n\
     a zero-filled section and rewrites the headers; `lift` decodes the code\n\
     at the entry point into IR and reports P22 instruction coverage;\n\
     `protect` lifts+compiles a function (default: the entry point) to VM\n\
     bytecode and embeds it as a .vmp0 section (P25 increment 1).\n"
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: &[String]) -> Result<(), String> {
    let cmd = args.get(1).map(String::as_str).unwrap_or("");
    match cmd {
        "info" => {
            let path = args.get(2).ok_or_else(|| usage().to_string())?;
            let bytes = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
            let pe = Pe::parse(&bytes).map_err(|e| e.to_string())?;
            print_info(&pe);
            Ok(())
        }
        "roundtrip" => {
            let (inp, out) = (
                args.get(2).ok_or_else(|| usage().to_string())?,
                args.get(3).ok_or_else(|| usage().to_string())?,
            );
            let bytes = std::fs::read(inp).map_err(|e| format!("{inp}: {e}"))?;
            let pe = Pe::parse(&bytes).map_err(|e| e.to_string())?;
            let out_bytes = pe.to_bytes();
            if out_bytes != bytes {
                return Err("round-trip is not byte-for-byte identical".into());
            }
            std::fs::write(out, &out_bytes).map_err(|e| format!("{out}: {e}"))?;
            println!("round-trip OK ({} bytes, identical)", out_bytes.len());
            Ok(())
        }
        "addsection" => {
            let inp = args.get(2).ok_or_else(|| usage().to_string())?;
            let out = args.get(3).ok_or_else(|| usage().to_string())?;
            let name = args.get(4).ok_or_else(|| usage().to_string())?;
            let nbytes: usize = args
                .get(5)
                .ok_or_else(|| usage().to_string())?
                .parse()
                .map_err(|_| "nbytes must be an integer".to_string())?;
            let bytes = std::fs::read(inp).map_err(|e| format!("{inp}: {e}"))?;
            let mut pe = Pe::parse(&bytes).map_err(|e| e.to_string())?;
            let idx = pe
                .add_section(name, &vec![0u8; nbytes], SCN_CNT_INITIALIZED_DATA | SCN_MEM_READ)
                .map_err(|e| e.to_string())?;
            std::fs::write(out, pe.to_bytes()).map_err(|e| format!("{out}: {e}"))?;
            // Re-parse what we wrote to prove it is still a valid image.
            let check = std::fs::read(out).map_err(|e| format!("{out}: {e}"))?;
            Pe::parse(&check).map_err(|e| format!("output failed re-parse: {e}"))?;
            println!(
                "added section #{idx} '{}' ({} bytes), re-parse OK",
                name, nbytes
            );
            Ok(())
        }
        "lift" => {
            let path = args.get(2).ok_or_else(|| usage().to_string())?;
            let maxbytes: usize = args
                .get(3)
                .map(|s| s.parse().map_err(|_| "maxbytes must be an integer".to_string()))
                .transpose()?
                .unwrap_or(4096);
            let bytes = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
            let pe = Pe::parse(&bytes).map_err(|e| e.to_string())?;
            let entry = pe.entry_point();
            let off = pe
                .rva_to_offset(entry)
                .ok_or_else(|| format!("entry RVA 0x{entry:08X} has no file offset"))?;
            let end = (off + maxbytes).min(bytes.len());
            let ip = pe.opt.image_base + entry as u64;
            let lifted = lift(&bytes[off..end], ip);
            let total = lifted.ops.len();
            let supported = total - lifted.unsupported_count();
            println!(
                "lifted {total} instructions from entry 0x{ip:016X} ({supported}/{total} supported by P22)"
            );
            // Stop at the first long run of INT3 alignment padding (not code).
            let mut int3_run = 0u32;
            for (op, &addr) in lifted.ops.iter().zip(lifted.addrs.iter()) {
                let is_int3 = matches!(op, Op::Unsupported(m) if m == "Int3");
                int3_run = if is_int3 { int3_run + 1 } else { 0 };
                if int3_run > 3 {
                    println!("  .. (INT3 padding, stopped)");
                    break;
                }
                match op {
                    Op::Unsupported(m) => println!("  ?? {addr:#010x}  unsupported: {m}"),
                    other => println!("  ok {addr:#010x}  {other:?}"),
                }
            }
            Ok(())
        }
        "protect" => {
            let inp = args.get(2).ok_or_else(|| usage().to_string())?;
            let out = args.get(3).ok_or_else(|| usage().to_string())?;
            let bytes = std::fs::read(inp).map_err(|e| format!("{inp}: {e}"))?;
            let pe = Pe::parse(&bytes).map_err(|e| e.to_string())?;
            let func_rva = match args.get(4) {
                Some(s) => u32::from_str_radix(s.trim_start_matches("0x"), 16)
                    .map_err(|_| "func_rva must be hex".to_string())?,
                None => pe.entry_point(),
            };
            let maxlen: usize = args
                .get(5)
                .map(|s| s.parse().map_err(|_| "maxlen must be an integer".to_string()))
                .transpose()?
                .unwrap_or(4096);
            let (output, report) = vmguard_protect::protect_function(&bytes, func_rva, maxlen)
                .map_err(|e| e.to_string())?;
            std::fs::write(out, &output).map_err(|e| format!("{out}: {e}"))?;
            // Re-parse to prove the rewrite is a valid image.
            Pe::parse(&output).map_err(|e| format!("output failed re-parse: {e}"))?;
            println!(
                "protected function @ RVA 0x{:08X}: {} ops -> {} bytes VM bytecode, embedded as \
                 .vmp0 (section #{}) at RVA 0x{:08X}; output re-parses OK",
                report.func_rva,
                report.ops_lifted,
                report.bytecode_len,
                report.vmp0_section,
                report.vmp0_rva
            );
            println!(
                "note: P25 inc1 embeds bytecode only; the enter/exit stub, embedded runtime and \
                 entry patch are later increments, so the original function is left intact."
            );
            Ok(())
        }
        "" | "-h" | "--help" | "help" => {
            print!("{}", usage());
            Ok(())
        }
        other => Err(format!("unknown command '{other}'\n\n{}", usage())),
    }
}

fn print_info(pe: &Pe) {
    println!("machine            : AMD64 (0x{:04X})", pe.file_header.machine);
    println!("sections           : {}", pe.file_header.number_of_sections);
    println!("entry point (RVA)  : 0x{:08X}", pe.entry_point());
    println!("image base         : 0x{:016X}", pe.opt.image_base);
    println!("section alignment  : 0x{:X}", pe.opt.section_alignment);
    println!("file alignment     : 0x{:X}", pe.opt.file_alignment);
    println!("size of image      : 0x{:X}", pe.opt.size_of_image);
    println!("size of headers    : 0x{:X}", pe.opt.size_of_headers);
    println!("subsystem          : {}", pe.opt.subsystem);
    println!("\n  {:<8} {:>10} {:>10} {:>10} {:>10}  flags", "name", "VA", "vsize", "rawptr", "rawsize");
    for s in &pe.sections {
        println!(
            "  {:<8} 0x{:08X} 0x{:08X} 0x{:08X} 0x{:08X}  0x{:08X}",
            s.name_str(),
            s.virtual_address,
            s.virtual_size,
            s.pointer_to_raw_data,
            s.size_of_raw_data,
            s.characteristics
        );
    }
}
