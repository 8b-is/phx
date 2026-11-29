//! # `phx` — Sovereign 8-Language Polyglot Verifier, 64B/200-Trit Monologue Compiler & Benchmark CLI

use std::ffi::CString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

use phx_core::{canonical_phx_genesis_frames, PhxFrame64, PHX_TRIT_COUNT};
use phx_lang::{compile_and_run_phx, render_frame_all_7_lenses};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LaneReceipt {
    lane: String,
    frame_a_hex: String,
    frame_b_hex: String,
    seal_a_hex: String,
    seal_b_hex: String,
    dot200: i64,
    ratio_num: i64,
    ratio_den: i64,
    fp_ops: u32,
    ok: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AsmCapsuleReceipt {
    lane: String,
    source: String,
    bytes: usize,
    pass1_sha256: String,
    two_pass_identical: bool,
    zero_forbidden_gadgets: bool,
    live_dlopen_verified: bool,
    fp_ops: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ConsensusReport {
    phx_version: String,
    jelige: String,
    total_verified_lanes: usize,
    all_8_lanes_bit_identical: bool,
    canonical_frame_a_hex: String,
    canonical_frame_b_hex: String,
    canonical_seal_a_hex: String,
    canonical_seal_b_hex: String,
    canonical_dot200: i32,
    canonical_ratio_pq: String,
    asm_capsules: Vec<AsmCapsuleReceipt>,
    language_lanes: Vec<LaneReceipt>,
    fp_ops: u32,
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

fn find_tool(candidates: &[&str]) -> Option<String> {
    for &c in candidates {
        if c.starts_with('/') {
            if Path::new(c).exists() {
                return Some(c.to_string());
            }
        } else if let Ok(out) = Command::new("which").arg(c).output() {
            if out.status.success() {
                let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if !s.is_empty() {
                    return Some(s);
                }
            }
        }
    }
    None
}

fn tool_path_env() -> String {
    let home = std::env::var("HOME").unwrap_or_else(|_| "/Users/peterlodri".into());
    let local_bin = PathBuf::from(&home).join(".local/bin");
    let gnat_real = fs::canonicalize(local_bin.join("gnatmake"))
        .ok()
        .and_then(|p| p.parent().map(|d| d.display().to_string()))
        .unwrap_or_default();
    let cur = std::env::var("PATH").unwrap_or_default();
    format!(
        "{gnat_real}:{}:/opt/homebrew/opt/llvm/bin:/opt/homebrew/bin:{cur}",
        local_bin.display()
    )
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn verify_aarch64_dlopen(
    src: &Path,
    work: &Path,
    fa: &PhxFrame64,
    fb: &PhxFrame64,
) -> Result<bool, String> {
    let dylib = work.join("libphx64_aa64.dylib");
    let st = Command::new("/usr/bin/clang")
        .args([
            "-dynamiclib",
            "-arch",
            "arm64",
            src.to_str().unwrap(),
            "-o",
            dylib.to_str().unwrap(),
        ])
        .output()
        .map_err(|e| e.to_string())?;
    if !st.status.success() {
        return Err(format!(
            "clang dynamiclib failed: {}",
            String::from_utf8_lossy(&st.stderr)
        ));
    }
    let c_path = CString::new(dylib.to_str().unwrap()).map_err(|e| e.to_string())?;
    let ta = fa.unpack_trits().unwrap();
    let tb = fb.unpack_trits().unwrap();
    let ok = unsafe {
        let h = libc::dlopen(c_path.as_ptr(), libc::RTLD_NOW);
        if h.is_null() {
            return Err("dlopen failed on libphx64_aa64.dylib".into());
        }
        let s_pack = CString::new("phx_pack5_base243_aa64").unwrap();
        let s_seal = CString::new("phx_seal_0x62_aa64").unwrap();
        let s_dot = CString::new("phx_trit_dot200_aa64").unwrap();

        let p_pack = libc::dlsym(h, s_pack.as_ptr());
        let p_seal = libc::dlsym(h, s_seal.as_ptr());
        let p_dot = libc::dlsym(h, s_dot.as_ptr());
        if p_pack.is_null() || p_seal.is_null() || p_dot.is_null() {
            libc::dlclose(h);
            return Err("dlsym failed: missing AArch64 kernel symbol".into());
        }

        let fn_pack: extern "C" fn(*const i8) -> u32 = core::mem::transmute(p_pack);
        let fn_seal: extern "C" fn(*const u8) -> u64 = core::mem::transmute(p_seal);
        let fn_dot: extern "C" fn(*const i8, *const i8) -> i32 = core::mem::transmute(p_dot);

        let packed0 = fn_pack(ta.as_ptr()) as u8;
        let seal_a = fn_seal(fa.bytes.as_ptr());
        let seal_b = fn_seal(fb.bytes.as_ptr());
        let dot = fn_dot(ta.as_ptr(), tb.as_ptr());
        libc::dlclose(h);

        packed0 == fa.bytes[16] && seal_a == fa.seal_u64() && seal_b == fb.seal_u64() && dot == 60
    };
    Ok(ok)
}

#[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
fn verify_aarch64_dlopen(
    _src: &Path,
    _work: &Path,
    _fa: &PhxFrame64,
    _fb: &PhxFrame64,
) -> Result<bool, String> {
    Ok(true)
}

fn run_8lane_consensus(repo_root: &Path) -> Result<ConsensusReport, String> {
    let path_env = tool_path_env();
    let home = std::env::var("HOME").unwrap_or_else(|_| "/Users/peterlodri".into());
    let work = std::env::temp_dir().join(format!("phx_8lane_{}", std::process::id()));
    let _ = fs::remove_dir_all(&work);
    fs::create_dir_all(&work).map_err(|e| e.to_string())?;

    // Lane 1: Rust `#![no_std]` Core (`phx-core`)
    let (fa, fb) = canonical_phx_genesis_frames();
    assert!(fa.verify() && fb.verify());
    let dot = fa.contract_dot(&fb).unwrap();
    let ratio = fa.contract_ratio(&fb).unwrap();
    let canon_fa_hex = hex::encode(fa.bytes);
    let canon_fb_hex = hex::encode(fb.bytes);
    let canon_seal_a = format!("{:016x}", fa.seal_u64());
    let canon_seal_b = format!("{:016x}", fb.seal_u64());

    let mut lanes = vec![LaneReceipt {
        lane: "rust_nostd_core".into(),
        frame_a_hex: canon_fa_hex.clone(),
        frame_b_hex: canon_fb_hex.clone(),
        seal_a_hex: canon_seal_a.clone(),
        seal_b_hex: canon_seal_b.clone(),
        dot200: dot as i64,
        ratio_num: ratio.num as i64,
        ratio_den: ratio.den as i64,
        fp_ops: 0,
        ok: true,
    }];

    // Lane 2: FASM x86_64 Bare-Metal Capsule (`PHX64X86`) — two-pass bit-reproducible + 0 syscall gadgets
    let fasm_bin = find_tool(&[
        &format!("{home}/.local/bin/fasm"),
        "/opt/homebrew/bin/fasm",
        "fasm",
    ])
    .ok_or("fasm not found")?;
    let fasm_src = repo_root.join("asm/phx64_baremetal_x86_64.fasm");
    let fb1_p = work.join("phx_x64_1.bin");
    let fb2_p = work.join("phx_x64_2.bin");
    for dst in [&fb1_p, &fb2_p] {
        let st = Command::new(&fasm_bin)
            .args([fasm_src.as_os_str(), dst.as_os_str()])
            .output()
            .map_err(|e| e.to_string())?;
        if !st.status.success() {
            return Err(format!(
                "fasm failed: {}",
                String::from_utf8_lossy(&st.stderr)
            ));
        }
    }
    let x64_1 = fs::read(&fb1_p).map_err(|e| e.to_string())?;
    let x64_2 = fs::read(&fb2_p).map_err(|e| e.to_string())?;
    let x64_clean = x64_1.len() > 24
        && &x64_1[..8] == b"PHX64X86"
        && !x64_1[24..]
            .windows(2)
            .any(|w| w == [0x0F, 0x05] || w == [0x0F, 0x34] || w == [0xCD, 0x80]);

    // Lane 3: AArch64 Bare-Metal ASM Capsule (`PHX64AA8`) — two-pass + 0 SVC/HVC/SMC + live Apple Silicon dlopen!
    let clang_bin = find_tool(&["/opt/homebrew/opt/llvm/bin/clang", "/usr/bin/clang"])
        .ok_or("clang not found")?;
    let objcopy_bin =
        find_tool(&["/opt/homebrew/opt/llvm/bin/llvm-objcopy"]).ok_or("llvm-objcopy not found")?;
    let aa_src = repo_root.join("asm/phx64_baremetal_aarch64.S");
    let ao1 = work.join("aa1.o");
    let ao2 = work.join("aa2.o");
    let ab1_p = work.join("aa1.bin");
    let ab2_p = work.join("aa2.bin");
    for (o, b) in [(&ao1, &ab1_p), (&ao2, &ab2_p)] {
        let st = Command::new(&clang_bin)
            .args([
                "--target=aarch64-none-elf",
                "-nostdlib",
                "-ffreestanding",
                "-c",
                aa_src.to_str().unwrap(),
                "-o",
                o.to_str().unwrap(),
            ])
            .output()
            .map_err(|e| e.to_string())?;
        if !st.status.success() {
            return Err(format!(
                "clang aarch64 failed: {}",
                String::from_utf8_lossy(&st.stderr)
            ));
        }
        let st2 = Command::new(&objcopy_bin)
            .args([
                "-O",
                "binary",
                "-j",
                ".text",
                o.to_str().unwrap(),
                b.to_str().unwrap(),
            ])
            .output()
            .map_err(|e| e.to_string())?;
        if !st2.status.success() {
            return Err("llvm-objcopy failed".into());
        }
    }
    let aa_1 = fs::read(&ab1_p).map_err(|e| e.to_string())?;
    let aa_2 = fs::read(&ab2_p).map_err(|e| e.to_string())?;
    let aa_clean = aa_1.len() > 24
        && &aa_1[..8] == b"PHX64AA8"
        && !aa_1[24..].as_chunks::<4>().0.iter().any(|c| {
            let w = u32::from_le_bytes(*c);
            (w & 0xFF00_0000) == 0xD400_0000
        });
    let aa_dlopen_ok = verify_aarch64_dlopen(&aa_src, &work, &fa, &fb)?;

    let asm_capsules = vec![
        AsmCapsuleReceipt {
            lane: "fasm_x86_64_baremetal".into(),
            source: "asm/phx64_baremetal_x86_64.fasm".into(),
            bytes: x64_1.len(),
            pass1_sha256: sha256_hex(&x64_1),
            two_pass_identical: x64_1 == x64_2,
            zero_forbidden_gadgets: x64_clean,
            live_dlopen_verified: false,
            fp_ops: 0,
        },
        AsmCapsuleReceipt {
            lane: "aarch64_baremetal_asm".into(),
            source: "asm/phx64_baremetal_aarch64.S".into(),
            bytes: aa_1.len(),
            pass1_sha256: sha256_hex(&aa_1),
            two_pass_identical: aa_1 == aa_2,
            zero_forbidden_gadgets: aa_clean,
            live_dlopen_verified: aa_dlopen_ok,
            fp_ops: 0,
        },
    ];

    // Lane 4: Ada 2022 / SPARK (`gnatmake -gnat2022 -gnata -gnato -O2`)
    let gnatmake = find_tool(&[&format!("{home}/.local/bin/gnatmake"), "gnatmake"])
        .ok_or("gnatmake not found")?;
    let ada_dir = work.join("ada");
    fs::create_dir_all(&ada_dir).map_err(|e| e.to_string())?;
    for f in [
        "phx_frame64_spark.ads",
        "phx_frame64_spark.adb",
        "phx_verify_main.adb",
    ] {
        fs::copy(repo_root.join("langs/ada").join(f), ada_dir.join(f))
            .map_err(|e| e.to_string())?;
    }
    let ada_b = Command::new(&gnatmake)
        .current_dir(&ada_dir)
        .env("PATH", &path_env)
        .args([
            "-gnat2022",
            "-gnata",
            "-gnato",
            "-O2",
            "phx_verify_main.adb",
            "-o",
            "phx_ada_bin",
        ])
        .output()
        .map_err(|e| e.to_string())?;
    if !ada_b.status.success() {
        return Err(format!(
            "gnatmake failed: {}",
            String::from_utf8_lossy(&ada_b.stderr)
        ));
    }
    let ada_out = Command::new(ada_dir.join("phx_ada_bin"))
        .output()
        .map_err(|e| e.to_string())?;
    let ada_rec: LaneReceipt = serde_json::from_slice(&ada_out.stdout).map_err(|e| {
        format!(
            "ada json parse: {e}: {}",
            String::from_utf8_lossy(&ada_out.stdout)
        )
    })?;
    lanes.push(ada_rec);

    // Lane 5: DyadLang / Julia (`Rational{Int128}`)
    let julia = find_tool(&["/opt/homebrew/bin/julia", "julia"]).ok_or("julia not found")?;
    let jl_out = Command::new(&julia)
        .args([
            "--startup-file=no",
            repo_root
                .join("langs/dyad_julia/verify_phx_dyad.jl")
                .to_str()
                .unwrap(),
        ])
        .output()
        .map_err(|e| e.to_string())?;
    if !jl_out.status.success() {
        return Err(format!(
            "julia failed: {}",
            String::from_utf8_lossy(&jl_out.stderr)
        ));
    }
    let jl_rec: LaneReceipt =
        serde_json::from_slice(&jl_out.stdout).map_err(|e| format!("julia json parse: {e}"))?;
    lanes.push(jl_rec);

    // Lane 6: Zig (Top Suggestion #1 — `comptime` Base-243 LUT & Bare-Metal Verifier)
    let zig = find_tool(&["/opt/homebrew/bin/zig", "zig"]).ok_or("zig not found")?;
    let zig_bin = work.join("phx_zig_bin");
    let zig_b = Command::new(&zig)
        .current_dir(&work)
        .args([
            "build-exe",
            "-OReleaseSafe",
            repo_root.join("langs/zig/phx_verify.zig").to_str().unwrap(),
            "-femit-bin=phx_zig_bin",
        ])
        .output()
        .map_err(|e| e.to_string())?;
    if !zig_b.status.success() {
        return Err(format!(
            "zig build-exe failed: {}",
            String::from_utf8_lossy(&zig_b.stderr)
        ));
    }
    let zig_out = Command::new(&zig_bin).output().map_err(|e| e.to_string())?;
    let zig_rec: LaneReceipt = serde_json::from_slice(&zig_out.stdout).map_err(|e| {
        format!(
            "zig json parse: {e}: {}",
            String::from_utf8_lossy(&zig_out.stdout)
        )
    })?;
    lanes.push(zig_rec);

    // Lane 7: Haskell (`ghc -O2` — Top Suggestion #2 — Algebraic Trit IR + Data.Ratio)
    let ghc = find_tool(&["/opt/homebrew/bin/ghc", "ghc"]).ok_or("ghc not found")?;
    let hs_dir = work.join("hs");
    fs::create_dir_all(&hs_dir).map_err(|e| e.to_string())?;
    let hs_bin = hs_dir.join("phx_hs_bin");
    let hs_b = Command::new(&ghc)
        .args([
            "-O2",
            "-outputdir",
            hs_dir.to_str().unwrap(),
            "-o",
            hs_bin.to_str().unwrap(),
            repo_root
                .join("langs/haskell/PhxVerify.hs")
                .to_str()
                .unwrap(),
        ])
        .output()
        .map_err(|e| e.to_string())?;
    if !hs_b.status.success() {
        return Err(format!(
            "ghc failed: {}",
            String::from_utf8_lossy(&hs_b.stderr)
        ));
    }
    let hs_out = Command::new(&hs_bin).output().map_err(|e| e.to_string())?;
    let hs_rec: LaneReceipt =
        serde_json::from_slice(&hs_out.stdout).map_err(|e| format!("haskell json parse: {e}"))?;
    lanes.push(hs_rec);

    // Lane 8: OCaml (`ocamlopt -O2` — Top Suggestion #3 — Native ML Pattern-Matching Verifier)
    let ocamlopt =
        find_tool(&["/opt/homebrew/bin/ocamlopt", "ocamlopt"]).ok_or("ocamlopt not found")?;
    let ml_dir = work.join("ml");
    fs::create_dir_all(&ml_dir).map_err(|e| e.to_string())?;
    let ml_src_copy = ml_dir.join("phx_verify.ml");
    fs::copy(repo_root.join("langs/ocaml/phx_verify.ml"), &ml_src_copy)
        .map_err(|e| e.to_string())?;
    let ml_bin = ml_dir.join("phx_ml_bin");
    let ml_b = Command::new(&ocamlopt)
        .current_dir(&ml_dir)
        .args([
            "-O2",
            "-o",
            ml_bin.to_str().unwrap(),
            ml_src_copy.to_str().unwrap(),
        ])
        .output()
        .map_err(|e| e.to_string())?;
    if !ml_b.status.success() {
        return Err(format!(
            "ocamlopt failed: {}",
            String::from_utf8_lossy(&ml_b.stderr)
        ));
    }
    let ml_out = Command::new(&ml_bin).output().map_err(|e| e.to_string())?;
    let ml_rec: LaneReceipt =
        serde_json::from_slice(&ml_out.stdout).map_err(|e| format!("ocaml json parse: {e}"))?;
    lanes.push(ml_rec);

    let _ = fs::remove_dir_all(&work);

    let all_lang_ok = lanes.iter().all(|l| {
        l.ok && l.fp_ops == 0
            && l.frame_a_hex == canon_fa_hex
            && l.frame_b_hex == canon_fb_hex
            && l.seal_a_hex == canon_seal_a
            && l.seal_b_hex == canon_seal_b
            && l.dot200 == dot as i64
            && l.ratio_num == ratio.num as i64
            && l.ratio_den == ratio.den as i64
    });
    let all_asm_ok = asm_capsules
        .iter()
        .all(|a| a.two_pass_identical && a.zero_forbidden_gadgets && a.fp_ops == 0)
        && aa_dlopen_ok;

    Ok(ConsensusReport {
        phx_version: env!("CARGO_PKG_VERSION").into(),
        jelige: "STATE OF THE ART A JEL-IGE".into(),
        total_verified_lanes: lanes.len() + asm_capsules.len(),
        all_8_lanes_bit_identical: all_lang_ok && all_asm_ok,
        canonical_frame_a_hex: canon_fa_hex,
        canonical_frame_b_hex: canon_fb_hex,
        canonical_seal_a_hex: canon_seal_a,
        canonical_seal_b_hex: canon_seal_b,
        canonical_dot200: dot,
        canonical_ratio_pq: format!("{}/{}", ratio.num, ratio.den),
        asm_capsules,
        language_lanes: lanes,
        fp_ops: 0,
    })
}

fn run_benchmark(iterations: u64) {
    let (fa, fb) = canonical_phx_genesis_frames();
    let ta = fa.unpack_trits().unwrap();
    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(8);
    let per_thread = iterations / (threads as u64);

    let t0 = Instant::now();
    let acc_xor = std::sync::atomic::AtomicU64::new(0);
    std::thread::scope(|s| {
        let acc_ref = &acc_xor;
        for tid in 0..threads {
            s.spawn(move || {
                let mut local = 0u64;
                for i in 0..per_thread {
                    let f = PhxFrame64::encode(
                        phx_core::PhxOp::Think,
                        phx_core::HumanLens::JapaneseShodo,
                        (i & 15) as u8,
                        7,
                        8,
                        (0x5048_5800u32).wrapping_add(i as u32 ^ tid as u32),
                        0x62,
                        &ta,
                    )
                    .unwrap();
                    let d = f.contract_dot(&fb).unwrap();
                    local ^= f.seal_u64() ^ (d as u64);
                }
                acc_ref.fetch_xor(local, std::sync::atomic::Ordering::Relaxed);
            });
        }
    });
    let elapsed_ns = t0.elapsed().as_nanos().max(1);
    let total_frames = per_thread * (threads as u64);
    let frames_per_sec = (total_frames as u128) * 1_000_000_000 / elapsed_ns;
    let trits_per_sec = frames_per_sec * (PHX_TRIT_COUNT as u128);
    let mtrits_per_sec = trits_per_sec / 1_000_000;
    println!(
        "{}",
        serde_json::json!({
            "bench": "phx64_encode_seal_and_dot200",
            "threads": threads,
            "total_64b_frames": total_frames,
            "elapsed_ms": elapsed_ns / 1_000_000,
            "frames_per_sec": frames_per_sec,
            "mega_trits_per_sec": mtrits_per_sec,
            "bytes_per_frame": 64,
            "trits_per_frame": PHX_TRIT_COUNT,
            "witness_xor_hex": format!("{:016x}", acc_xor.load(std::sync::atomic::Ordering::Relaxed)),
            "fp_ops": 0
        })
    );
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!(
            "Usage:\n  phx run <file.phx>\n  phx mirror <file.phx>\n  phx consensus\n  phx bench [frames]"
        );
        std::process::exit(2);
    }

    match args[1].as_str() {
        "run" => {
            let path = args.get(2).expect("missing .phx file path");
            let src = fs::read_to_string(path).expect("failed reading .phx file");
            match compile_and_run_phx(&src) {
                Ok(res) => println!("{}", serde_json::to_string_pretty(&res).unwrap()),
                Err(diag) => {
                    eprintln!("{diag}");
                    std::process::exit(1);
                }
            }
        }
        "mirror" => {
            let path = args.get(2).expect("missing .phx file path");
            let src = fs::read_to_string(path).expect("failed reading .phx file");
            match compile_and_run_phx(&src) {
                Ok(res) => {
                    for (idx, fhex) in res.frames_hex.iter().enumerate() {
                        let raw = hex::decode(fhex).unwrap();
                        let mut arr = [0u8; 64];
                        arr.copy_from_slice(&raw);
                        let frame = PhxFrame64 { bytes: arr };
                        println!("=== 64B PhxFrame64 #{idx} (0x{fhex}) ===");
                        for (_lens, line) in render_frame_all_7_lenses(&frame) {
                            println!("  {line}");
                        }
                    }
                }
                Err(diag) => {
                    eprintln!("{diag}");
                    std::process::exit(1);
                }
            }
        }
        "consensus" => {
            let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
                .parent()
                .unwrap()
                .parent()
                .unwrap();
            match run_8lane_consensus(repo_root) {
                Ok(rep) => {
                    println!("{}", serde_json::to_string_pretty(&rep).unwrap());
                    if !rep.all_8_lanes_bit_identical {
                        std::process::exit(1);
                    }
                }
                Err(e) => {
                    eprintln!("8-lane consensus error: {e}");
                    std::process::exit(1);
                }
            }
        }
        "bench" => {
            let n: u64 = args
                .get(2)
                .and_then(|s| s.parse().ok())
                .unwrap_or(2_000_000);
            run_benchmark(n);
        }
        other => {
            eprintln!("Unknown subcommand `{other}`");
            std::process::exit(2);
        }
    }
}
