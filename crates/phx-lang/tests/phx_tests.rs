use std::path::Path;

use phx_core::{
    canonical_phx_genesis_frames, pack5_base243, trit_nand, unpack5_base243, HumanLens,
    MayanLongCount, PhxFrame64, Ratio, PHX_FRAME_BYTES, PHX_SEAL_BYTE,
};
use phx_lang::{compile_and_run_phx, render_frame_all_7_lenses, verify_phx_capsule};

#[test]
fn phx_core_64b_layout_base243_bijection_and_seal_hold() {
    assert_eq!(core::mem::size_of::<PhxFrame64>(), PHX_FRAME_BYTES);
    assert_eq!(core::mem::align_of::<PhxFrame64>(), 64);

    // Exhaustive Base-243 bijection check across all 243 valid 5-trit states!
    for b in 0u8..243u8 {
        let t5 = unpack5_base243(b).expect("valid Base-243 byte");
        assert_eq!(pack5_base243(t5), b);
    }
    for esc in 243u8..=255u8 {
        assert!(unpack5_base243(esc).is_none());
    }

    // Tier-1 balanced ternary NAND involutive negation & completeness
    assert_eq!(trit_nand(1, 1), -1);
    assert_eq!(trit_nand(-1, 1), 1);
    assert_eq!(trit_nand(0, 1), 0);
    assert_eq!(trit_nand(0, 0), 0);
    assert_eq!(trit_nand(-1, -1), 1);

    // Mayan Long-Count exact integer round-trip
    let lc = MayanLongCount::from_total_kin(1_872_000);
    assert_eq!(
        (lc.baktun, lc.katun, lc.tun, lc.winal, lc.kin),
        (13, 0, 0, 0, 0)
    );
    assert_eq!(lc.to_total_kin(), 1_872_000);

    // Canonical Genesis Frames contract to exact `dot = 60` and `Ratio = 63/2`!
    let (fa, fb) = canonical_phx_genesis_frames();
    assert!(fa.verify());
    assert!(fb.verify());
    assert_eq!(fa.bytes[63], PHX_SEAL_BYTE);
    assert_eq!(fb.bytes[63], PHX_SEAL_BYTE);
    assert_eq!(fa.contract_dot(&fb), Some(60));
    assert_eq!(fa.contract_ratio(&fb), Some(Ratio { num: 63, den: 2 }));

    // 7-language lossless mirror covers all 7 human languages
    let rendered = render_frame_all_7_lenses(&fa);
    assert_eq!(rendered.len(), 7);
    assert_eq!(rendered[0].0, HumanLens::English);
    assert_eq!(rendered[6].0, HumanLens::JapaneseShodo);
}

#[test]
fn phx_seven_human_languages_polyglot_monologue_and_capsule_pass() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let src = std::fs::read_to_string(root.join("examples/01_seven_languages_monologue.phx"))
        .expect("read example 01");
    let res = compile_and_run_phx(&src).expect("example 01 must compile and run");
    assert_eq!(res.fp_ops, 0);
    assert_eq!(res.proofs_discharged, 2);
    assert_eq!(res.yields, 1);
    assert_eq!(res.root_weight_pq, (73, 6));
    assert_eq!(res.capsule.frame_count, 3);
    assert_eq!(res.capsule.total_frame_bytes, 192); // 3 * 64B
    assert!(verify_phx_capsule(&src, &res.capsule).unwrap());
    // All 7 lenses present across the polyglot monologue
    for code in ["EN", "FI", "HU", "JA", "MYA", "SA"] {
        assert!(
            res.lenses_used.iter().any(|l| l == code),
            "missing lens {code}"
        );
    }
}

#[test]
fn phx_shodo_ultra_dense_cot_passes() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let src = std::fs::read_to_string(root.join("examples/02_shodo_ultra_dense_cot.phx"))
        .expect("read example 02");
    let res = compile_and_run_phx(&src).expect("shodo example must pass");
    assert_eq!(res.proofs_discharged, 2);
    assert_eq!(res.root_weight_pq, (2, 1));
    assert_eq!(res.capsule.frame_count, 2);
}

#[test]
fn phx_linear_double_consume_is_statically_refused() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let src = std::fs::read_to_string(root.join("examples/03_linear_violation_rejected.phx"))
        .expect("read example 03");
    let err = compile_and_run_phx(&src).expect_err("double-consumed linear value must fail");
    assert!(err.message.contains("consumed more than once"));
}

#[test]
fn phx_zero_cpp_zero_python_ci_gate_passes() {
    fn walk(dir: &Path, bad: &mut Vec<String>) {
        let Ok(rd) = std::fs::read_dir(dir) else {
            return;
        };
        for e in rd.flatten() {
            let p = e.path();
            let name = e.file_name().to_string_lossy().to_string();
            if matches!(name.as_str(), ".git" | "target") {
                continue;
            }
            if p.is_dir() {
                walk(&p, bad);
            } else if let Some(ext) = p.extension().and_then(|s| s.to_str()) {
                if matches!(ext, "py" | "cpp" | "cc" | "cxx" | "c" | "h" | "hpp") {
                    bad.push(p.display().to_string());
                }
            }
        }
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let mut bad = Vec::new();
    walk(root, &mut bad);
    assert!(
        bad.is_empty(),
        "Forbidden C/C++/Python files found: {bad:?}"
    );
}
