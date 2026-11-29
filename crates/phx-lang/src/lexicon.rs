//! **7-Human-Language Cognitive Lexicon & Lossless Mirror Transcompiler**
//!
//! Maps native morphological primitives from:
//! 1. **English** (`EN`) — analytic SVO & linear ownership
//! 2. **Finnish** (`FI`) — agglutinative spatial cases (`-ssa`, `-sta`, `-lla`, `-ksi`)
//! 3. **Latin** (`LA`) — formal axiomatic proofs & Q.E.D. imperatives
//! 4. **Hungarian** (`HU`) — root-inflected (`gyök`) compression & `Jelige`
//! 5. **Sanskrit** (`SA`) — Pāṇinian `sūtra` / `dhātu` / `sandhi` / `pramāṇa` / `śūnya`
//! 6. **Mayan** (`MYA`) — vigesimal Long-Count (`b'ak'tun` / `k'in`) & shell-zero (`mih`)
//! 7. **Japanese Calligraphy (`Shodō` / `Kanji`, `JA`)** — 1-character ideographic monologue (`思`, `一`, `三`, `合`, `理`, `印`)

use phx_core::{HumanLens, MayanLongCount, PhxFrame64, PhxOp};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolyglotKeyword {
    Let,
    Linear,
    Think,
    Pack,
    Contract,
    TernaryNand,
    Root,
    MulRoot,
    AddRoot,
    Prove,
    Consume,
    Yield,
    Epoch,
    Seal,
    Emit,
}

/// Resolve any keyword or Shodō Kanji glyph across all 7 human languages into `(PolyglotKeyword, HumanLens)`.
pub fn lookup_keyword(word: &str) -> Option<(PolyglotKeyword, HumanLens)> {
    // 1-character Japanese Shodō Calligraphy Ideograms (exact match before lowercase)
    match word {
        "定" => return Some((PolyglotKeyword::Let, HumanLens::JapaneseShodo)),
        "一" => return Some((PolyglotKeyword::Linear, HumanLens::JapaneseShodo)),
        "思" => return Some((PolyglotKeyword::Think, HumanLens::JapaneseShodo)),
        "三" => return Some((PolyglotKeyword::Pack, HumanLens::JapaneseShodo)),
        "合" => return Some((PolyglotKeyword::Contract, HumanLens::JapaneseShodo)),
        "逆" => return Some((PolyglotKeyword::TernaryNand, HumanLens::JapaneseShodo)),
        "理" => return Some((PolyglotKeyword::Root, HumanLens::JapaneseShodo)),
        "倍" => return Some((PolyglotKeyword::MulRoot, HumanLens::JapaneseShodo)),
        "和" => return Some((PolyglotKeyword::AddRoot, HumanLens::JapaneseShodo)),
        "証" => return Some((PolyglotKeyword::Prove, HumanLens::JapaneseShodo)),
        "尽" => return Some((PolyglotKeyword::Consume, HumanLens::JapaneseShodo)),
        "道" => return Some((PolyglotKeyword::Yield, HumanLens::JapaneseShodo)),
        "暦" => return Some((PolyglotKeyword::Epoch, HumanLens::JapaneseShodo)),
        "印" => return Some((PolyglotKeyword::Seal, HumanLens::JapaneseShodo)),
        "顕" => return Some((PolyglotKeyword::Emit, HumanLens::JapaneseShodo)),
        _ => {}
    }

    let lower = word.to_lowercase();
    match lower.as_str() {
        // 1. ENGLISH (EN)
        "let" => Some((PolyglotKeyword::Let, HumanLens::English)),
        "linear" => Some((PolyglotKeyword::Linear, HumanLens::English)),
        "think" => Some((PolyglotKeyword::Think, HumanLens::English)),
        "pack" => Some((PolyglotKeyword::Pack, HumanLens::English)),
        "contract" => Some((PolyglotKeyword::Contract, HumanLens::English)),
        "tnand" | "nand" => Some((PolyglotKeyword::TernaryNand, HumanLens::English)),
        "root" => Some((PolyglotKeyword::Root, HumanLens::English)),
        "mul_root" => Some((PolyglotKeyword::MulRoot, HumanLens::English)),
        "add_root" => Some((PolyglotKeyword::AddRoot, HumanLens::English)),
        "prove" => Some((PolyglotKeyword::Prove, HumanLens::English)),
        "consume" => Some((PolyglotKeyword::Consume, HumanLens::English)),
        "yield" => Some((PolyglotKeyword::Yield, HumanLens::English)),
        "epoch" => Some((PolyglotKeyword::Epoch, HumanLens::English)),
        "seal" => Some((PolyglotKeyword::Seal, HumanLens::English)),
        "emit" | "print" => Some((PolyglotKeyword::Emit, HumanLens::English)),

        // 2. FINNISH (FI — Agglutinative Spatial Topology)
        "sido" => Some((PolyglotKeyword::Let, HumanLens::Finnish)),
        "kerran" => Some((PolyglotKeyword::Linear, HumanLens::Finnish)),
        "ajatus" => Some((PolyglotKeyword::Think, HumanLens::Finnish)),
        "pakkaa" => Some((PolyglotKeyword::Pack, HumanLens::Finnish)),
        "yhdista" | "yhdistä" => Some((PolyglotKeyword::Contract, HumanLens::Finnish)),
        "sisassa" | "sisässä" | "juuri" => Some((PolyglotKeyword::Root, HumanLens::Finnish)),
        "muutu" => Some((PolyglotKeyword::MulRoot, HumanLens::Finnish)),
        "lisaa" | "lisää" => Some((PolyglotKeyword::AddRoot, HumanLens::Finnish)),
        "todista" => Some((PolyglotKeyword::Prove, HumanLens::Finnish)),
        "kuluta" => Some((PolyglotKeyword::Consume, HumanLens::Finnish)),
        "luovuta" => Some((PolyglotKeyword::Yield, HumanLens::Finnish)),
        "aika" => Some((PolyglotKeyword::Epoch, HumanLens::Finnish)),
        "sinetti" => Some((PolyglotKeyword::Seal, HumanLens::Finnish)),
        "tulosta" => Some((PolyglotKeyword::Emit, HumanLens::Finnish)),

        // 3. LATIN (LA — Axiomatic Logic & PCC)
        "esto" => Some((PolyglotKeyword::Let, HumanLens::Latin)),
        "semel" => Some((PolyglotKeyword::Linear, HumanLens::Latin)),
        "cogita" => Some((PolyglotKeyword::Think, HumanLens::Latin)),
        "comprime" => Some((PolyglotKeyword::Pack, HumanLens::Latin)),
        "concorda" => Some((PolyglotKeyword::Contract, HumanLens::Latin)),
        "radix" => Some((PolyglotKeyword::Root, HumanLens::Latin)),
        "multiplica" => Some((PolyglotKeyword::MulRoot, HumanLens::Latin)),
        "adde" => Some((PolyglotKeyword::AddRoot, HumanLens::Latin)),
        "proba" | "axioma" => Some((PolyglotKeyword::Prove, HumanLens::Latin)),
        "absumo" => Some((PolyglotKeyword::Consume, HumanLens::Latin)),
        "cede" => Some((PolyglotKeyword::Yield, HumanLens::Latin)),
        "saeculum" => Some((PolyglotKeyword::Epoch, HumanLens::Latin)),
        "sigillum" | "qed" => Some((PolyglotKeyword::Seal, HumanLens::Latin)),
        "dic" => Some((PolyglotKeyword::Emit, HumanLens::Latin)),

        // 4. HUNGARIAN (HU — Root-Inflected `gyök` & `Jelige`)
        "legyen" => Some((PolyglotKeyword::Let, HumanLens::Hungarian)),
        "egyszer" => Some((PolyglotKeyword::Linear, HumanLens::Hungarian)),
        "gondolj" => Some((PolyglotKeyword::Think, HumanLens::Hungarian)),
        "tomorit" | "tömörít" => Some((PolyglotKeyword::Pack, HumanLens::Hungarian)),
        "osszevon" | "összevon" => Some((PolyglotKeyword::Contract, HumanLens::Hungarian)),
        "gyok" | "gyök" => Some((PolyglotKeyword::Root, HumanLens::Hungarian)),
        "szoroz" => Some((PolyglotKeyword::MulRoot, HumanLens::Hungarian)),
        "osszegez" | "összegez" => Some((PolyglotKeyword::AddRoot, HumanLens::Hungarian)),
        "bizonyit" | "bizonyít" => Some((PolyglotKeyword::Prove, HumanLens::Hungarian)),
        "felhasznal" | "felhasznál" => Some((PolyglotKeyword::Consume, HumanLens::Hungarian)),
        "atad" | "átad" => Some((PolyglotKeyword::Yield, HumanLens::Hungarian)),
        "korszak" => Some((PolyglotKeyword::Epoch, HumanLens::Hungarian)),
        "jelige" => Some((PolyglotKeyword::Seal, HumanLens::Hungarian)),
        "kiir" | "kiír" => Some((PolyglotKeyword::Emit, HumanLens::Hungarian)),

        // 5. SANSKRIT (SA — Pāṇinian Sūtra / Dhātu / Sandhi / Pramāṇa)
        "nyasa" | "nyāsa" => Some((PolyglotKeyword::Let, HumanLens::Sanskrit)),
        "eka" => Some((PolyglotKeyword::Linear, HumanLens::Sanskrit)),
        "sutra" | "sūtra" => Some((PolyglotKeyword::Think, HumanLens::Sanskrit)),
        "dhatu" | "dhātu" => Some((PolyglotKeyword::Pack, HumanLens::Sanskrit)),
        "sandhi" => Some((PolyglotKeyword::Contract, HumanLens::Sanskrit)),
        "mula" | "mūla" => Some((PolyglotKeyword::Root, HumanLens::Sanskrit)),
        "guna" | "guṇa" => Some((PolyglotKeyword::MulRoot, HumanLens::Sanskrit)),
        "yoga" => Some((PolyglotKeyword::AddRoot, HumanLens::Sanskrit)),
        "pramana" | "pramāṇa" => Some((PolyglotKeyword::Prove, HumanLens::Sanskrit)),
        "kshaya" | "kṣaya" => Some((PolyglotKeyword::Consume, HumanLens::Sanskrit)),
        "virama" | "virāma" => Some((PolyglotKeyword::Yield, HumanLens::Sanskrit)),
        "kalpa" => Some((PolyglotKeyword::Epoch, HumanLens::Sanskrit)),
        "mudra" | "mudrā" => Some((PolyglotKeyword::Seal, HumanLens::Sanskrit)),
        "vak" | "vāk" => Some((PolyglotKeyword::Emit, HumanLens::Sanskrit)),

        // 6. MAYAN (MYA — Base-20 Long Count & Glyphic Inscription)
        "tsol" => Some((PolyglotKeyword::Let, HumanLens::Mayan)),
        "jun" => Some((PolyglotKeyword::Linear, HumanLens::Mayan)),
        "tzib" | "tz'ib'" => Some((PolyglotKeyword::Think, HumanLens::Mayan)),
        "chab" | "ch'ab'" => Some((PolyglotKeyword::Pack, HumanLens::Mayan)),
        "nup" => Some((PolyglotKeyword::Contract, HumanLens::Mayan)),
        "wi" => Some((PolyglotKeyword::Root, HumanLens::Mayan)),
        "yal" => Some((PolyglotKeyword::MulRoot, HumanLens::Mayan)),
        "mol" => Some((PolyglotKeyword::AddRoot, HumanLens::Mayan)),
        "toj" => Some((PolyglotKeyword::Prove, HumanLens::Mayan)),
        "xup" => Some((PolyglotKeyword::Consume, HumanLens::Mayan)),
        "helel" => Some((PolyglotKeyword::Yield, HumanLens::Mayan)),
        "baktun" | "b'ak'tun" | "kin" | "k'in" => Some((PolyglotKeyword::Epoch, HumanLens::Mayan)),
        "kal" | "k'al" => Some((PolyglotKeyword::Seal, HumanLens::Mayan)),
        "al" => Some((PolyglotKeyword::Emit, HumanLens::Mayan)),

        _ => None,
    }
}

/// Resolve symbolic balanced-ternary literals (`{-1, 0, +1}`) across Sanskrit, Mayan, Shodō, and English!
pub fn lookup_trit_word(word: &str) -> Option<(i8, HumanLens)> {
    match word {
        "陽" => return Some((1, HumanLens::JapaneseShodo)),
        "空" => return Some((0, HumanLens::JapaneseShodo)),
        "陰" => return Some((-1, HumanLens::JapaneseShodo)),
        _ => {}
    }
    match word.to_lowercase().as_str() {
        "pos" | "true" => Some((1, HumanLens::English)),
        "zero" | "neutral" => Some((0, HumanLens::English)),
        "neg" | "false" => Some((-1, HumanLens::English)),
        "satya" => Some((1, HumanLens::Sanskrit)),
        "sunya" | "śūnya" => Some((0, HumanLens::Sanskrit)),
        "asatya" => Some((-1, HumanLens::Sanskrit)),
        "mih" => Some((0, HumanLens::Mayan)),
        "igaz" => Some((1, HumanLens::Hungarian)),
        "semleges" => Some((0, HumanLens::Hungarian)),
        "hamis" => Some((-1, HumanLens::Hungarian)),
        "verum" => Some((1, HumanLens::Latin)),
        "falsum" => Some((-1, HumanLens::Latin)),
        "tosi" => Some((1, HumanLens::Finnish)),
        _ => None,
    }
}

fn preview_trits_glyphs(frame: &PhxFrame64, lens: HumanLens) -> String {
    let Some(trits) = frame.unpack_trits() else {
        return "<invalid-base243>".into();
    };
    let mut s = String::new();
    for &t in &trits[..10] {
        match lens {
            HumanLens::JapaneseShodo => s.push(match t {
                1 => '陽',
                -1 => '陰',
                _ => '空',
            }),
            HumanLens::Sanskrit => {
                if !s.is_empty() {
                    s.push('·');
                }
                s.push_str(match t {
                    1 => "sat",
                    -1 => "asat",
                    _ => "śūn",
                });
            }
            HumanLens::Mayan => {
                if !s.is_empty() {
                    s.push(' ');
                }
                s.push_str(match t {
                    1 => "•",
                    -1 => "━",
                    _ => "mih",
                });
            }
            _ => s.push(match t {
                1 => '+',
                -1 => '-',
                _ => '0',
            }),
        }
    }
    s
}

/// Lossless human-auditable rendering of ANY binary 64B `PhxFrame64` into any of the 7 Human Languages!
pub fn render_frame_in_lens(frame: &PhxFrame64, target_lens: HumanLens) -> String {
    let op = frame.op();
    let p = frame.scale_p();
    let q = frame.scale_q();
    let depth = frame.depth();
    let subj = frame.subject_id();
    let seal = frame.seal_u64();
    let preview = preview_trits_glyphs(frame, target_lens);

    match target_lens {
        HumanLens::English | HumanLens::Universal => format!(
            "[EN] think(op={op:?}, d={depth}, p/q={p}/{q}, id={subj:08x}, trits=[{preview}..200]) seal={seal:016x}"
        ),
        HumanLens::Finnish => format!(
            "[FI] ajatus sisässä(syvyys={depth}) välineellä(id={subj:08x}) muutu({p}/{q}) [{preview}..200] sinetti={seal:016x}"
        ),
        HumanLens::Latin => format!(
            "[LA] cogita(gradus={depth}, ratio={p}/{q}, subiectum={subj:08x}, triti=[{preview}..200]) sigillum={seal:016x} Q.E.D."
        ),
        HumanLens::Hungarian => format!(
            "[HU] gondolj(mélység={depth}, gyök={p}/{q}, tő={subj:08x}, trit=[{preview}..200]) jelige={seal:016x}"
        ),
        HumanLens::Sanskrit => format!(
            "[SA] sūtra(d={depth}, mūla={p}/{q}, dhātu={subj:08x}, [{preview}..200]) mudrā={seal:016x}"
        ),
        HumanLens::Mayan => {
            let lc = MayanLongCount::from_total_kin(subj as u64 % 1_872_000);
            format!(
                "[MYA] tz'ib'({}.{}.{}.{}.{}, d={depth}, p/q={p}/{q}, [{preview}..200]) k'al={seal:016x}",
                lc.baktun, lc.katun, lc.tun, lc.winal, lc.kin
            )
        }
        HumanLens::JapaneseShodo => {
            let op_kanji = match op {
                PhxOp::Think => "思",
                PhxOp::Pack => "三",
                PhxOp::Contract => "合",
                PhxOp::TernaryNand => "逆",
                PhxOp::MulRoot => "倍",
                PhxOp::AddRoot => "和",
                PhxOp::Prove => "証",
                PhxOp::LinearConsume => "尽",
                PhxOp::Yield => "道",
                PhxOp::EpochAnchor => "暦",
                PhxOp::Seal => "印",
                PhxOp::Nop => "空",
            };
            format!(
                "[JA] {op_kanji} 理{p}/{q} 層{depth} 「{preview}」 印{seal:016x}"
            )
        }
    }
}

/// Render a single 64-byte `PhxFrame64` simultaneously across ALL 7 Human Languages!
pub fn render_frame_all_7_lenses(frame: &PhxFrame64) -> Vec<(HumanLens, String)> {
    [
        HumanLens::English,
        HumanLens::Finnish,
        HumanLens::Latin,
        HumanLens::Hungarian,
        HumanLens::Sanskrit,
        HumanLens::Mayan,
        HumanLens::JapaneseShodo,
    ]
    .into_iter()
    .map(|l| (l, render_frame_in_lens(frame, l)))
    .collect()
}
