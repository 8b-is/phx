//! **PHX Single-Pass Polyglot Compiler, Linear-Ownership Checker, 64B Frame VM & Capsule Sealer**
//!
//! Preserves all 5 FELIX promises while upgrading to the 64-byte / 200-trit `PhxFrame64` foundation:
//! 1. **Linear Capability Soundness:** Every `linear` (`一`/`egyszer`/`semel`/`eka`/`jun`/`kerran`) frame MUST
//!    be consumed **exact-once** or compilation fails with line:col diagnostics.
//! 2. **7-Human-Language Polyglot Interop:** Programs can freely mix English, Finnish, Latin, Hungarian,
//!    Sanskrit, Mayan, and Japanese Shodō Calligraphy tokens in one internal monologue stream.
//! 3. **Exact `<p/q>` Rational Arithmetic & Root-Weight (`gyök`):** Zero floats (`FP_OPS = 0`), unrounded.
//! 4. **64B / 200-Trit `PhxFrame64` Emission:** Every thought compiles directly to cache-line-aligned `64B`
//!    Base-243 frames sealed with `Gate-0x62` (`bytes[63] == 0x62`).
//! 5. **Reproducible PHX Capsules (`phx-capsule/1`):** Source + binary `64B` frames + transcript SHA-256 sealed.

use std::collections::BTreeMap;

use phx_core::{fnv1a_32, HumanLens, MayanLongCount, PhxFrame64, PhxOp, Ratio, PHX_TRIT_COUNT};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::lexicon::{lookup_keyword, lookup_trit_word, render_frame_in_lens, PolyglotKeyword};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhxDiagnostic {
    pub line: usize,
    pub col: usize,
    pub message: String,
}

impl std::fmt::Display for PhxDiagnostic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "error at {}:{}: {}", self.line, self.col, self.message)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TokKind {
    Kw(PolyglotKeyword, HumanLens),
    TritWord(i8, HumanLens),
    Ident(String),
    Int(i128),
    Ratio(i128, u128),
    ContractOp, // <~>
    Eq,         // =
    EqEq,       // ==
    Semi,       // ;
    Comma,      // ,
    LParen,     // (
    RParen,     // )
    LBracket,   // [
    RBracket,   // ]
    Eof,
}

#[derive(Debug, Clone)]
struct Token {
    kind: TokKind,
    line: usize,
    col: usize,
}

fn is_shodo_char(c: char) -> bool {
    matches!(
        c,
        '定' | '一'
            | '思'
            | '三'
            | '合'
            | '逆'
            | '理'
            | '倍'
            | '和'
            | '証'
            | '尽'
            | '道'
            | '暦'
            | '印'
            | '顕'
            | '陽'
            | '空'
            | '陰'
    )
}

fn tokenize(src: &str) -> Result<Vec<Token>, PhxDiagnostic> {
    let mut out = Vec::new();
    let chars: Vec<char> = src.chars().collect();
    let mut i = 0usize;
    let mut line = 1usize;
    let mut col = 1usize;

    while i < chars.len() {
        let c = chars[i];
        if c == '\n' {
            line += 1;
            col = 1;
            i += 1;
            continue;
        }
        if c.is_whitespace() {
            col += 1;
            i += 1;
            continue;
        }
        // Line comment `//` or `#`
        if (c == '/' && i + 1 < chars.len() && chars[i + 1] == '/') || c == '#' {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }

        // Single-character Japanese Shodō Calligraphy ideograms
        if is_shodo_char(c) {
            let s = c.to_string();
            if let Some((kw, lens)) = lookup_keyword(&s) {
                out.push(Token {
                    kind: TokKind::Kw(kw, lens),
                    line,
                    col,
                });
            } else if let Some((tv, lens)) = lookup_trit_word(&s) {
                out.push(Token {
                    kind: TokKind::TritWord(tv, lens),
                    line,
                    col,
                });
            }
            i += 1;
            col += 1;
            continue;
        }

        // `<~>` contraction operator
        if c == '<' && i + 2 < chars.len() && chars[i + 1] == '~' && chars[i + 2] == '>' {
            out.push(Token {
                kind: TokKind::ContractOp,
                line,
                col,
            });
            i += 3;
            col += 3;
            continue;
        }

        if c == '=' {
            if i + 1 < chars.len() && chars[i + 1] == '=' {
                out.push(Token {
                    kind: TokKind::EqEq,
                    line,
                    col,
                });
                i += 2;
                col += 2;
            } else {
                out.push(Token {
                    kind: TokKind::Eq,
                    line,
                    col,
                });
                i += 1;
                col += 1;
            }
            continue;
        }

        match c {
            ';' => {
                out.push(Token {
                    kind: TokKind::Semi,
                    line,
                    col,
                });
                i += 1;
                col += 1;
                continue;
            }
            ',' => {
                out.push(Token {
                    kind: TokKind::Comma,
                    line,
                    col,
                });
                i += 1;
                col += 1;
                continue;
            }
            '(' => {
                out.push(Token {
                    kind: TokKind::LParen,
                    line,
                    col,
                });
                i += 1;
                col += 1;
                continue;
            }
            ')' => {
                out.push(Token {
                    kind: TokKind::RParen,
                    line,
                    col,
                });
                i += 1;
                col += 1;
                continue;
            }
            '[' => {
                out.push(Token {
                    kind: TokKind::LBracket,
                    line,
                    col,
                });
                i += 1;
                col += 1;
                continue;
            }
            ']' => {
                out.push(Token {
                    kind: TokKind::RBracket,
                    line,
                    col,
                });
                i += 1;
                col += 1;
                continue;
            }
            _ => {}
        }

        // Signed Integer or Exact Ratio (`-1`, `+1`, `7/8`, `63/2`)
        if c.is_ascii_digit()
            || ((c == '-' || c == '+') && i + 1 < chars.len() && chars[i + 1].is_ascii_digit())
        {
            let start_col = col;
            let mut num_s = String::new();
            if c == '-' || c == '+' {
                num_s.push(c);
                i += 1;
                col += 1;
            }
            while i < chars.len() && chars[i].is_ascii_digit() {
                num_s.push(chars[i]);
                i += 1;
                col += 1;
            }
            let num: i128 = num_s.parse().map_err(|_| PhxDiagnostic {
                line,
                col: start_col,
                message: format!("invalid integer literal `{num_s}`"),
            })?;
            if i < chars.len()
                && chars[i] == '/'
                && i + 1 < chars.len()
                && chars[i + 1].is_ascii_digit()
            {
                i += 1;
                col += 1;
                let mut den_s = String::new();
                while i < chars.len() && chars[i].is_ascii_digit() {
                    den_s.push(chars[i]);
                    i += 1;
                    col += 1;
                }
                let den: u128 = den_s.parse().map_err(|_| PhxDiagnostic {
                    line,
                    col: start_col,
                    message: format!("invalid ratio denominator `{den_s}`"),
                })?;
                if den == 0 {
                    return Err(PhxDiagnostic {
                        line,
                        col: start_col,
                        message: "ratio denominator must be > 0".into(),
                    });
                }
                let r = Ratio::new(num, den as i128).unwrap();
                out.push(Token {
                    kind: TokKind::Ratio(r.num, r.den),
                    line,
                    col: start_col,
                });
            } else {
                out.push(Token {
                    kind: TokKind::Int(num),
                    line,
                    col: start_col,
                });
            }
            continue;
        }

        // Unicode identifiers & polyglot words (supports Latin/Hungarian/Finnish/Sanskrit diacritics + Mayan apostrophe `'`)
        if c.is_alphabetic() || c == '_' {
            let start_col = col;
            let mut word = String::new();
            while i < chars.len()
                && (chars[i].is_alphanumeric() || chars[i] == '_' || chars[i] == '\'')
                && !is_shodo_char(chars[i])
            {
                word.push(chars[i]);
                i += 1;
                col += 1;
            }
            if let Some((kw, lens)) = lookup_keyword(&word) {
                out.push(Token {
                    kind: TokKind::Kw(kw, lens),
                    line,
                    col: start_col,
                });
            } else if let Some((tv, lens)) = lookup_trit_word(&word) {
                out.push(Token {
                    kind: TokKind::TritWord(tv, lens),
                    line,
                    col: start_col,
                });
            } else {
                out.push(Token {
                    kind: TokKind::Ident(word),
                    line,
                    col: start_col,
                });
            }
            continue;
        }

        return Err(PhxDiagnostic {
            line,
            col,
            message: format!("unexpected character `{c}`"),
        });
    }

    out.push(Token {
        kind: TokKind::Eof,
        line,
        col,
    });
    Ok(out)
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
enum Expr {
    Int(i128, usize, usize),
    Ratio(Ratio, usize, usize),
    Ident(String, usize, usize),
    PackFrame {
        trits: Vec<i8>,
        scale: Ratio,
        lens: HumanLens,
        depth: u8,
        line: usize,
        col: usize,
    },
    Contract(Box<Expr>, Box<Expr>, HumanLens, usize, usize),
    TernaryNand(Box<Expr>, Box<Expr>, HumanLens, usize, usize),
    RootValue(usize, usize),
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
enum Stmt {
    Let {
        linear: bool,
        name: String,
        expr: Expr,
        line: usize,
        col: usize,
    },
    SetRoot {
        ratio: Ratio,
        line: usize,
        col: usize,
    },
    MulRoot {
        ratio: Ratio,
        line: usize,
        col: usize,
    },
    AddRoot {
        ratio: Ratio,
        line: usize,
        col: usize,
    },
    Consume {
        name: String,
        line: usize,
        col: usize,
    },
    Prove {
        lhs: Expr,
        rhs: Expr,
        line: usize,
        col: usize,
    },
    Epoch {
        kin: u64,
        lens: HumanLens,
        line: usize,
        col: usize,
    },
    Yield {
        lens: HumanLens,
    },
    Emit {
        expr: Expr,
        lens: HumanLens,
    },
    Seal {
        name: String,
        lens: HumanLens,
        line: usize,
        col: usize,
    },
}

struct Parser {
    toks: Vec<Token>,
    pos: usize,
}

impl Parser {
    fn peek(&self) -> &Token {
        &self.toks[self.pos.min(self.toks.len() - 1)]
    }

    fn bump(&mut self) -> Token {
        let t = self.peek().clone();
        if self.pos + 1 < self.toks.len() {
            self.pos += 1;
        }
        t
    }

    fn expect_semi(&mut self) -> Result<(), PhxDiagnostic> {
        if matches!(self.peek().kind, TokKind::Semi) {
            self.bump();
            Ok(())
        } else {
            let t = self.peek();
            Err(PhxDiagnostic {
                line: t.line,
                col: t.col,
                message: "expected `;` at end of statement".into(),
            })
        }
    }

    fn parse_ratio_token(&mut self) -> Result<Ratio, PhxDiagnostic> {
        let t = self.bump();
        match t.kind {
            TokKind::Ratio(n, d) => Ok(Ratio { num: n, den: d }),
            TokKind::Int(n) => Ok(Ratio::from_int(n)),
            _ => Err(PhxDiagnostic {
                line: t.line,
                col: t.col,
                message: "expected exact `p/q` ratio or integer".into(),
            }),
        }
    }

    fn parse_trit_list(&mut self) -> Result<(Vec<i8>, Option<HumanLens>), PhxDiagnostic> {
        let lb = self.bump();
        if !matches!(lb.kind, TokKind::LBracket) {
            return Err(PhxDiagnostic {
                line: lb.line,
                col: lb.col,
                message: "expected `[` starting balanced-ternary trit vector".into(),
            });
        }
        let mut trits = Vec::new();
        let mut detected_lens = None;
        while !matches!(self.peek().kind, TokKind::RBracket | TokKind::Eof) {
            let t = self.bump();
            match t.kind {
                TokKind::Int(v) if (-1..=1).contains(&v) => trits.push(v as i8),
                TokKind::TritWord(v, lens) => {
                    trits.push(v);
                    detected_lens.get_or_insert(lens);
                }
                _ => {
                    return Err(PhxDiagnostic {
                        line: t.line,
                        col: t.col,
                        message:
                            "balanced trit must be -1, 0, +1, satya/sunya/asatya, mih, or 陽/空/陰"
                                .into(),
                    });
                }
            }
            if matches!(self.peek().kind, TokKind::Comma) {
                self.bump();
            }
        }
        let rb = self.bump();
        if !matches!(rb.kind, TokKind::RBracket) {
            return Err(PhxDiagnostic {
                line: rb.line,
                col: rb.col,
                message: "expected closing `]` for trit vector".into(),
            });
        }
        if trits.is_empty() || trits.len() > PHX_TRIT_COUNT {
            return Err(PhxDiagnostic {
                line: lb.line,
                col: lb.col,
                message: format!("trit vector length must be 1..={PHX_TRIT_COUNT}"),
            });
        }
        Ok((trits, detected_lens))
    }

    fn parse_primary(&mut self) -> Result<Expr, PhxDiagnostic> {
        let t = self.bump();
        match t.kind {
            TokKind::Int(v) => Ok(Expr::Int(v, t.line, t.col)),
            TokKind::Ratio(n, d) => Ok(Expr::Ratio(Ratio { num: n, den: d }, t.line, t.col)),
            TokKind::TritWord(v, _) => Ok(Expr::Int(v as i128, t.line, t.col)),
            TokKind::Ident(name) => Ok(Expr::Ident(name, t.line, t.col)),
            TokKind::Kw(PolyglotKeyword::Root, _) => Ok(Expr::RootValue(t.line, t.col)),
            TokKind::Kw(PolyglotKeyword::Think | PolyglotKeyword::Pack, lens) => {
                // `think([trits], p/q)` or `思([陽,陰,空], 7/8)`
                let has_paren = matches!(self.peek().kind, TokKind::LParen);
                if has_paren {
                    self.bump();
                }
                let (trits, trit_lens) = self.parse_trit_list()?;
                let mut scale = Ratio::from_int(1);
                let mut depth = 1u8;
                if matches!(self.peek().kind, TokKind::Comma) {
                    self.bump();
                    scale = self.parse_ratio_token()?;
                    if matches!(self.peek().kind, TokKind::Comma) {
                        self.bump();
                        let dt = self.bump();
                        if let TokKind::Int(d) = dt.kind {
                            depth = d.clamp(0, 15) as u8;
                        }
                    }
                }
                if has_paren {
                    let rp = self.bump();
                    if !matches!(rp.kind, TokKind::RParen) {
                        return Err(PhxDiagnostic {
                            line: rp.line,
                            col: rp.col,
                            message: "expected `)` after frame pack arguments".into(),
                        });
                    }
                }
                let final_lens = if lens == HumanLens::Universal {
                    trit_lens.unwrap_or(HumanLens::Universal)
                } else {
                    lens
                };
                Ok(Expr::PackFrame {
                    trits,
                    scale,
                    lens: final_lens,
                    depth,
                    line: t.line,
                    col: t.col,
                })
            }
            TokKind::Kw(PolyglotKeyword::TernaryNand, lens) => {
                let lp = self.bump();
                if !matches!(lp.kind, TokKind::LParen) {
                    return Err(PhxDiagnostic {
                        line: lp.line,
                        col: lp.col,
                        message: "expected `(` after ternary nand".into(),
                    });
                }
                let a = self.parse_expr()?;
                if !matches!(self.peek().kind, TokKind::Comma) {
                    return Err(PhxDiagnostic {
                        line: t.line,
                        col: t.col,
                        message: "expected `,` between ternary nand operands".into(),
                    });
                }
                self.bump();
                let b = self.parse_expr()?;
                let rp = self.bump();
                if !matches!(rp.kind, TokKind::RParen) {
                    return Err(PhxDiagnostic {
                        line: rp.line,
                        col: rp.col,
                        message: "expected `)` after ternary nand operands".into(),
                    });
                }
                Ok(Expr::TernaryNand(
                    Box::new(a),
                    Box::new(b),
                    lens,
                    t.line,
                    t.col,
                ))
            }
            TokKind::Kw(PolyglotKeyword::Contract, lens) => {
                // Prefix contraction: `sandhi(a, b)` / `合(a, b)` / `concorda(a, b)`
                let lp = self.bump();
                if !matches!(lp.kind, TokKind::LParen) {
                    return Err(PhxDiagnostic {
                        line: lp.line,
                        col: lp.col,
                        message: "expected `(` after contraction keyword".into(),
                    });
                }
                let a = self.parse_expr()?;
                if !matches!(self.peek().kind, TokKind::Comma) {
                    return Err(PhxDiagnostic {
                        line: t.line,
                        col: t.col,
                        message: "expected `,` in contraction".into(),
                    });
                }
                self.bump();
                let b = self.parse_expr()?;
                let rp = self.bump();
                if !matches!(rp.kind, TokKind::RParen) {
                    return Err(PhxDiagnostic {
                        line: rp.line,
                        col: rp.col,
                        message: "expected `)` after contraction".into(),
                    });
                }
                Ok(Expr::Contract(
                    Box::new(a),
                    Box::new(b),
                    lens,
                    t.line,
                    t.col,
                ))
            }
            _ => Err(PhxDiagnostic {
                line: t.line,
                col: t.col,
                message: format!("unexpected token `{:?}` in expression", t.kind),
            }),
        }
    }

    fn parse_expr(&mut self) -> Result<Expr, PhxDiagnostic> {
        let mut lhs = self.parse_primary()?;
        while matches!(
            self.peek().kind,
            TokKind::ContractOp | TokKind::Kw(PolyglotKeyword::Contract, _)
        ) {
            let op_tok = self.bump();
            let lens = match op_tok.kind {
                TokKind::Kw(_, l) => l,
                _ => HumanLens::Universal,
            };
            let rhs = self.parse_primary()?;
            lhs = Expr::Contract(Box::new(lhs), Box::new(rhs), lens, op_tok.line, op_tok.col);
        }
        Ok(lhs)
    }

    fn parse_program(&mut self) -> Result<Vec<Stmt>, PhxDiagnostic> {
        let mut stmts = Vec::new();
        while !matches!(self.peek().kind, TokKind::Eof) {
            let first = self.bump();
            match first.kind {
                TokKind::Kw(PolyglotKeyword::Linear, _) => {
                    // Optional `let` keyword after `linear` (`linear let x = ...` or `一 定 x = ...` or `一 x = ...`)
                    if matches!(self.peek().kind, TokKind::Kw(PolyglotKeyword::Let, _)) {
                        self.bump();
                    }
                    let id = self.bump();
                    let TokKind::Ident(name) = id.kind else {
                        return Err(PhxDiagnostic {
                            line: id.line,
                            col: id.col,
                            message: "expected binding identifier after linear keyword".into(),
                        });
                    };
                    let eq = self.bump();
                    if !matches!(eq.kind, TokKind::Eq) {
                        return Err(PhxDiagnostic {
                            line: eq.line,
                            col: eq.col,
                            message: "expected `=` in linear binding".into(),
                        });
                    }
                    let expr = self.parse_expr()?;
                    self.expect_semi()?;
                    stmts.push(Stmt::Let {
                        linear: true,
                        name,
                        expr,
                        line: first.line,
                        col: first.col,
                    });
                }
                TokKind::Kw(PolyglotKeyword::Let, _) => {
                    let id = self.bump();
                    let TokKind::Ident(name) = id.kind else {
                        return Err(PhxDiagnostic {
                            line: id.line,
                            col: id.col,
                            message: "expected binding identifier".into(),
                        });
                    };
                    let eq = self.bump();
                    if !matches!(eq.kind, TokKind::Eq) {
                        return Err(PhxDiagnostic {
                            line: eq.line,
                            col: eq.col,
                            message: "expected `=` in binding".into(),
                        });
                    }
                    let expr = self.parse_expr()?;
                    self.expect_semi()?;
                    stmts.push(Stmt::Let {
                        linear: false,
                        name,
                        expr,
                        line: first.line,
                        col: first.col,
                    });
                }
                TokKind::Kw(PolyglotKeyword::Root, _) => {
                    let eq = self.bump();
                    if !matches!(eq.kind, TokKind::Eq) {
                        return Err(PhxDiagnostic {
                            line: eq.line,
                            col: eq.col,
                            message: "expected `=` after root-weight keyword (`root`/`gyök`/`理`)"
                                .into(),
                        });
                    }
                    let ratio = self.parse_ratio_token()?;
                    self.expect_semi()?;
                    stmts.push(Stmt::SetRoot {
                        ratio,
                        line: first.line,
                        col: first.col,
                    });
                }
                TokKind::Kw(PolyglotKeyword::MulRoot, _) => {
                    let has_p = matches!(self.peek().kind, TokKind::LParen);
                    if has_p {
                        self.bump();
                    }
                    let ratio = self.parse_ratio_token()?;
                    if has_p {
                        self.bump();
                    }
                    self.expect_semi()?;
                    stmts.push(Stmt::MulRoot {
                        ratio,
                        line: first.line,
                        col: first.col,
                    });
                }
                TokKind::Kw(PolyglotKeyword::AddRoot, _) => {
                    let has_p = matches!(self.peek().kind, TokKind::LParen);
                    if has_p {
                        self.bump();
                    }
                    let ratio = self.parse_ratio_token()?;
                    if has_p {
                        self.bump();
                    }
                    self.expect_semi()?;
                    stmts.push(Stmt::AddRoot {
                        ratio,
                        line: first.line,
                        col: first.col,
                    });
                }
                TokKind::Kw(PolyglotKeyword::Consume, _) => {
                    let has_p = matches!(self.peek().kind, TokKind::LParen);
                    if has_p {
                        self.bump();
                    }
                    let id = self.bump();
                    let TokKind::Ident(name) = id.kind else {
                        return Err(PhxDiagnostic {
                            line: id.line,
                            col: id.col,
                            message: "expected linear variable name to consume".into(),
                        });
                    };
                    if has_p {
                        self.bump();
                    }
                    self.expect_semi()?;
                    stmts.push(Stmt::Consume {
                        name,
                        line: first.line,
                        col: first.col,
                    });
                }
                TokKind::Kw(PolyglotKeyword::Prove, _) => {
                    let has_p = matches!(self.peek().kind, TokKind::LParen);
                    if has_p {
                        self.bump();
                    }
                    let lhs = self.parse_expr()?;
                    let eq = self.bump();
                    if !matches!(eq.kind, TokKind::EqEq) {
                        return Err(PhxDiagnostic {
                            line: eq.line,
                            col: eq.col,
                            message: "expected `==` inside proof obligation (`prove`/`proba`/`pramana`/`証`)".into(),
                        });
                    }
                    let rhs = self.parse_expr()?;
                    if has_p {
                        self.bump();
                    }
                    self.expect_semi()?;
                    stmts.push(Stmt::Prove {
                        lhs,
                        rhs,
                        line: first.line,
                        col: first.col,
                    });
                }
                TokKind::Kw(PolyglotKeyword::Epoch, lens) => {
                    let has_p = matches!(self.peek().kind, TokKind::LParen);
                    if has_p {
                        self.bump();
                    }
                    let k = self.bump();
                    let TokKind::Int(kin) = k.kind else {
                        return Err(PhxDiagnostic {
                            line: k.line,
                            col: k.col,
                            message:
                                "expected non-negative integer kin cycle count for Mayan epoch"
                                    .into(),
                        });
                    };
                    if has_p {
                        self.bump();
                    }
                    self.expect_semi()?;
                    stmts.push(Stmt::Epoch {
                        kin: kin.max(0) as u64,
                        lens,
                        line: first.line,
                        col: first.col,
                    });
                }
                TokKind::Kw(PolyglotKeyword::Yield, lens) => {
                    self.expect_semi()?;
                    stmts.push(Stmt::Yield { lens });
                }
                TokKind::Kw(PolyglotKeyword::Emit, lens) => {
                    let has_p = matches!(self.peek().kind, TokKind::LParen);
                    if has_p {
                        self.bump();
                    }
                    let expr = self.parse_expr()?;
                    if has_p {
                        self.bump();
                    }
                    self.expect_semi()?;
                    stmts.push(Stmt::Emit { expr, lens });
                }
                TokKind::Kw(PolyglotKeyword::Seal, lens) => {
                    let has_p = matches!(self.peek().kind, TokKind::LParen);
                    if has_p {
                        self.bump();
                    }
                    let id = self.bump();
                    let TokKind::Ident(name) = id.kind else {
                        return Err(PhxDiagnostic {
                            line: id.line,
                            col: id.col,
                            message: "expected frame variable name to seal".into(),
                        });
                    };
                    if has_p {
                        self.bump();
                    }
                    self.expect_semi()?;
                    stmts.push(Stmt::Seal {
                        name,
                        lens,
                        line: first.line,
                        col: first.col,
                    });
                }
                _ => {
                    return Err(PhxDiagnostic {
                        line: first.line,
                        col: first.col,
                        message: format!("unexpected statement starter `{:?}`", first.kind),
                    });
                }
            }
        }
        Ok(stmts)
    }
}

#[derive(Debug, Clone)]
enum Val {
    Int(i128),
    Ratio(Ratio),
    Frame(PhxFrame64),
}

impl Val {
    fn as_ratio(&self) -> Option<Ratio> {
        match self {
            Val::Ratio(r) => Some(*r),
            Val::Int(n) => Some(Ratio::from_int(*n)),
            Val::Frame(_) => None,
        }
    }

    fn display_str(&self) -> String {
        match self {
            Val::Int(n) => n.to_string(),
            Val::Ratio(r) => {
                if r.den == 1 {
                    r.num.to_string()
                } else {
                    format!("{}/{}", r.num, r.den)
                }
            }
            Val::Frame(f) => render_frame_in_lens(f, f.lens()),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PhxCapsule {
    pub format: String,
    pub id: String,
    pub source_sha256: String,
    pub frames_sha256: String,
    pub transcript_sha256: String,
    pub frame_count: usize,
    pub total_frame_bytes: usize,
    pub fp_ops: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PhxExecutionResult {
    pub transcript: Vec<String>,
    pub frames_hex: Vec<String>,
    pub root_weight_pq: (i128, u128),
    pub proofs_discharged: usize,
    pub yields: usize,
    pub lenses_used: Vec<String>,
    pub capsule: PhxCapsule,
    pub fp_ops: u32,
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

fn check_linear_uses_in_expr(
    e: &Expr,
    linear_map: &mut BTreeMap<String, (usize, usize, usize)>,
) -> Result<(), PhxDiagnostic> {
    match e {
        Expr::Ident(name, line, col) => {
            if let Some(entry) = linear_map.get_mut(name) {
                entry.2 += 1;
                if entry.2 > 1 {
                    return Err(PhxDiagnostic {
                        line: *line,
                        col: *col,
                        message: format!(
                            "linear value `{name}` (bound at {}:{}) used more than once",
                            entry.0, entry.1
                        ),
                    });
                }
            }
            Ok(())
        }
        Expr::Contract(a, b, _, _, _) | Expr::TernaryNand(a, b, _, _, _) => {
            check_linear_uses_in_expr(a, linear_map)?;
            check_linear_uses_in_expr(b, linear_map)
        }
        _ => Ok(()),
    }
}

/// Compile, statically linear-check, execute into 64B `PhxFrame64` streams, and seal a `PhxCapsule`!
pub fn compile_and_run_phx(src: &str) -> Result<PhxExecutionResult, PhxDiagnostic> {
    let toks = tokenize(src)?;
    let mut parser = Parser { toks, pos: 0 };
    let stmts = parser.parse_program()?;

    // Static Linear-Ownership Check Pass (FELIX Promise #1)
    let mut linear_uses: BTreeMap<String, (usize, usize, usize)> = BTreeMap::new();
    for s in &stmts {
        match s {
            Stmt::Let {
                linear,
                name,
                expr,
                line,
                col,
            } => {
                check_linear_uses_in_expr(expr, &mut linear_uses)?;
                if *linear {
                    linear_uses.insert(name.clone(), (*line, *col, 0));
                }
            }
            Stmt::Consume { name, line, col }
            | Stmt::Seal {
                name, line, col, ..
            } => {
                if let Some(entry) = linear_uses.get_mut(name) {
                    entry.2 += 1;
                    if entry.2 > 1 {
                        return Err(PhxDiagnostic {
                            line: *line,
                            col: *col,
                            message: format!(
                                "linear value `{name}` (bound at {}:{}) consumed more than once",
                                entry.0, entry.1
                            ),
                        });
                    }
                }
            }
            Stmt::Prove { lhs, rhs, .. } => {
                check_linear_uses_in_expr(lhs, &mut linear_uses)?;
                check_linear_uses_in_expr(rhs, &mut linear_uses)?;
            }
            Stmt::Emit { expr, .. } => {
                check_linear_uses_in_expr(expr, &mut linear_uses)?;
            }
            _ => {}
        }
    }
    for (name, (line, col, uses)) in &linear_uses {
        if *uses == 0 {
            return Err(PhxDiagnostic {
                line: *line,
                col: *col,
                message: format!("linear value `{name}` was never consumed"),
            });
        }
    }

    // Execution Pass (`FP_OPS = 0`)
    let mut env: BTreeMap<String, Val> = BTreeMap::new();
    let mut root_weight = Ratio::from_int(1);
    let mut frames: Vec<PhxFrame64> = Vec::new();
    let mut transcript: Vec<String> = Vec::new();
    let mut proofs_discharged = 0usize;
    let mut yields = 0usize;
    let mut lenses_set: BTreeMap<String, ()> = BTreeMap::new();
    let mut last_subject = 0x0000_0062u32;

    fn eval_expr(
        e: &Expr,
        env: &BTreeMap<String, Val>,
        root_weight: Ratio,
        frames: &mut Vec<PhxFrame64>,
        lenses_set: &mut BTreeMap<String, ()>,
        last_subject: &mut u32,
    ) -> Result<Val, PhxDiagnostic> {
        match e {
            Expr::Int(n, _, _) => Ok(Val::Int(*n)),
            Expr::Ratio(r, _, _) => Ok(Val::Ratio(*r)),
            Expr::RootValue(_, _) => Ok(Val::Ratio(root_weight)),
            Expr::Ident(name, line, col) => env.get(name).cloned().ok_or_else(|| PhxDiagnostic {
                line: *line,
                col: *col,
                message: format!("unbound identifier `{name}`"),
            }),
            Expr::PackFrame {
                trits,
                scale,
                lens,
                depth,
                line,
                col,
            } => {
                if scale.num <= 0 || scale.num > 255 || scale.den == 0 || scale.den > 255 {
                    return Err(PhxDiagnostic {
                        line: *line,
                        col: *col,
                        message: "frame p/q scale must fit in 1..=255 / 1..=255".into(),
                    });
                }
                let mut full200 = [0i8; PHX_TRIT_COUNT];
                for i in 0..PHX_TRIT_COUNT {
                    full200[i] = trits[i % trits.len()];
                }
                let subj = fnv1a_32(&[
                    *lens as u8,
                    *depth,
                    scale.num as u8,
                    scale.den as u8,
                    frames.len() as u8,
                ]);
                let f = PhxFrame64::encode(
                    PhxOp::Think,
                    *lens,
                    *depth,
                    scale.num as u8,
                    scale.den as u8,
                    subj,
                    *last_subject,
                    &full200,
                )
                .ok_or_else(|| PhxDiagnostic {
                    line: *line,
                    col: *col,
                    message: "failed encoding 64B PhxFrame64".into(),
                })?;
                *last_subject = subj;
                lenses_set.insert(lens.code().to_string(), ());
                frames.push(f);
                Ok(Val::Frame(f))
            }
            Expr::Contract(a, b, lens, line, col) => {
                let va = eval_expr(a, env, root_weight, frames, lenses_set, last_subject)?;
                let vb = eval_expr(b, env, root_weight, frames, lenses_set, last_subject)?;
                match (va, vb) {
                    (Val::Frame(fa), Val::Frame(fb)) => {
                        let r = fa.contract_ratio(&fb).ok_or_else(|| PhxDiagnostic {
                            line: *line,
                            col: *col,
                            message: "invalid Base-243 payload during `<~>` contraction".into(),
                        })?;
                        if *lens != HumanLens::Universal {
                            lenses_set.insert(lens.code().to_string(), ());
                        }
                        Ok(Val::Ratio(r))
                    }
                    _ => Err(PhxDiagnostic {
                        line: *line,
                        col: *col,
                        message: "`<~>` / `sandhi` / `合` contracts two 64B PhxFrames".into(),
                    }),
                }
            }
            Expr::TernaryNand(a, b, lens, line, col) => {
                let va = eval_expr(a, env, root_weight, frames, lenses_set, last_subject)?;
                let vb = eval_expr(b, env, root_weight, frames, lenses_set, last_subject)?;
                match (va, vb) {
                    (Val::Frame(fa), Val::Frame(fb)) => {
                        let subj = fnv1a_32(&[0x4E, frames.len() as u8]);
                        let f = fa
                            .ternary_nand_frame(
                                &fb,
                                *lens,
                                fa.depth().saturating_add(1).min(15),
                                subj,
                            )
                            .ok_or_else(|| PhxDiagnostic {
                                line: *line,
                                col: *col,
                                message: "ternary NAND failed".into(),
                            })?;
                        *last_subject = subj;
                        lenses_set.insert(lens.code().to_string(), ());
                        frames.push(f);
                        Ok(Val::Frame(f))
                    }
                    _ => Err(PhxDiagnostic {
                        line: *line,
                        col: *col,
                        message: "ternary NAND requires two 64B PhxFrames".into(),
                    }),
                }
            }
        }
    }

    for s in &stmts {
        match s {
            Stmt::Let { name, expr, .. } => {
                let v = eval_expr(
                    expr,
                    &env,
                    root_weight,
                    &mut frames,
                    &mut lenses_set,
                    &mut last_subject,
                )?;
                env.insert(name.clone(), v);
            }
            Stmt::SetRoot { ratio, .. } => {
                root_weight = *ratio;
            }
            Stmt::MulRoot { ratio, .. } => {
                root_weight = root_weight.mul(*ratio);
            }
            Stmt::AddRoot { ratio, .. } => {
                root_weight = root_weight.add(*ratio);
            }
            Stmt::Consume { name, line, col } => {
                if env.remove(name).is_none() {
                    return Err(PhxDiagnostic {
                        line: *line,
                        col: *col,
                        message: format!("cannot consume unbound `{name}`"),
                    });
                }
            }
            Stmt::Prove {
                lhs,
                rhs,
                line,
                col,
            } => {
                let vl = eval_expr(
                    lhs,
                    &env,
                    root_weight,
                    &mut frames,
                    &mut lenses_set,
                    &mut last_subject,
                )?;
                let vr = eval_expr(
                    rhs,
                    &env,
                    root_weight,
                    &mut frames,
                    &mut lenses_set,
                    &mut last_subject,
                )?;
                let ok = match (vl.as_ratio(), vr.as_ratio()) {
                    (Some(rl), Some(rr)) => rl == rr,
                    _ => vl.display_str() == vr.display_str(),
                };
                if !ok {
                    return Err(PhxDiagnostic {
                        line: *line,
                        col: *col,
                        message: format!(
                            "proof obligation failed: `{}` != `{}`",
                            vl.display_str(),
                            vr.display_str()
                        ),
                    });
                }
                proofs_discharged += 1;
            }
            Stmt::Epoch { kin, lens, .. } => {
                let lc = MayanLongCount::from_total_kin(*kin);
                lenses_set.insert(lens.code().to_string(), ());
                transcript.push(format!(
                    "[MYA:EPOCH] {}.{}.{}.{}.{} (kin={kin})",
                    lc.baktun, lc.katun, lc.tun, lc.winal, lc.kin
                ));
            }
            Stmt::Yield { lens } => {
                yields += 1;
                lenses_set.insert(lens.code().to_string(), ());
            }
            Stmt::Emit { expr, lens } => {
                let v = eval_expr(
                    expr,
                    &env,
                    root_weight,
                    &mut frames,
                    &mut lenses_set,
                    &mut last_subject,
                )?;
                if *lens != HumanLens::Universal {
                    lenses_set.insert(lens.code().to_string(), ());
                }
                let line_txt = match &v {
                    Val::Frame(f) => {
                        let target = if *lens == HumanLens::Universal {
                            f.lens()
                        } else {
                            *lens
                        };
                        render_frame_in_lens(f, target)
                    }
                    _ => v.display_str(),
                };
                transcript.push(line_txt);
            }
            Stmt::Seal {
                name,
                lens,
                line,
                col,
            } => {
                let Some(val) = env.remove(name) else {
                    return Err(PhxDiagnostic {
                        line: *line,
                        col: *col,
                        message: format!("cannot seal unbound `{name}`"),
                    });
                };
                let Val::Frame(f) = val else {
                    return Err(PhxDiagnostic {
                        line: *line,
                        col: *col,
                        message: format!("`{name}` is not a 64B PhxFrame64"),
                    });
                };
                if !f.verify() {
                    return Err(PhxDiagnostic {
                        line: *line,
                        col: *col,
                        message: "frame failed Gate-0x62 verification".into(),
                    });
                }
                lenses_set.insert(lens.code().to_string(), ());
                transcript.push(format!(
                    "[SEAL:0x62:{}] {}",
                    lens.native_seal_word(),
                    render_frame_in_lens(&f, *lens)
                ));
            }
        }
    }

    let mut raw_frames = Vec::with_capacity(frames.len() * 64);
    let mut frames_hex = Vec::with_capacity(frames.len());
    for f in &frames {
        raw_frames.extend_from_slice(&f.bytes);
        frames_hex.push(hex::encode(f.bytes));
    }

    let source_sha = sha256_hex(src.as_bytes());
    let frames_sha = sha256_hex(&raw_frames);
    let transcript_joined = transcript.join("\n");
    let transcript_sha = sha256_hex(transcript_joined.as_bytes());
    let id =
        sha256_hex(format!("phx-capsule/1:{source_sha}:{frames_sha}:{transcript_sha}").as_bytes())
            [..32]
            .to_string();

    Ok(PhxExecutionResult {
        transcript,
        frames_hex,
        root_weight_pq: (root_weight.num, root_weight.den),
        proofs_discharged,
        yields,
        lenses_used: lenses_set.into_keys().collect(),
        capsule: PhxCapsule {
            format: "phx-capsule/1".into(),
            id,
            source_sha256: source_sha,
            frames_sha256: frames_sha,
            transcript_sha256: transcript_sha,
            frame_count: frames.len(),
            total_frame_bytes: raw_frames.len(),
            fp_ops: 0,
        },
        fp_ops: 0,
    })
}

/// Re-run source and verify a `PhxCapsule` bit-for-bit!
pub fn verify_phx_capsule(src: &str, expected: &PhxCapsule) -> Result<bool, PhxDiagnostic> {
    let re = compile_and_run_phx(src)?;
    Ok(re.capsule.id == expected.id
        && re.capsule.source_sha256 == expected.source_sha256
        && re.capsule.frames_sha256 == expected.frames_sha256
        && re.capsule.transcript_sha256 == expected.transcript_sha256)
}
