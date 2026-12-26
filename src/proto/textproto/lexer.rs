//! Lexer for Google Protobuf TextFormat (`textproto`).

use crate::proto::textproto::TextProtoError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TokenKind {
    Ident(String),
    Str(String),
    Colon,
    LBrace,
    RBrace,
    LAngle,
    RAngle,
    LBracket,
    RBracket,
    Comma,
    Semi,
}

#[derive(Debug, Clone)]
pub(crate) struct Token {
    pub kind: TokenKind,
    pub line: usize,
    pub col: usize,
}

pub(crate) struct Lexer<'a> {
    bytes: &'a [u8],
    pos: usize,
    line: usize,
    col: usize,
}

impl<'a> Lexer<'a> {
    pub fn new(src: &'a str) -> Self {
        Self {
            bytes: src.as_bytes(),
            pos: 0,
            line: 1,
            col: 1,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let b = self.bytes.get(self.pos).copied()?;
        self.pos += 1;
        if b == b'\n' {
            self.line += 1;
            self.col = 1;
        } else {
            self.col += 1;
        }
        Some(b)
    }

    fn skip_ws_and_comments(&mut self) {
        loop {
            while let Some(b) = self.peek() {
                if b.is_ascii_whitespace() {
                    self.bump();
                } else {
                    break;
                }
            }
            if self.peek() == Some(b'#') {
                while let Some(b) = self.bump() {
                    if b == b'\n' {
                        break;
                    }
                }
            } else {
                break;
            }
        }
    }

    pub fn tokenize(mut self) -> Result<Vec<Token>, TextProtoError> {
        let mut tokens = Vec::new();
        loop {
            self.skip_ws_and_comments();
            let line = self.line;
            let col = self.col;
            let Some(b) = self.peek() else { break };

            let kind = match b {
                b':' => {
                    self.bump();
                    TokenKind::Colon
                }
                b'{' => {
                    self.bump();
                    TokenKind::LBrace
                }
                b'}' => {
                    self.bump();
                    TokenKind::RBrace
                }
                b'<' => {
                    self.bump();
                    TokenKind::LAngle
                }
                b'>' => {
                    self.bump();
                    TokenKind::RAngle
                }
                b'[' => {
                    self.bump();
                    TokenKind::LBracket
                }
                b']' => {
                    self.bump();
                    TokenKind::RBracket
                }
                b',' => {
                    self.bump();
                    TokenKind::Comma
                }
                b';' => {
                    self.bump();
                    TokenKind::Semi
                }
                b'"' | b'\'' => {
                    // Concatenate adjacent string literals per TextFormat spec
                    let mut raw_bytes = Vec::new();
                    while let Some(q @ (b'"' | b'\'')) = self.peek() {
                        self.bump();
                        self.read_quoted_bytes(q, line, col, &mut raw_bytes)?;
                        self.skip_ws_and_comments();
                    }
                    let s = String::from_utf8(raw_bytes)
                        .map_err(|_| TextProtoError::InvalidUtf8 { line })?;
                    TokenKind::Str(s)
                }
                c if c.is_ascii_alphanumeric() || c == b'_' || c == b'-' || c == b'+' => {
                    let mut s = String::new();
                    while let Some(ch) = self.peek() {
                        if ch.is_ascii_alphanumeric() || ch == b'_' || ch == b'-' || ch == b'+' {
                            s.push(ch as char);
                            self.bump();
                        } else {
                            break;
                        }
                    }
                    TokenKind::Ident(s)
                }
                other => {
                    return Err(TextProtoError::Syntax {
                        line,
                        col,
                        message: format!("unexpected character {:?}", other as char),
                    });
                }
            };

            tokens.push(Token { kind, line, col });
        }
        Ok(tokens)
    }

    fn read_quoted_bytes(
        &mut self,
        quote: u8,
        start_line: usize,
        start_col: usize,
        out: &mut Vec<u8>,
    ) -> Result<(), TextProtoError> {
        loop {
            let Some(b) = self.bump() else {
                return Err(TextProtoError::Syntax {
                    line: start_line,
                    col: start_col,
                    message: "unterminated string literal".into(),
                });
            };
            if b == quote {
                return Ok(());
            }
            if b == b'\n' {
                return Err(TextProtoError::Syntax {
                    line: self.line,
                    col: self.col,
                    message: "unquoted newline inside string literal".into(),
                });
            }
            if b != b'\\' {
                out.push(b);
                continue;
            }
            let Some(esc) = self.bump() else {
                return Err(TextProtoError::Syntax {
                    line: self.line,
                    col: self.col,
                    message: "incomplete escape sequence".into(),
                });
            };
            match esc {
                b'n' => out.push(b'\n'),
                b'r' => out.push(b'\r'),
                b't' => out.push(b'\t'),
                b'\\' => out.push(b'\\'),
                b'"' => out.push(b'"'),
                b'\'' => out.push(b'\''),
                b'?' => out.push(b'?'),
                b'a' => out.push(0x07),
                b'b' => out.push(0x08),
                b'f' => out.push(0x0c),
                b'v' => out.push(0x0b),
                b'x' | b'X' => {
                    let mut val = 0u8;
                    let mut digits = 0;
                    while digits < 2 {
                        if let Some(d) = self.peek().and_then(hex_digit) {
                            self.bump();
                            val = (val << 4) | d;
                            digits += 1;
                        } else {
                            break;
                        }
                    }
                    if digits == 0 {
                        return Err(TextProtoError::Syntax {
                            line: self.line,
                            col: self.col,
                            message: "invalid \\x escape".into(),
                        });
                    }
                    out.push(val);
                }
                d @ b'0'..=b'7' => {
                    let mut val = (d - b'0') as u16;
                    for _ in 0..2 {
                        if let Some(od @ b'0'..=b'7') = self.peek() {
                            self.bump();
                            val = (val * 8) + (od - b'0') as u16;
                        } else {
                            break;
                        }
                    }
                    out.push((val & 0xff) as u8);
                }
                other => out.push(other),
            }
        }
    }
}

const fn hex_digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
