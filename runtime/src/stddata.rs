//! std.json, std.csv, std.toml: parse text into a dynamic `Json` value and write it back.
use crate::{Show, Str};
use std::sync::Arc;

#[derive(Clone, PartialEq, Debug)]
pub enum J { Null, Bool(bool), Int(i64), Float(f64), Str(String), Arr(Vec<NJson>), Obj(Vec<(String, NJson)>) }

/// A JSON value. Immutable and cheap to copy; `set`/`add` return a changed copy.
#[derive(Clone, PartialEq, Debug)]
pub struct NJson(pub Arc<J>);
fn j(v: J) -> NJson { NJson(Arc::new(v)) }
fn s(x: impl Into<String>) -> Str { Str::from(x.into()) }

// ---------------------------------------------------------------- parse

struct P<'a> { b: &'a [u8], i: usize, src: &'a str }
impl<'a> P<'a> {
    fn err(&self, msg: &str) -> Str {
        let mut end = self.i.min(self.src.len());
        while !self.src.is_char_boundary(end) { end -= 1; }       // never cut a character in two
        let before = &self.src[..end];
        let line = before.matches('\n').count() + 1;
        let col = before[before.rfind('\n').map(|p| p + 1).unwrap_or(0)..].chars().count() + 1;
        s(format!("JSON error at line {}, column {}: {}", line, col, msg))
    }
    fn ws(&mut self) { while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\t' | b'\n' | b'\r') { self.i += 1; } }
    fn peek(&self) -> Option<u8> { self.b.get(self.i).copied() }
    fn lit(&mut self, word: &str, v: J) -> Result<NJson, Str> {
        if self.src[self.i..].starts_with(word) { self.i += word.len(); Ok(j(v)) } else { Err(self.err("unexpected text")) }
    }
    fn value(&mut self, depth: usize) -> Result<NJson, Str> {
        if depth > 512 { return Err(self.err("nested too deeply")); }
        self.ws();
        match self.peek() {
            None => Err(self.err("unexpected end of input")),
            Some(b'n') => self.lit("null", J::Null),
            Some(b't') => self.lit("true", J::Bool(true)),
            Some(b'f') => self.lit("false", J::Bool(false)),
            Some(b'"') => Ok(j(J::Str(self.string()?))),
            Some(b'[') => {
                self.i += 1;
                let mut v = vec![];
                self.ws();
                if self.peek() == Some(b']') { self.i += 1; return Ok(j(J::Arr(v))); }
                loop {
                    v.push(self.value(depth + 1)?);
                    self.ws();
                    match self.peek() {
                        Some(b',') => self.i += 1,
                        Some(b']') => { self.i += 1; return Ok(j(J::Arr(v))); }
                        _ => return Err(self.err("expected ',' or ']'")),
                    }
                }
            }
            Some(b'{') => {
                self.i += 1;
                let mut v: Vec<(String, NJson)> = vec![];
                self.ws();
                if self.peek() == Some(b'}') { self.i += 1; return Ok(j(J::Obj(v))); }
                loop {
                    self.ws();
                    if self.peek() != Some(b'"') { return Err(self.err("expected a \"key\"")); }
                    let k = self.string()?;
                    self.ws();
                    if self.peek() != Some(b':') { return Err(self.err("expected ':'")); }
                    self.i += 1;
                    let val = self.value(depth + 1)?;
                    match v.iter_mut().find(|(kk, _)| *kk == k) { Some(e) => e.1 = val, None => v.push((k, val)) }
                    self.ws();
                    match self.peek() {
                        Some(b',') => self.i += 1,
                        Some(b'}') => { self.i += 1; return Ok(j(J::Obj(v))); }
                        _ => return Err(self.err("expected ',' or '}'")),
                    }
                }
            }
            Some(c) if c == b'-' || c.is_ascii_digit() => self.number(),
            Some(_) => Err(self.err("unexpected character")),
        }
    }
    fn number(&mut self) -> Result<NJson, Str> {
        let start = self.i;
        if self.peek() == Some(b'-') { self.i += 1; }
        let digits = |p: &mut Self| { let st = p.i; while p.peek().map_or(false, |c| c.is_ascii_digit()) { p.i += 1; } p.i - st };
        if digits(self) == 0 { return Err(self.err("expected digits")); }
        let mut float = false;
        if self.peek() == Some(b'.') { self.i += 1; float = true; if digits(self) == 0 { return Err(self.err("expected digits after '.'")); } }
        if matches!(self.peek(), Some(b'e') | Some(b'E')) {
            self.i += 1; float = true;
            if matches!(self.peek(), Some(b'+') | Some(b'-')) { self.i += 1; }
            if digits(self) == 0 { return Err(self.err("expected exponent digits")); }
        }
        let t = &self.src[start..self.i];
        if !float { if let Ok(v) = t.parse::<i64>() { return Ok(j(J::Int(v))); } }
        t.parse::<f64>().map(|v| j(J::Float(v))).map_err(|_| self.err("bad number"))
    }
    fn hex4(&mut self) -> Result<u32, Str> {
        let h = self.src.get(self.i..self.i + 4).ok_or_else(|| self.err("bad \\u escape"))?;
        let v = u32::from_str_radix(h, 16).map_err(|_| self.err("bad \\u escape"))?;
        self.i += 4;
        Ok(v)
    }
    fn string(&mut self) -> Result<String, Str> {
        self.i += 1;
        let mut out = String::new();
        loop {
            let start = self.i;
            while self.i < self.b.len() && self.b[self.i] != b'"' && self.b[self.i] != b'\\' && self.b[self.i] >= 0x20 { self.i += 1; }
            out.push_str(&self.src[start..self.i]);
            match self.peek() {
                None => return Err(self.err("unterminated string")),
                Some(b'"') => { self.i += 1; return Ok(out); }
                Some(b'\\') => {
                    self.i += 1;
                    let c = self.peek().ok_or_else(|| self.err("unterminated string"))?;
                    self.i += 1;
                    match c {
                        b'"' => out.push('"'), b'\\' => out.push('\\'), b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'), b'f' => out.push('\u{c}'), b'n' => out.push('\n'),
                        b'r' => out.push('\r'), b't' => out.push('\t'),
                        b'u' => {
                            let mut cp = self.hex4()?;
                            if (0xD800..0xDC00).contains(&cp) && self.src[self.i..].starts_with("\\u") {
                                self.i += 2;
                                let lo = self.hex4()?;
                                cp = 0x10000 + ((cp - 0xD800) << 10) + (lo.wrapping_sub(0xDC00) & 0x3FF);
                            }
                            out.push(char::from_u32(cp).unwrap_or('\u{FFFD}'));
                        }
                        _ => return Err(self.err("bad escape")),
                    }
                }
                Some(_) => return Err(self.err("control character in string")),
            }
        }
    }
}

// ---------------------------------------------------------------- write

fn esc(out: &mut String, t: &str) {
    out.push('"');
    for c in t.chars() {
        match c {
            '"' => out.push_str("\\\""), '\\' => out.push_str("\\\\"), '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"), '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}
fn fmt_float(f: f64) -> String {
    if !f.is_finite() { return "null".into(); }
    if f == f.trunc() && f.abs() < 1e15 { format!("{:.1}", f) } else { format!("{}", f) }
}
fn write(v: &NJson, out: &mut String, indent: Option<usize>, level: usize) {
    let nl = |out: &mut String, l: usize| if let Some(n) = indent { out.push('\n'); out.push_str(&" ".repeat(n * l)); };
    match &*v.0 {
        J::Null => out.push_str("null"),
        J::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        J::Int(i) => out.push_str(&i.to_string()),
        J::Float(f) => out.push_str(&fmt_float(*f)),
        J::Str(t) => esc(out, t),
        J::Arr(a) => {
            if a.is_empty() { out.push_str("[]"); return; }
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 { out.push(','); if indent.is_none() { } }
                nl(out, level + 1);
                write(x, out, indent, level + 1);
            }
            nl(out, level);
            out.push(']');
        }
        J::Obj(o) => {
            if o.is_empty() { out.push_str("{}"); return; }
            out.push('{');
            for (i, (k, x)) in o.iter().enumerate() {
                if i > 0 { out.push(','); }
                nl(out, level + 1);
                esc(out, k);
                out.push_str(if indent.is_some() { ": " } else { ":" });
                write(x, out, indent, level + 1);
            }
            nl(out, level);
            out.push('}');
        }
    }
}

impl Show for NJson { fn show(&self) -> String { let mut o = String::new(); write(self, &mut o, None, 0); o } }

impl NJson {
    pub fn parse(text: Str) -> Result<NJson, Str> {
        let mut p = P { b: text.as_str().as_bytes(), i: 0, src: text.as_str() };
        let v = p.value(0)?;
        p.ws();
        if p.i < p.b.len() { return Err(p.err("extra text after the value")); }
        Ok(v)
    }
    pub fn obj() -> NJson { j(J::Obj(vec![])) }
    pub fn array() -> NJson { j(J::Arr(vec![])) }
    pub fn null() -> NJson { j(J::Null) }
    pub fn ofStr(v: Str) -> NJson { j(J::Str(v.as_str().into())) }
    pub fn ofInt(v: i64) -> NJson { j(J::Int(v)) }
    pub fn ofFloat(v: f64) -> NJson { j(J::Float(v)) }
    pub fn ofBool(v: bool) -> NJson { j(J::Bool(v)) }
    pub fn ofList(v: &Vec<NJson>) -> NJson { j(J::Arr(v.clone())) }
    pub fn ofStrings(v: &Vec<Str>) -> NJson { j(J::Arr(v.iter().map(|x| Self::ofStr(x.clone())).collect())) }
    pub fn ofInts(v: &Vec<i64>) -> NJson { j(J::Arr(v.iter().map(|x| Self::ofInt(*x)).collect())) }
    pub fn ofMap(m: &crate::NMap<Str, Str>) -> NJson {
        j(J::Obj(m.keys.iter().zip(m.vals.iter()).map(|(k, v)| (k.as_str().to_string(), Self::ofStr(v.clone()))).collect()))
    }

    pub fn kind(&self) -> Str {
        s(match &*self.0 { J::Null => "null", J::Bool(_) => "bool", J::Int(_) | J::Float(_) => "number",
            J::Str(_) => "string", J::Arr(_) => "array", J::Obj(_) => "object" })
    }
    pub fn isNull(&self) -> bool { matches!(&*self.0, J::Null) }
    pub fn isObject(&self) -> bool { matches!(&*self.0, J::Obj(_)) }
    pub fn isArray(&self) -> bool { matches!(&*self.0, J::Arr(_)) }
    pub fn asString(&self) -> Option<Str> { if let J::Str(t) = &*self.0 { Some(s(t.as_str())) } else { None } }
    pub fn asInt(&self) -> Option<i64> {
        match &*self.0 { J::Int(i) => Some(*i), J::Float(f) if f.fract() == 0.0 && f.abs() < 9.2e18 => Some(*f as i64), _ => None }
    }
    pub fn asFloat(&self) -> Option<f64> { match &*self.0 { J::Int(i) => Some(*i as f64), J::Float(f) => Some(*f), _ => None } }
    pub fn asBool(&self) -> Option<bool> { if let J::Bool(b) = &*self.0 { Some(*b) } else { None } }
    pub fn items(&self) -> Vec<NJson> { if let J::Arr(a) = &*self.0 { a.clone() } else { vec![] } }
    pub fn keys(&self) -> Vec<Str> { if let J::Obj(o) = &*self.0 { o.iter().map(|(k, _)| s(k.as_str())).collect() } else { vec![] } }
    pub fn size(&self) -> i64 { match &*self.0 { J::Arr(a) => a.len() as i64, J::Obj(o) => o.len() as i64, _ => 0 } }
    pub fn has(&self, key: Str) -> bool { self.getKey(key).is_some() }
    pub fn getKey(&self, key: Str) -> Option<NJson> {
        if let J::Obj(o) = &*self.0 { o.iter().find(|(k, _)| k == key.as_str()).map(|(_, v)| v.clone()) } else { None }
    }
    pub fn getIndex(&self, i: i64) -> Option<NJson> {
        if let J::Arr(a) = &*self.0 { if i >= 0 { return a.get(i as usize).cloned(); } }
        None
    }
    /// `users[0].name`
    pub fn path(&self, p: Str) -> Option<NJson> {
        let mut cur = self.clone();
        for part in p.as_str().split('.') {
            let (name, rest) = match part.find('[') { Some(i) => (&part[..i], &part[i..]), None => (part, "") };
            if !name.is_empty() { cur = cur.getKey(s(name))?; }
            let mut r = rest;
            while let Some(stripped) = r.strip_prefix('[') {
                let end = stripped.find(']')?;
                cur = cur.getIndex(stripped[..end].trim().parse().ok()?)?;
                r = &stripped[end + 1..];
            }
        }
        Some(cur)
    }
    pub fn set(&self, key: Str, v: NJson) -> NJson {
        let mut o = if let J::Obj(o) = &*self.0 { o.clone() } else { vec![] };
        match o.iter_mut().find(|(k, _)| k == key.as_str()) { Some(e) => e.1 = v, None => o.push((key.as_str().into(), v)) }
        j(J::Obj(o))
    }
    pub fn setStr(&self, k: Str, v: Str) -> NJson { self.set(k, Self::ofStr(v)) }
    pub fn setInt(&self, k: Str, v: i64) -> NJson { self.set(k, Self::ofInt(v)) }
    pub fn setFloat(&self, k: Str, v: f64) -> NJson { self.set(k, Self::ofFloat(v)) }
    pub fn setBool(&self, k: Str, v: bool) -> NJson { self.set(k, Self::ofBool(v)) }
    pub fn remove(&self, key: Str) -> NJson {
        if let J::Obj(o) = &*self.0 { j(J::Obj(o.iter().filter(|(k, _)| k != key.as_str()).cloned().collect())) } else { self.clone() }
    }
    pub fn add(&self, v: NJson) -> NJson {
        let mut a = if let J::Arr(a) = &*self.0 { a.clone() } else { vec![] };
        a.push(v);
        j(J::Arr(a))
    }
    pub fn addStr(&self, v: Str) -> NJson { self.add(Self::ofStr(v)) }
    pub fn addInt(&self, v: i64) -> NJson { self.add(Self::ofInt(v)) }
    pub fn addFloat(&self, v: f64) -> NJson { self.add(Self::ofFloat(v)) }
    pub fn addBool(&self, v: bool) -> NJson { self.add(Self::ofBool(v)) }
    pub fn stringify(&self) -> Str { s(self.show()) }
    pub fn pretty(&self) -> Str { let mut o = String::new(); write(self, &mut o, Some(2), 0); s(o) }
}

// ---------------------------------------------------------------- CSV (RFC 4180)

pub struct NCsv;
impl NCsv {
    pub fn parse(text: Str, sep: Str) -> Result<Vec<Vec<Str>>, Str> {
        let sep = sep.as_str().chars().next().unwrap_or(',');
        let mut rows = vec![];
        let mut row: Vec<Str> = vec![];
        let mut field = String::new();
        let mut chars = text.as_str().chars().peekable();
        let (mut quoted, mut line, mut any) = (false, 1, false);
        while let Some(c) = chars.next() {
            any = true;
            if quoted {
                match c {
                    '"' if chars.peek() == Some(&'"') => { chars.next(); field.push('"'); }
                    '"' => quoted = false,
                    '\n' => { line += 1; field.push(c); }
                    _ => field.push(c),
                }
                continue;
            }
            match c {
                '"' if field.is_empty() => quoted = true,
                c if c == sep => row.push(s(std::mem::take(&mut field))),
                '\r' if chars.peek() == Some(&'\n') => {}
                '\n' => { row.push(s(std::mem::take(&mut field))); rows.push(std::mem::take(&mut row)); line += 1; any = false; }
                _ => field.push(c),
            }
        }
        if quoted { return Err(s(format!("CSV error: a quoted field that starts before line {} never ends", line))); }
        if any { row.push(s(field)); rows.push(row); }
        Ok(rows)
    }
    pub fn parseRecords(text: Str, sep: Str) -> Result<Vec<crate::NMap<Str, Str>>, Str> {
        let rows = Self::parse(text, sep)?;
        let mut it = rows.into_iter();
        let header = match it.next() { Some(h) => h, None => return Ok(vec![]) };
        let mut out = vec![];
        for (n, r) in it.enumerate() {
            if r.len() == 1 && r[0].as_str().is_empty() { continue; }
            if r.len() != header.len() {
                return Err(s(format!("CSV error: row {} has {} fields but the header has {}", n + 2, r.len(), header.len())));
            }
            let mut m = crate::NMap::new();
            for (k, v) in header.iter().zip(r) { m.put(k.clone(), v); }
            out.push(m);
        }
        Ok(out)
    }
    pub fn field(f: &str, sep: char) -> String {
        if f.contains(sep) || f.contains('"') || f.contains('\n') || f.contains('\r') { format!("\"{}\"", f.replace('"', "\"\"")) } else { f.to_string() }
    }
    pub fn write(rows: &Vec<Vec<Str>>, sep: Str) -> Str {
        let sc = sep.as_str().chars().next().unwrap_or(',');
        let mut out = String::new();
        for r in rows {
            out += &r.iter().map(|f| Self::field(f.as_str(), sc)).collect::<Vec<_>>().join(&sc.to_string());
            out.push('\n');
        }
        s(out)
    }
}

// ---------------------------------------------------------------- TOML (v1.0, values become Json)

struct T<'a> { src: &'a str, i: usize, depth: usize }
pub struct NToml;

impl<'a> T<'a> {
    fn rest(&self) -> &'a str { &self.src[self.i..] }
    /// Step past the character at i (never into the middle of one).
    fn bump(&mut self) { self.i += self.rest().chars().next().map_or(1, |c| c.len_utf8()); }
    fn peek(&self) -> Option<char> { self.rest().chars().next() }
    fn err(&self, msg: &str) -> Str {
        let line = self.src.as_bytes()[..self.i.min(self.src.len())].iter().filter(|&&c| c == b'\n').count() + 1;
        s(format!("TOML error at line {}: {}", line, msg))
    }
    fn sp(&mut self) { while matches!(self.peek(), Some(' ') | Some('\t')) { self.bump(); } }
    fn comment_eol(&mut self) -> Result<(), Str> {
        self.sp();
        if self.peek() == Some('#') { while let Some(c) = self.peek() { if c == '\n' { break; } self.i += c.len_utf8(); } }
        match self.peek() {
            None => Ok(()),
            Some('\n') => { self.bump(); Ok(()) }
            Some('\r') if self.rest().starts_with("\r\n") => { self.i += 2; Ok(()) }
            _ => Err(self.err("expected the end of the line")),
        }
    }
    fn ws_all(&mut self) {
        loop {
            match self.peek() {
                Some(' ') | Some('\t') | Some('\n') | Some('\r') => self.bump(),
                Some('#') => while let Some(c) = self.peek() { if c == '\n' { break; } self.i += c.len_utf8(); },
                _ => break,
            }
        }
    }
    fn key_part(&mut self) -> Result<String, Str> {
        self.sp();
        match self.peek() {
            Some('"') => self.basic_string(),
            Some('\'') => self.literal_string(),
            _ => {
                let st = self.i;
                while self.peek().map_or(false, |c| c.is_ascii_alphanumeric() || c == '_' || c == '-') { self.bump(); }
                if st == self.i { return Err(self.err("expected a key")); }
                Ok(self.src[st..self.i].to_string())
            }
        }
    }
    fn key(&mut self) -> Result<Vec<String>, Str> {
        let mut k = vec![self.key_part()?];
        loop { self.sp(); if self.peek() == Some('.') { self.bump(); k.push(self.key_part()?); } else { return Ok(k); } }
    }
    fn basic_string(&mut self) -> Result<String, Str> {
        let multi = self.rest().starts_with("\"\"\"");
        self.i += if multi { 3 } else { 1 };
        if multi && self.rest().starts_with('\n') { self.bump(); }
        let mut out = String::new();
        loop {
            if multi && self.rest().starts_with("\"\"\"") { self.i += 3; while self.peek() == Some('"') { out.push('"'); self.bump(); } return Ok(out); }
            let c = self.peek().ok_or_else(|| self.err("unterminated string"))?;
            self.i += c.len_utf8();
            match c {
                '"' if !multi => return Ok(out),
                '\n' if !multi => return Err(self.err("newline in a string")),
                '\\' => {
                    let e = self.peek().ok_or_else(|| self.err("unterminated string"))?;
                    self.i += e.len_utf8();
                    match e {
                        'n' => out.push('\n'), 't' => out.push('\t'), 'r' => out.push('\r'), '"' => out.push('"'),
                        '\\' => out.push('\\'), 'b' => out.push('\u{8}'), 'f' => out.push('\u{c}'), 'e' => out.push('\u{1b}'),
                        'u' | 'U' => {
                            let n = if e == 'u' { 4 } else { 8 };
                            let h = self.src.get(self.i..self.i + n).ok_or_else(|| self.err("bad unicode escape"))?;
                            let cp = u32::from_str_radix(h, 16).map_err(|_| self.err("bad unicode escape"))?;
                            out.push(char::from_u32(cp).ok_or_else(|| self.err("bad unicode escape"))?);
                            self.i += n;
                        }
                        '\n' | ' ' | '\t' | '\r' if multi => { while matches!(self.peek(), Some(' ') | Some('\t') | Some('\n') | Some('\r')) { self.bump(); } }
                        _ => return Err(self.err("bad escape")),
                    }
                }
                c => out.push(c),
            }
        }
    }
    fn literal_string(&mut self) -> Result<String, Str> {
        let multi = self.rest().starts_with("'''");
        self.i += if multi { 3 } else { 1 };
        if multi && self.rest().starts_with('\n') { self.bump(); }
        let end = if multi { "'''" } else { "'" };
        let k = self.rest().find(end).ok_or_else(|| self.err("unterminated string"))?;
        let t = self.rest()[..k].to_string();
        if !multi && t.contains('\n') { return Err(self.err("newline in a string")); }
        self.i += k + end.len();
        Ok(t)
    }
    fn value(&mut self) -> Result<NJson, Str> {
        // arrays and inline tables nest; a limit keeps hostile input from overflowing the stack
        if self.depth > 512 { return Err(self.err("nested too deeply")); }
        self.depth += 1;
        let v = self.value_inner();
        self.depth -= 1;
        v
    }
    fn value_inner(&mut self) -> Result<NJson, Str> {
        self.sp();
        match self.peek() {
            Some('"') => Ok(NJson::ofStr(s(self.basic_string()?))),
            Some('\'') => Ok(NJson::ofStr(s(self.literal_string()?))),
            Some('[') => {
                self.bump();
                let mut a = vec![];
                loop {
                    self.ws_all();
                    if self.peek() == Some(']') { self.bump(); return Ok(j(J::Arr(a))); }
                    a.push(self.value()?);
                    self.ws_all();
                    match self.peek() {
                        Some(',') => self.bump(),
                        Some(']') => { self.bump(); return Ok(j(J::Arr(a))); }
                        _ => return Err(self.err("expected ',' or ']' in an array")),
                    }
                }
            }
            Some('{') => {
                self.bump();
                let mut t = NJson::obj();
                self.sp();
                if self.peek() == Some('}') { self.bump(); return Ok(t); }
                loop {
                    let k = self.key()?;
                    self.sp();
                    if self.peek() != Some('=') { return Err(self.err("expected '='")); }
                    self.bump();
                    let v = self.value()?;
                    t = insert(&t, &k, v).map_err(|m| self.err(&m))?;
                    self.sp();
                    match self.peek() {
                        Some(',') => self.bump(),
                        Some('}') => { self.bump(); return Ok(t); }
                        _ => return Err(self.err("expected ',' or '}' in an inline table")),
                    }
                }
            }
            _ => {
                let st = self.i;
                while self.peek().map_or(false, |c| !matches!(c, ',' | ']' | '}' | '#' | '\n' | '\r')) { self.bump(); }
                let raw = self.src[st..self.i].trim_end();
                self.i = st + raw.len();
                scalar(raw).ok_or_else(|| self.err(&format!("bad value '{}'", raw)))
            }
        }
    }
}

fn scalar(raw: &str) -> Option<NJson> {
    match raw {
        "true" => return Some(NJson::ofBool(true)),
        "false" => return Some(NJson::ofBool(false)),
        "inf" | "+inf" => return Some(NJson::ofFloat(f64::INFINITY)),
        "-inf" => return Some(NJson::ofFloat(f64::NEG_INFINITY)),
        "nan" | "+nan" | "-nan" => return Some(NJson::ofFloat(f64::NAN)),
        _ => {}
    }
    let t = raw.replace('_', "");
    for (p, radix) in [("0x", 16), ("0o", 8), ("0b", 2)] {
        if let Some(h) = t.strip_prefix(p) { return i64::from_str_radix(h, radix).ok().map(NJson::ofInt); }
    }
    if let Ok(i) = t.parse::<i64>() { return Some(NJson::ofInt(i)); }
    let b = raw.as_bytes();
    if b.len() >= 8 && (b.get(4) == Some(&b'-') || b.get(2) == Some(&b':')) {
        return Some(NJson::ofStr(s(raw)));   // dates and times stay text (ISO 8601)
    }
    if t.chars().all(|c| c.is_ascii_digit() || "+-.eE".contains(c)) { return t.parse::<f64>().ok().map(NJson::ofFloat); }
    None
}

/// Set key path k (relative to t) to v; fails on a duplicate key.
fn insert(t: &NJson, k: &[String], v: NJson) -> Result<NJson, String> {
    if k.len() == 1 {
        if t.getKey(s(k[0].as_str())).is_some() { return Err(format!("key '{}' is defined twice", k[0])); }
        return Ok(t.set(s(k[0].as_str()), v));
    }
    let child = match t.getKey(s(k[0].as_str())) {
        Some(c) if c.isObject() => c,
        Some(_) => return Err(format!("'{}' is not a table", k[0])),
        None => NJson::obj(),
    };
    Ok(t.set(s(k[0].as_str()), insert(&child, &k[1..], v)?))
}

/// Apply f to the table at path, creating tables (and stepping into the last element of arrays of tables).
fn at_path(t: &NJson, path: &[String], f: &mut dyn FnMut(&NJson) -> Result<NJson, String>) -> Result<NJson, String> {
    if path.is_empty() { return f(t); }
    let key = s(path[0].as_str());
    let child = t.getKey(key.clone());
    let updated = match child {
        Some(c) if c.isArray() => {
            let mut items = c.items();
            let last = items.pop().ok_or_else(|| format!("'{}' is an empty array", path[0]))?;
            items.push(at_path(&last, &path[1..], f)?);
            j(J::Arr(items))
        }
        Some(c) if c.isObject() => at_path(&c, &path[1..], f)?,
        Some(_) => return Err(format!("'{}' is not a table", path[0])),
        None => at_path(&NJson::obj(), &path[1..], f)?,
    };
    Ok(t.set(key, updated))
}

impl NToml {
    pub fn parse(text: Str) -> Result<NJson, Str> {
        let mut p = T { src: text.as_str(), i: 0, depth: 0 };
        let mut root = NJson::obj();
        let mut table: Vec<String> = vec![];
        let mut seen_tables: Vec<Vec<String>> = vec![];
        loop {
            p.ws_all();
            match p.peek() {
                None => return Ok(root),
                Some('[') => {
                    let array = p.rest().starts_with("[[");
                    p.i += if array { 2 } else { 1 };
                    let k = p.key()?;
                    p.sp();
                    let close = if array { "]]" } else { "]" };
                    if !p.rest().starts_with(close) { return Err(p.err(&format!("expected '{}'", close))); }
                    p.i += close.len();
                    p.comment_eol()?;
                    if array {
                        let (parent, last) = k.split_at(k.len() - 1);
                        let name = last[0].clone();
                        root = at_path(&root, parent, &mut |t: &NJson| {
                            let arr = t.getKey(s(name.as_str())).unwrap_or_else(NJson::array);
                            if !arr.isArray() { return Err(format!("'{}' is not an array of tables", name)); }
                            Ok(t.set(s(name.as_str()), arr.add(NJson::obj())))
                        }).map_err(|m| p.err(&m))?;
                    } else {
                        if seen_tables.contains(&k) { return Err(p.err(&format!("table [{}] is defined twice", k.join(".")))); }
                        seen_tables.push(k.clone());
                        root = at_path(&root, &k, &mut |t: &NJson| Ok(t.clone())).map_err(|m| p.err(&m))?;
                    }
                    table = k;
                }
                Some(_) => {
                    let k = p.key()?;
                    p.sp();
                    if p.peek() != Some('=') { return Err(p.err("expected '=' after the key")); }
                    p.i += 1;
                    let v = p.value()?;
                    p.comment_eol()?;
                    root = at_path(&root, &table, &mut |t: &NJson| insert(t, &k, v.clone())).map_err(|m| p.err(&m))?;
                }
            }
        }
    }
}
