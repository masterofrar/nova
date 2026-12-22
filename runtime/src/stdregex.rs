//! std.regex: Nova's own backtracking regular-expression engine.
//! Supports literals, `.`, classes `[a-z]` `[^...]`, escapes `\d \w \s \D \W \S \b \B`, anchors `^ $`,
//! groups `( )`, `(?: )`, named groups `(?<name> )`, alternation `|`, quantifiers `* + ? {n} {n,} {n,m}`
//! and their lazy forms, back-references `\1`, look-ahead `(?=...)` `(?!...)`, look-behind `(?<=...)`
//! `(?<!...)` (any length), and the inline flags `(?i)`, `(?m)`, `(?s)`.
use crate::{Show, Str};
use std::cell::{Cell, RefCell};
use std::sync::Arc;

#[derive(Clone, Debug)]
enum Item { Ch(char), Range(char, char), Digit(bool), Word(bool), Space(bool) }

#[derive(Clone, Debug)]
enum Node {
    Ch(char),
    Any,
    Class(Vec<Item>, bool),
    Start,
    End,
    WordB(bool),
    Group(Vec<Vec<Node>>, Option<usize>),
    Repeat(Box<Node>, usize, usize, bool),
    Backref(usize),
    /// look-around: (branches, ahead, negative)
    Look(Vec<Vec<Node>>, bool, bool),
}

/// The shortest and longest text a node can match (None: unbounded or unknown).
fn width(n: &Node) -> (usize, Option<usize>) {
    match n {
        Node::Ch(_) | Node::Any | Node::Class(..) => (1, Some(1)),
        Node::Start | Node::End | Node::WordB(_) | Node::Look(..) => (0, Some(0)),
        Node::Backref(_) => (0, None),
        Node::Group(bs, _) => {
            let ws: Vec<(usize, Option<usize>)> = bs.iter().map(|b| seq_width(b)).collect();
            let min = ws.iter().map(|w| w.0).min().unwrap_or(0);
            let max = ws.iter().try_fold(0usize, |m, w| w.1.map(|x| m.max(x)));
            (min, max)
        }
        Node::Repeat(inner, lo, hi, _) => {
            let (a, b) = width(inner);
            (a.saturating_mul(*lo), b.and_then(|b| if *hi == usize::MAX { if b == 0 { Some(0) } else { None } } else { b.checked_mul(*hi) }))
        }
    }
}
fn seq_width(seq: &[Node]) -> (usize, Option<usize>) {
    seq.iter().fold((0usize, Some(0usize)), |(a, b), n| { let (x, y) = width(n); (a + x, b.and_then(|b| y.map(|y| b + y))) })
}

struct Parser<'a> { c: Vec<char>, i: usize, ngroups: usize, names: Vec<(String, usize)>, src: &'a str, flags: Flags }
#[derive(Clone, Copy, Default)]
struct Flags { icase: bool, multiline: bool, dotall: bool }

impl<'a> Parser<'a> {
    fn err(&self, m: &str) -> Str { Str::from(format!("bad regex '{}' at position {}: {}", self.src, self.i, m)) }
    fn peek(&self) -> Option<char> { self.c.get(self.i).copied() }
    fn eat(&mut self, ch: char) -> bool { if self.peek() == Some(ch) { self.i += 1; true } else { false } }
    fn alt(&mut self) -> Result<Vec<Vec<Node>>, Str> {
        let mut branches = vec![self.seq()?];
        while self.eat('|') { branches.push(self.seq()?); }
        Ok(branches)
    }
    fn seq(&mut self) -> Result<Vec<Node>, Str> {
        let mut out = vec![];
        while let Some(c) = self.peek() {
            if c == '|' || c == ')' { break; }
            let atom = match self.atom()? { Some(a) => a, None => continue };
            let atom = self.quant(atom)?;
            out.push(atom);
        }
        Ok(out)
    }
    fn number(&mut self) -> Option<usize> {
        let st = self.i;
        while self.peek().map_or(false, |c| c.is_ascii_digit()) { self.i += 1; }
        if st == self.i { None } else { self.c[st..self.i].iter().collect::<String>().parse().ok() }
    }
    fn quant(&mut self, atom: Node) -> Result<Node, Str> {
        let (min, max) = match self.peek() {
            Some('*') => { self.i += 1; (0, usize::MAX) }
            Some('+') => { self.i += 1; (1, usize::MAX) }
            Some('?') => { self.i += 1; (0, 1) }
            Some('{') => {
                let save = self.i;
                self.i += 1;
                match self.number() {
                    None => { self.i = save; return Ok(atom); }
                    Some(n) => {
                        let m = if self.eat(',') { self.number().unwrap_or(usize::MAX) } else { n };
                        if !self.eat('}') { self.i = save; return Ok(atom); }
                        if m < n { return Err(self.err("{n,m} with m < n")); }
                        (n, m)
                    }
                }
            }
            _ => return Ok(atom),
        };
        if matches!(atom, Node::Start | Node::End | Node::WordB(_) | Node::Look(..)) { return Err(self.err("nothing to repeat")); }
        let greedy = !self.eat('?');
        let n = Node::Repeat(Box::new(atom), min, max, greedy);
        if matches!(self.peek(), Some('*') | Some('+') | Some('?')) { return Err(self.err("double quantifier")); }
        Ok(n)
    }
    fn escape_item(&mut self, c: char) -> Result<Item, Str> {
        Ok(match c {
            'd' => Item::Digit(true), 'D' => Item::Digit(false),
            'w' => Item::Word(true), 'W' => Item::Word(false),
            's' => Item::Space(true), 'S' => Item::Space(false),
            'n' => Item::Ch('\n'), 't' => Item::Ch('\t'), 'r' => Item::Ch('\r'), '0' => Item::Ch('\0'),
            'u' => {
                let h: String = self.c.get(self.i..self.i + 4).ok_or_else(|| self.err("bad \\u"))?.iter().collect();
                self.i += 4;
                Item::Ch(char::from_u32(u32::from_str_radix(&h, 16).map_err(|_| self.err("bad \\u"))?).unwrap_or('\u{FFFD}'))
            }
            c if c.is_ascii_alphanumeric() => return Err(self.err(&format!("unknown escape \\{}", c))),
            c => Item::Ch(c),
        })
    }
    fn atom(&mut self) -> Result<Option<Node>, Str> {
        let c = self.peek().unwrap();
        self.i += 1;
        Ok(Some(match c {
            '.' => Node::Any,
            '^' => Node::Start,
            '$' => Node::End,
            '*' | '+' | '?' => return Err(self.err("nothing to repeat")),
            '(' => {
                // groups nest by recursion: a limit keeps a hostile pattern from overflowing the stack
                if self.c[..self.i].iter().filter(|&&ch| ch == '(').count() > 1000 + self.c[..self.i].iter().filter(|&&ch| ch == ')').count() {
                    return Err(self.err("groups nest too deeply (over 1000 levels)"));
                }
                let mut idx = None;
                if self.eat('?') {
                    let look = match (self.peek(), self.c.get(self.i + 1).copied()) {
                        (Some('='), _) => Some((true, false, 1)),
                        (Some('!'), _) => Some((true, true, 1)),
                        (Some('<'), Some('=')) => Some((false, false, 2)),
                        (Some('<'), Some('!')) => Some((false, true, 2)),
                        _ => None,
                    };
                    if let Some((ahead, negative, skip)) = look {
                        self.i += skip;
                        let inner = self.alt()?;
                        if !self.eat(')') { return Err(self.err("missing ')'")); }
                        return Ok(Some(Node::Look(inner, ahead, negative)));
                    }
                    if self.eat(':') {
                    } else if self.peek() == Some('<') || self.peek() == Some('P') {
                        if self.peek() == Some('P') { self.i += 1; }
                        self.i += 1;
                        let st = self.i;
                        while self.peek().map_or(false, |c| c.is_alphanumeric() || c == '_') { self.i += 1; }
                        let name: String = self.c[st..self.i].iter().collect();
                        if name.is_empty() || !self.eat('>') { return Err(self.err("bad group name")); }
                        self.ngroups += 1;
                        self.names.push((name, self.ngroups));
                        idx = Some(self.ngroups);
                    } else {
                        // inline flags (?i) (?m) (?s) (?im)
                        let mut f = self.flags;
                        while let Some(c) = self.peek() {
                            match c { 'i' => f.icase = true, 'm' => f.multiline = true, 's' => f.dotall = true, _ => break }
                            self.i += 1;
                        }
                        if !self.eat(')') { return Err(self.err("unknown group kind")); }
                        self.flags = f;
                        return Ok(None);
                    }
                } else {
                    self.ngroups += 1;
                    idx = Some(self.ngroups);
                }
                let inner = self.alt()?;
                if !self.eat(')') { return Err(self.err("missing ')'")); }
                Node::Group(inner, idx)
            }
            ')' => return Err(self.err("unmatched ')'")),
            '[' => {
                let neg = self.eat('^');
                let mut items = vec![];
                let mut first = true;
                loop {
                    let c = self.peek().ok_or_else(|| self.err("missing ']'"))?;
                    self.i += 1;
                    if c == ']' && !first { break; }
                    first = false;
                    let it = if c == '\\' { let e = self.peek().ok_or_else(|| self.err("trailing \\"))?; self.i += 1; self.escape_item(e)? } else { Item::Ch(c) };
                    if let Item::Ch(lo) = it {
                        if self.peek() == Some('-') && self.c.get(self.i + 1).map_or(false, |&n| n != ']') {
                            self.i += 1;
                            let mut hi = self.peek().unwrap();
                            self.i += 1;
                            if hi == '\\' { if let Item::Ch(h) = self.escape_item(self.peek().unwrap_or('\\'))? { self.i += 1; hi = h; } }
                            if hi < lo { return Err(self.err("range out of order")); }
                            items.push(Item::Range(lo, hi));
                            continue;
                        }
                    }
                    items.push(it);
                }
                Node::Class(items, neg)
            }
            '\\' => {
                let e = self.peek().ok_or_else(|| self.err("trailing \\"))?;
                self.i += 1;
                match e {
                    'b' => Node::WordB(true),
                    'B' => Node::WordB(false),
                    '1'..='9' => { self.i -= 1; Node::Backref(self.number().unwrap()) }
                    _ => match self.escape_item(e)? { Item::Ch(c) => Node::Ch(c), it => Node::Class(vec![it], false) },
                }
            }
            c => Node::Ch(c),
        }))
    }
}

fn is_word(c: char) -> bool { c.is_alphanumeric() || c == '_' }
fn fold(c: char, icase: bool) -> char { if icase { c.to_lowercase().next().unwrap_or(c) } else { c } }

fn item_hit(it: &Item, c: char, icase: bool) -> bool {
    match it {
        Item::Ch(x) => fold(*x, icase) == fold(c, icase),
        Item::Range(a, b) => (*a <= c && c <= *b) || (icase && {
            let l = fold(c, true);
            let u = c.to_uppercase().next().unwrap_or(c);
            (*a <= l && l <= *b) || (*a <= u && u <= *b)
        }),
        Item::Digit(p) => c.is_ascii_digit() == *p,
        Item::Word(p) => is_word(c) == *p,
        Item::Space(p) => c.is_whitespace() == *p,
    }
}

struct Program { root: Vec<Vec<Node>>, ngroups: usize, names: Vec<(String, usize)>, flags: Flags, anchored: bool, required: Vec<char> }

struct M<'p> { p: &'p Program, t: &'p [char], caps: RefCell<Vec<Option<(usize, usize)>>>, steps: Cell<u64>, deep: Cell<bool> }

impl<'p> M<'p> {
    fn single(&self, n: &Node, pos: usize) -> Option<bool> {
        // Some(hit) for one-character nodes, None otherwise
        let f = self.p.flags;
        let c = self.t.get(pos).copied();
        Some(match n {
            Node::Ch(x) => c.map_or(false, |c| fold(c, f.icase) == fold(*x, f.icase)),
            Node::Any => c.map_or(false, |c| f.dotall || c != '\n'),
            Node::Class(items, neg) => c.map_or(false, |c| items.iter().any(|it| item_hit(it, c, f.icase)) != *neg),
            _ => return None,
        })
    }
    fn tick(&self) {
        let s = self.steps.get() + 1;
        self.steps.set(s);
        if s > 50_000_000 { panic!("regex is taking too long on this input (catastrophic backtracking)"); }
    }
    /// False once matching has used the stack it may use: then everything unwinds quickly
    /// and the match is tried again on a thread with a bigger stack.
    fn room(&self) -> bool {
        if self.deep.get() { return false; }
        let (base, allowed) = STACK.with(|c| c.get());
        if allowed != 0 && base.saturating_sub(stack_here()) > allowed { self.deep.set(true); return false; }
        true
    }
    fn seq(&self, seq: &[Node], pos: usize, k: &mut dyn FnMut(usize) -> bool) -> bool {
        self.tick();
        if !self.room() { return false; }
        let Some(n) = seq.first() else { return k(pos) };
        let rest = &seq[1..];
        if let Some(hit) = self.single(n, pos) { return hit && self.seq(rest, pos + 1, k); }
        let f = self.p.flags;
        match n {
            Node::Start => (pos == 0 || (f.multiline && self.t[pos - 1] == '\n')) && self.seq(rest, pos, k),
            Node::End => (pos == self.t.len() || (f.multiline && self.t[pos] == '\n')) && self.seq(rest, pos, k),
            Node::WordB(want) => {
                let a = pos > 0 && is_word(self.t[pos - 1]);
                let b = pos < self.t.len() && is_word(self.t[pos]);
                ((a != b) == *want) && self.seq(rest, pos, k)
            }
            Node::Backref(i) => {
                let cap = self.caps.borrow().get(*i).copied().flatten();
                match cap {
                    None => self.seq(rest, pos, k),
                    Some((s, e)) => {
                        let len = e - s;
                        if pos + len > self.t.len() { return false; }
                        let ok = (0..len).all(|d| fold(self.t[s + d], f.icase) == fold(self.t[pos + d], f.icase));
                        ok && self.seq(rest, pos + len, k)
                    }
                }
            }
            Node::Look(branches, ahead, negative) => {
                let saved = self.caps.borrow().clone();
                let hit = if *ahead {
                    branches.iter().any(|b| self.seq(b, pos, &mut |_| true))
                } else {
                    // look-behind: some start s <= pos where the branch ends exactly at pos
                    branches.iter().any(|b| {
                        let (lo, hi) = seq_width(b);
                        if lo > pos { return false; }
                        let earliest = hi.map_or(0, |h| pos.saturating_sub(h));
                        (earliest..=pos - lo).rev().any(|st| self.seq(b, st, &mut |e| e == pos))
                    })
                };
                if *negative {
                    *self.caps.borrow_mut() = saved;
                    !hit && self.seq(rest, pos, k)
                } else if !hit {
                    *self.caps.borrow_mut() = saved;
                    false
                } else {
                    let ok = self.seq(rest, pos, k);
                    if !ok { *self.caps.borrow_mut() = saved; }
                    ok
                }
            }
            Node::Group(branches, idx) => {
                for b in branches {
                    let hit = self.seq(b, pos, &mut |end| {
                        let old = idx.map(|i| self.caps.borrow()[i]);
                        if let Some(i) = idx { self.caps.borrow_mut()[*i] = Some((pos, end)); }
                        if self.seq(rest, end, k) { return true; }
                        if let Some(i) = idx { self.caps.borrow_mut()[*i] = old.unwrap(); }
                        false
                    });
                    if hit { return true; }
                }
                false
            }
            Node::Repeat(inner, min, max, greedy) => {
                if self.single(inner, pos).is_some() {
                    // fast path: count matching characters without recursion
                    let mut n = 0;
                    while n < *max && self.single(inner, pos + n) == Some(true) { n += 1; }
                    if n < *min { return false; }
                    if *greedy {
                        let mut c = n;
                        loop { if self.seq(rest, pos + c, k) { return true; } if c == *min { return false; } c -= 1; }
                    } else {
                        (*min..=n).any(|c| self.seq(rest, pos + c, k))
                    }
                } else {
                    self.rep(inner, *min, *max, *greedy, 0, pos, rest, k)
                }
            }
            _ => unreachable!(),
        }
    }
    #[allow(clippy::too_many_arguments)]
    fn rep(&self, inner: &Node, min: usize, max: usize, greedy: bool, count: usize, pos: usize, rest: &[Node], k: &mut dyn FnMut(usize) -> bool) -> bool {
        let one = std::slice::from_ref(inner);
        if count < min {
            return self.seq(one, pos, &mut |p| self.rep(inner, min, max, greedy, count + 1, p, rest, k));
        }
        let mut more = |k: &mut dyn FnMut(usize) -> bool| count < max
            && self.seq(one, pos, &mut |p| p != pos && self.rep(inner, min, max, greedy, count + 1, p, rest, k));
        if greedy { more(k) || self.seq(rest, pos, k) } else { self.seq(rest, pos, k) || more(k) }
    }
}

thread_local! {
    /// (stack address where matching started, bytes it may use); 0 = no guard
    static STACK: Cell<(usize, usize)> = const { Cell::new((0, 0)) };
}

#[inline(never)]
fn stack_here() -> usize { let x = 0u8; std::hint::black_box(&x) as *const u8 as usize }

fn with_stack_guard<T>(allowed: usize, f: impl FnOnce() -> T) -> T {
    let old = STACK.with(|c| c.replace((stack_here(), allowed)));
    struct Restore((usize, usize));
    impl Drop for Restore { fn drop(&mut self) { STACK.with(|c| c.set(self.0)); } }
    let _r = Restore(old);
    f()
}

/// Characters every match must contain (so a text without one of them can't match, and the
/// search can stop at once instead of trying every start position).
fn required_chars(seq: &[Node], out: &mut Vec<char>) {
    for n in seq {
        match n {
            Node::Ch(c) => out.push(*c),
            Node::Group(branches, _) if branches.len() == 1 => required_chars(&branches[0], out),
            Node::Repeat(inner, lo, _, _) if *lo >= 1 => required_chars(std::slice::from_ref(&**inner), out),
            _ => {}
        }
    }
}

/// A compiled regular expression.
#[derive(Clone)]
pub struct NRegex(Arc<Program>, Str);
impl PartialEq for NRegex { fn eq(&self, o: &Self) -> bool { self.1 == o.1 } }
impl Show for NRegex { fn show(&self) -> String { format!("Regex({:?})", self.1.as_str()) } }

/// One match: the matched text, where it is, and its groups.
#[derive(Clone, PartialEq)]
pub struct NRegexMatch { text: Arc<Vec<char>>, caps: Vec<Option<(usize, usize)>>, names: Arc<Vec<(String, usize)>> }
impl Show for NRegexMatch { fn show(&self) -> String { format!("RegexMatch({:?} at {})", self.value().as_str(), self.start()) } }

impl NRegexMatch {
    fn sub(&self, r: Option<(usize, usize)>) -> Option<Str> { r.map(|(s, e)| Str::from(self.text[s..e].iter().collect::<String>())) }
    pub fn value(&self) -> Str { self.sub(self.caps[0]).unwrap() }
    pub fn start(&self) -> i64 { self.caps[0].unwrap().0 as i64 }
    pub fn end(&self) -> i64 { self.caps[0].unwrap().1 as i64 }
    pub fn group(&self, i: i64) -> Option<Str> { if i < 0 { None } else { self.caps.get(i as usize).copied().flatten().and_then(|r| self.sub(Some(r))) } }
    pub fn named(&self, name: Str) -> Option<Str> {
        let i = self.names.iter().find(|(n, _)| n == name.as_str())?.1;
        self.group(i as i64)
    }
    pub fn groups(&self) -> Vec<Option<Str>> { (1..self.caps.len()).map(|i| self.group(i as i64)).collect() }
    pub fn groupCount(&self) -> i64 { self.caps.len() as i64 - 1 }
}

impl NRegex {
    pub fn compile(pattern: Str, ignoreCase: bool, multiline: bool) -> Result<NRegex, Str> {
        let mut p = Parser { c: pattern.as_str().chars().collect(), i: 0, ngroups: 0, names: vec![], src: pattern.as_str(),
            flags: Flags { icase: ignoreCase, multiline, dotall: false } };
        let root = p.alt()?;
        if p.i < p.c.len() { return Err(p.err("unmatched ')'")); }
        let anchored = root.iter().all(|b| matches!(b.first(), Some(Node::Start))) && !p.flags.multiline;
        let mut required = vec![];
        if !p.flags.icase && root.len() == 1 { required_chars(&root[0], &mut required); }
        required.sort_unstable();
        required.dedup();
        Ok(NRegex(Arc::new(Program { root, ngroups: p.ngroups, names: p.names, flags: p.flags, anchored, required }), pattern))
    }
    pub fn new(pattern: Str, ignoreCase: bool, multiline: bool) -> NRegex {
        match Self::compile(pattern, ignoreCase, multiline) { Ok(r) => r, Err(e) => panic!("{}", e.as_str()) }
    }
    pub fn pattern(&self) -> Str { self.1.clone() }

    /// Matching recurses about once per repetition of a group, so a long text could overflow
    /// the stack (which aborts the program). Short texts match on this thread with a guard;
    /// long ones on a thread with a stack sized for the text. Past that, a clear error.
    fn at(&self, t: &Arc<Vec<char>>, from: usize, full: bool) -> Option<NRegexMatch> {
        let rest = t.get(from..).unwrap_or(&[]);
        if self.0.required.iter().any(|c| !rest.contains(c)) { return None; }
        if let Ok(r) = with_stack_guard(256 * 1024, || self.at_inner(t, from, full)) { return r; }
        let cap: usize = if cfg!(target_pointer_width = "64") { 1 << 30 } else { 128 << 20 };
        // depth grows with the text and with the pattern's length (one step per item)
        let size = (t.len() + self.1.as_str().len()).saturating_mul(8192).clamp(16 << 20, cap);
        let r = std::thread::scope(|sc| {
            let h = std::thread::Builder::new().name("regex".into()).stack_size(size)
                .spawn_scoped(sc, || with_stack_guard(size - (2 << 20), || self.at_inner(t, from, full)))
                .expect("can't start a thread for the regex");
            match h.join() { Ok(r) => r, Err(e) => std::panic::resume_unwind(e) }
        });
        match r {
            Ok(m) => m,
            Err(()) => panic!("regex: the text is too long for this pattern's repeated group (matching nests too deeply)"),
        }
    }

    /// Err(()) when matching ran out of stack (see `at`).
    fn at_inner(&self, t: &Arc<Vec<char>>, from: usize, full: bool) -> Result<Option<NRegexMatch>, ()> {
        let prog = &*self.0;
        let last = if prog.anchored { from.min(0).max(from) } else { t.len() };
        let mut start = from;
        loop {
            if prog.anchored && start > 0 { return Ok(None); }
            let m = M { p: prog, t, caps: RefCell::new(vec![None; prog.ngroups + 1]), steps: Cell::new(0), deep: Cell::new(false) };
            let mut end = None;
            let root = Node::Group(prog.root.clone(), None);
            let ok = m.seq(std::slice::from_ref(&root), start, &mut |e| { if full && e != t.len() { return false; } end = Some(e); true });
            if m.deep.get() { return Err(()); }
            if ok {
                let mut caps = m.caps.into_inner();
                caps[0] = Some((start, end.unwrap()));
                return Ok(Some(NRegexMatch { text: t.clone(), caps, names: Arc::new(prog.names.clone()) }));
            }
            if full || start >= last { return Ok(None); }
            start += 1;
        }
    }
    fn chars(text: &Str) -> Arc<Vec<char>> { Arc::new(text.as_str().chars().collect()) }

    pub fn matches(&self, text: Str) -> bool { self.at(&Self::chars(&text), 0, true).is_some() }
    pub fn containsMatchIn(&self, text: Str) -> bool { self.find(text).is_some() }
    pub fn find(&self, text: Str) -> Option<NRegexMatch> { self.at(&Self::chars(&text), 0, false) }
    pub fn matchEntire(&self, text: Str) -> Option<NRegexMatch> { self.at(&Self::chars(&text), 0, true) }
    pub fn findAll(&self, text: Str) -> Vec<NRegexMatch> {
        let t = Self::chars(&text);
        let mut out = vec![];
        let mut pos = 0;
        while pos <= t.len() {
            match self.at(&t, pos, false) {
                None => break,
                Some(m) => {
                    let (s, e) = m.caps[0].unwrap();
                    pos = if e == s { e + 1 } else { e };
                    out.push(m);
                }
            }
        }
        out
    }
    fn expand(&self, m: &NRegexMatch, repl: &str) -> String {
        let r: Vec<char> = repl.chars().collect();
        let mut out = String::new();
        let mut i = 0;
        while i < r.len() {
            if r[i] == '$' && i + 1 < r.len() {
                if r[i + 1] == '$' { out.push('$'); i += 2; continue; }
                if r[i + 1] == '{' {
                    if let Some(end) = r[i..].iter().position(|&c| c == '}') {
                        let name: String = r[i + 2..i + end].iter().collect();
                        let v = name.parse::<i64>().ok().and_then(|n| m.group(n)).or_else(|| m.named(Str::from(name.as_str())));
                        out += v.as_ref().map_or("", |s| s.as_str());
                        i += end + 1;
                        continue;
                    }
                }
                if r[i + 1].is_ascii_digit() {
                    let d = r[i + 1].to_digit(10).unwrap() as i64;
                    out += m.group(d).as_ref().map_or("", |s| s.as_str());
                    i += 2;
                    continue;
                }
            }
            out.push(r[i]);
            i += 1;
        }
        out
    }
    fn replace_n(&self, text: Str, repl: &dyn Fn(&NRegexMatch) -> String, limit: usize) -> Str {
        let t = Self::chars(&text);
        let mut out = String::new();
        let mut last = 0;
        for m in self.findAll(text.clone()).into_iter().take(limit) {
            let (s, e) = m.caps[0].unwrap();
            out.extend(t[last..s].iter());
            out += &repl(&m);
            last = e;
        }
        out.extend(t[last..].iter());
        Str::from(out)
    }
    pub fn replace(&self, text: Str, replacement: Str) -> Str { self.replace_n(text, &|m| self.expand(m, replacement.as_str()), usize::MAX) }
    pub fn replaceFirst(&self, text: Str, replacement: Str) -> Str { self.replace_n(text, &|m| self.expand(m, replacement.as_str()), 1) }
    pub fn replaceWith(&self, text: Str, f: crate::NFn<dyn Fn(NRegexMatch) -> Str + Send + Sync>) -> Str {
        self.replace_n(text, &|m| f(m.clone()).as_str().to_string(), usize::MAX)
    }
    pub fn split(&self, text: Str) -> Vec<Str> {
        let t = Self::chars(&text);
        let mut out = vec![];
        let mut last = 0;
        for m in self.findAll(text.clone()) {
            let (s, e) = m.caps[0].unwrap();
            if e == s && (s == 0 || s == t.len()) { continue; }
            out.push(Str::from(t[last..s].iter().collect::<String>()));
            last = e;
        }
        out.push(Str::from(t[last..].iter().collect::<String>()));
        out
    }
    pub fn escape(text: Str) -> Str {
        let mut o = String::new();
        for c in text.as_str().chars() { if "\\.^$|?*+()[]{}".contains(c) { o.push('\\'); } o.push(c); }
        Str::from(o)
    }
}
