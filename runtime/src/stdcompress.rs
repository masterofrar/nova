//! std.compress: DEFLATE (RFC 1951), zlib (RFC 1950), gzip (RFC 1952) and zip archives.
//! The compressor uses LZ77 with hash chains, lazy matching and dynamic Huffman codes.
use crate::Str;

fn s(x: impl Into<String>) -> Str { Str::from(x.into()) }
type R<T> = Result<T, String>;

// ---------------------------------------------------------------- checksums

fn crc_table() -> &'static [u32; 256] {
    static T: std::sync::OnceLock<[u32; 256]> = std::sync::OnceLock::new();
    T.get_or_init(|| {
        let mut t = [0u32; 256];
        for (i, e) in t.iter_mut().enumerate() {
            let mut c = i as u32;
            for _ in 0..8 { c = if c & 1 != 0 { (c >> 1) ^ 0xEDB88320 } else { c >> 1 }; }
            *e = c;
        }
        t
    })
}

pub fn crc32_update(mut c: u32, data: &[u8]) -> u32 {
    let t = crc_table();
    c = !c;
    for &b in data { c = t[((c ^ b as u32) & 0xff) as usize] ^ (c >> 8); }
    !c
}

pub fn crc32(data: &[u8]) -> u32 { crc32_update(0, data) }

pub fn adler32(data: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for chunk in data.chunks(5552) {
        for &x in chunk { a += x as u32; b += a; }
        a %= 65521;
        b %= 65521;
    }
    (b << 16) | a
}

// ---------------------------------------------------------------- shared tables

const LEN_BASE: [u16; 29] = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
const LEN_EXTRA: [u8; 29] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
const DIST_BASE: [u16; 30] = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577];
const DIST_EXTRA: [u8; 30] = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];
const CL_ORDER: [usize; 19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];

// ---------------------------------------------------------------- inflate

struct BitIn<'a> { data: &'a [u8], pos: usize, bit: u32, nbits: u32 }

impl<'a> BitIn<'a> {
    fn need(&mut self, n: u32) -> R<()> {
        while self.nbits < n {
            let b = *self.data.get(self.pos).ok_or("the compressed data ends too early")?;
            self.pos += 1;
            self.bit |= (b as u32) << self.nbits;
            self.nbits += 8;
        }
        Ok(())
    }
    fn bits(&mut self, n: u32) -> R<u32> {
        if n == 0 { return Ok(0); }
        self.need(n)?;
        let v = self.bit & ((1u32 << n) - 1);
        self.bit >>= n;
        self.nbits -= n;
        Ok(v)
    }
    fn align(&mut self) { self.bit = 0; self.nbits = 0; }
}

/// A canonical Huffman decoder (counts per length + symbols in code order).
struct Huff { count: [u16; 16], symbol: Vec<u16> }

impl Huff {
    fn new(lengths: &[u8]) -> R<Huff> {
        let mut count = [0u16; 16];
        for &l in lengths { count[l as usize] += 1; }
        count[0] = 0;
        let mut left: i32 = 1;
        for len in 1..16 {
            left <<= 1;
            left -= count[len] as i32;
            if left < 0 { return Err("the compressed data has an invalid Huffman table".into()); }
        }
        let mut offs = [0u16; 16];
        for len in 1..15 { offs[len + 1] = offs[len] + count[len]; }
        let mut symbol = vec![0u16; lengths.len()];
        for (sym, &l) in lengths.iter().enumerate() {
            if l != 0 { symbol[offs[l as usize] as usize] = sym as u16; offs[l as usize] += 1; }
        }
        Ok(Huff { count, symbol })
    }

    fn decode(&self, bi: &mut BitIn) -> R<u16> {
        let (mut code, mut first, mut index) = (0i32, 0i32, 0i32);
        for len in 1..16 {
            code |= bi.bits(1)? as i32;
            let count = self.count[len] as i32;
            if code - count < first { return Ok(self.symbol[(index + (code - first)) as usize]); }
            index += count;
            first += count;
            first <<= 1;
            code <<= 1;
        }
        Err("the compressed data has an invalid code".into())
    }
}

/// Decompress raw DEFLATE data. Returns the output and how many input bytes were used.
pub fn inflate(data: &[u8], limit: usize) -> R<(Vec<u8>, usize)> {
    let mut bi = BitIn { data, pos: 0, bit: 0, nbits: 0 };
    let mut out: Vec<u8> = Vec::new();
    let fixed = || -> (Huff, Huff) {
        let mut l = [0u8; 288];
        for (i, v) in l.iter_mut().enumerate() { *v = match i { 0..=143 => 8, 144..=255 => 9, 256..=279 => 7, _ => 8 }; }
        (Huff::new(&l).unwrap(), Huff::new(&[5u8; 30]).unwrap())
    };
    loop {
        let last = bi.bits(1)?;
        match bi.bits(2)? {
            0 => {
                bi.align();
                let p = bi.pos;
                if p + 4 > data.len() { return Err("the compressed data ends too early".into()); }
                let len = u16::from_le_bytes([data[p], data[p + 1]]) as usize;
                let nlen = u16::from_le_bytes([data[p + 2], data[p + 3]]) as usize;
                if len != !nlen & 0xffff { return Err("the compressed data has a damaged stored block".into()); }
                if p + 4 + len > data.len() { return Err("the compressed data ends too early".into()); }
                out.extend_from_slice(&data[p + 4..p + 4 + len]);
                bi.pos = p + 4 + len;
            }
            t @ (1 | 2) => {
                let (lit, dist) = if t == 1 { fixed() } else {
                    let hlit = bi.bits(5)? as usize + 257;
                    let hdist = bi.bits(5)? as usize + 1;
                    let hclen = bi.bits(4)? as usize + 4;
                    let mut cl = [0u8; 19];
                    for &i in CL_ORDER.iter().take(hclen) { cl[i] = bi.bits(3)? as u8; }
                    let clh = Huff::new(&cl)?;
                    let mut lens = Vec::with_capacity(hlit + hdist);
                    while lens.len() < hlit + hdist {
                        let sym = clh.decode(&mut bi)?;
                        match sym {
                            0..=15 => lens.push(sym as u8),
                            16 => {
                                let prev = *lens.last().ok_or("the compressed data repeats a length before any")?;
                                for _ in 0..3 + bi.bits(2)? { lens.push(prev); }
                            }
                            17 => { for _ in 0..3 + bi.bits(3)? { lens.push(0); } }
                            _ => { for _ in 0..11 + bi.bits(7)? { lens.push(0); } }
                        }
                    }
                    if lens.len() > hlit + hdist { return Err("the compressed data has too many code lengths".into()); }
                    (Huff::new(&lens[..hlit])?, Huff::new(&lens[hlit..])?)
                };
                loop {
                    let sym = lit.decode(&mut bi)? as usize;
                    if sym < 256 { out.push(sym as u8); }
                    else if sym == 256 { break; }
                    else {
                        let i = sym - 257;
                        if i >= 29 { return Err("the compressed data has an invalid length code".into()); }
                        let len = LEN_BASE[i] as usize + bi.bits(LEN_EXTRA[i] as u32)? as usize;
                        let d = dist.decode(&mut bi)? as usize;
                        if d >= 30 { return Err("the compressed data has an invalid distance code".into()); }
                        let dd = DIST_BASE[d] as usize + bi.bits(DIST_EXTRA[d] as u32)? as usize;
                        if dd > out.len() { return Err("the compressed data refers back before its start".into()); }
                        let start = out.len() - dd;
                        for k in 0..len { let b = out[start + k]; out.push(b); }
                    }
                    if out.len() > limit { return Err(format!("the data is bigger than the {} byte limit", limit)); }
                }
            }
            _ => return Err("the compressed data has an invalid block type".into()),
        }
        if out.len() > limit { return Err(format!("the data is bigger than the {} byte limit", limit)); }
        if last == 1 { break; }
    }
    Ok((out, bi.pos))
}

// ---------------------------------------------------------------- deflate

struct BitOut { out: Vec<u8>, bit: u64, nbits: u32 }

impl BitOut {
    fn put(&mut self, v: u32, n: u32) {
        self.bit |= (v as u64) << self.nbits;
        self.nbits += n;
        while self.nbits >= 8 { self.out.push(self.bit as u8); self.bit >>= 8; self.nbits -= 8; }
    }
    /// Huffman codes go out most significant bit first.
    fn put_code(&mut self, code: u16, len: u8) {
        let mut rev = 0u32;
        for i in 0..len { rev |= (((code >> i) & 1) as u32) << (len - 1 - i); }
        self.put(rev, len as u32);
    }
    fn flush(&mut self) { if self.nbits > 0 { self.out.push(self.bit as u8); self.bit = 0; self.nbits = 0; } }
}

/// Code lengths (at most max_len bits) for the given frequencies.
fn code_lengths(freq: &[u32], max_len: u8) -> Vec<u8> {
    let n = freq.len();
    let mut lens = vec![0u8; n];
    let used: Vec<usize> = (0..n).filter(|&i| freq[i] > 0).collect();
    if used.is_empty() { return lens; }
    if used.len() == 1 { lens[used[0]] = 1; return lens; }
    // Huffman tree with a simple priority queue
    let mut nodes: Vec<(u64, i32, i32)> = used.iter().map(|&i| (freq[i] as u64, -1, -1)).collect();
    let mut heap: std::collections::BinaryHeap<std::cmp::Reverse<(u64, usize)>> =
        (0..nodes.len()).map(|i| std::cmp::Reverse((nodes[i].0, i))).collect();
    while heap.len() > 1 {
        let std::cmp::Reverse((fa, a)) = heap.pop().unwrap();
        let std::cmp::Reverse((fb, b)) = heap.pop().unwrap();
        nodes.push((fa + fb, a as i32, b as i32));
        heap.push(std::cmp::Reverse((fa + fb, nodes.len() - 1)));
    }
    let root = nodes.len() - 1;
    let mut depth = vec![0u32; nodes.len()];
    for i in (0..nodes.len()).rev() {
        let (_, l, r) = nodes[i];
        if l >= 0 { depth[l as usize] = depth[i] + 1; depth[r as usize] = depth[i] + 1; }
    }
    let _ = root;
    if used.iter().enumerate().all(|(k, _)| depth[k] <= max_len as u32) {
        for (k, &sym) in used.iter().enumerate() { lens[sym] = depth[k] as u8; }
        return lens;
    }
    // too deep: package-merge gives the best complete code within max_len bits
    let mut leaves: Vec<(u64, Vec<u16>)> = used.iter().enumerate().map(|(k, &i)| {
        let mut c = vec![0u16; used.len()];
        c[k] = 1;
        (freq[i] as u64, c)
    }).collect();
    leaves.sort_by_key(|x| x.0);
    let mut list = leaves.clone();
    for _ in 1..max_len {
        let packages: Vec<(u64, Vec<u16>)> = list.chunks(2).filter(|p| p.len() == 2)
            .map(|p| (p[0].0 + p[1].0, p[0].1.iter().zip(&p[1].1).map(|(a, b)| a + b).collect())).collect();
        let mut merged = Vec::with_capacity(leaves.len() + packages.len());
        let (mut a, mut b) = (0, 0);
        while a < leaves.len() || b < packages.len() {
            if b >= packages.len() || (a < leaves.len() && leaves[a].0 <= packages[b].0) { merged.push(leaves[a].clone()); a += 1; }
            else { merged.push(packages[b].clone()); b += 1; }
        }
        list = merged;
    }
    let mut counts = vec![0u16; used.len()];
    for item in list.iter().take(2 * used.len() - 2) { for (c, x) in counts.iter_mut().zip(&item.1) { *c += x; } }
    for (k, &sym) in used.iter().enumerate() { lens[sym] = counts[k] as u8; }
    lens
}

fn canonical(lens: &[u8]) -> Vec<u16> {
    let mut bl_count = [0u16; 16];
    for &l in lens { if l > 0 { bl_count[l as usize] += 1; } }
    let mut next = [0u16; 16];
    let mut code = 0u16;
    for bits in 1..16 { code = (code + bl_count[bits - 1]) << 1; next[bits] = code; }
    lens.iter().map(|&l| if l > 0 { let c = next[l as usize]; next[l as usize] += 1; c } else { 0 }).collect()
}

#[derive(Clone, Copy)]
enum Tok { Lit(u8), Match(u16, u16) }

fn len_code(len: u16) -> (usize, u32, u32) {
    let i = LEN_BASE.iter().rposition(|&b| b <= len).unwrap();
    (257 + i, (len - LEN_BASE[i]) as u32, LEN_EXTRA[i] as u32)
}

fn dist_code(d: u16) -> (usize, u32, u32) {
    let i = DIST_BASE.iter().rposition(|&b| b <= d).unwrap();
    (i, (d - DIST_BASE[i]) as u32, DIST_EXTRA[i] as u32)
}

fn lz77(data: &[u8], level: u32) -> Vec<Tok> {
    const WIN: usize = 32768;
    const HBITS: usize = 15;
    let max_chain = match level { 1 => 4, 2 => 8, 3 => 16, 4 => 32, 5 => 64, 6 => 128, 7 => 256, 8 => 1024, _ => 4096 };
    let lazy = level >= 4;
    let mut head = vec![usize::MAX; 1 << HBITS];
    let mut prev = vec![usize::MAX; data.len()];
    let hash = |i: usize| -> usize {
        ((data[i] as usize) << 10 ^ (data[i + 1] as usize) << 5 ^ data[i + 2] as usize).wrapping_mul(2654435761) >> 7 & ((1 << HBITS) - 1)
    };
    let insert = |i: usize, head: &mut Vec<usize>, prev: &mut Vec<usize>| {
        if i + 2 < data.len() { let h = hash(i); prev[i] = head[h]; head[h] = i; }
    };
    let find = |i: usize, head: &Vec<usize>, prev: &Vec<usize>| -> (usize, usize) {
        if i + 2 >= data.len() { return (0, 0); }
        let mut best = (0, 0);
        let mut cand = head[hash(i)];
        let max = (data.len() - i).min(258);
        let mut chain = max_chain;
        while cand != usize::MAX && i - cand <= WIN && chain > 0 {
            if data[cand + best.0.min(max - 1)] == data[i + best.0.min(max - 1)] {
                let mut l = 0;
                while l < max && data[cand + l] == data[i + l] { l += 1; }
                if l > best.0 { best = (l, i - cand); if l == max { break; } }
            }
            cand = prev[cand];
            chain -= 1;
        }
        if best.0 >= 3 { best } else { (0, 0) }
    };
    let mut toks = Vec::with_capacity(data.len() / 2);
    let mut i = 0;
    while i < data.len() {
        let (l, d) = find(i, &head, &prev);
        if l == 0 { toks.push(Tok::Lit(data[i])); insert(i, &mut head, &mut prev); i += 1; continue; }
        if lazy && l < 32 && i + 1 < data.len() {
            insert(i, &mut head, &mut prev);
            let (l2, _) = find(i + 1, &head, &prev);
            if l2 > l { toks.push(Tok::Lit(data[i])); i += 1; continue; }
            toks.push(Tok::Match(l as u16, d as u16));
            for k in i + 1..i + l { insert(k, &mut head, &mut prev); }
        } else {
            toks.push(Tok::Match(l as u16, d as u16));
            for k in i..i + l { insert(k, &mut head, &mut prev); }
        }
        i += l;
    }
    toks
}

fn write_block(bo: &mut BitOut, toks: &[Tok], last: bool) {
    let mut lf = vec![0u32; 286];
    let mut df = vec![0u32; 30];
    for t in toks {
        match *t {
            Tok::Lit(b) => lf[b as usize] += 1,
            Tok::Match(l, d) => { lf[len_code(l).0] += 1; df[dist_code(d).0] += 1; }
        }
    }
    lf[256] += 1;
    if df.iter().all(|&f| f == 0) { df[0] = 1; }
    let ll = code_lengths(&lf, 15);
    let dl = code_lengths(&df, 15);
    let hlit = (257..=286).rev().find(|&n| ll[n - 1] != 0).unwrap_or(257).max(257);
    let hdist = (1..=30).rev().find(|&n| dl[n - 1] != 0).unwrap_or(1).max(1);
    // run-length encode the code lengths
    let all: Vec<u8> = ll[..hlit].iter().chain(dl[..hdist].iter()).copied().collect();
    let mut rle: Vec<(u8, u32, u32)> = Vec::new();    // (symbol, extra value, extra bits)
    let mut i = 0;
    while i < all.len() {
        let v = all[i];
        let mut run = 1;
        while i + run < all.len() && all[i + run] == v { run += 1; }
        if v == 0 && run >= 3 {
            let r = run.min(138);
            if r >= 11 { rle.push((18, (r - 11) as u32, 7)); } else { rle.push((17, (r - 3) as u32, 3)); }
            i += r;
        } else if v != 0 && run >= 4 {
            rle.push((v, 0, 0));
            let r = (run - 1).min(6);
            rle.push((16, (r - 3) as u32, 2));
            i += 1 + r;
        } else {
            rle.push((v, 0, 0));
            i += 1;
        }
    }
    let mut cf = vec![0u32; 19];
    for &(sym, _, _) in &rle { cf[sym as usize] += 1; }
    if cf.iter().filter(|&&f| f > 0).count() == 1 {
        // a one-symbol code-length code is "incomplete", which zlib rejects: add a second symbol
        let k = if cf[0] == 0 { 0 } else { 1 };
        cf[k] = 1;
    }
    let cl = code_lengths(&cf, 7);
    let hclen = (4..=19).rev().find(|&n| cl[CL_ORDER[n - 1]] != 0).unwrap_or(4);
    bo.put(last as u32, 1);
    bo.put(2, 2);
    bo.put((hlit - 257) as u32, 5);
    bo.put((hdist - 1) as u32, 5);
    bo.put((hclen - 4) as u32, 4);
    for &k in CL_ORDER.iter().take(hclen) { bo.put(cl[k] as u32, 3); }
    let cc = canonical(&cl);
    for &(sym, ev, eb) in &rle { bo.put_code(cc[sym as usize], cl[sym as usize]); if eb > 0 { bo.put(ev, eb); } }
    let lc = canonical(&ll);
    let dc = canonical(&dl);
    for t in toks {
        match *t {
            Tok::Lit(b) => bo.put_code(lc[b as usize], ll[b as usize]),
            Tok::Match(l, d) => {
                let (c, ev, eb) = len_code(l);
                bo.put_code(lc[c], ll[c]);
                bo.put(ev, eb);
                let (c, ev, eb) = dist_code(d);
                bo.put_code(dc[c], dl[c]);
                bo.put(ev, eb);
            }
        }
    }
    bo.put_code(lc[256], ll[256]);
}

/// Compress to raw DEFLATE. level 0 stores without compressing; 1 (fast) to 9 (small).
pub fn deflate(data: &[u8], level: u32) -> Vec<u8> {
    let mut bo = BitOut { out: Vec::new(), bit: 0, nbits: 0 };
    if level == 0 || data.is_empty() {
        let chunks: Vec<&[u8]> = if data.is_empty() { vec![&[][..]] } else { data.chunks(65535).collect() };
        for (k, c) in chunks.iter().enumerate() {
            bo.put((k + 1 == chunks.len()) as u32, 1);
            bo.put(0, 2);
            bo.flush();
            bo.out.extend_from_slice(&(c.len() as u16).to_le_bytes());
            bo.out.extend_from_slice(&(!(c.len() as u16)).to_le_bytes());
            bo.out.extend_from_slice(c);
        }
        return bo.out;
    }
    let toks = lz77(data, level.min(9));
    let blocks: Vec<&[Tok]> = toks.chunks(1 << 16).collect();
    for (k, b) in blocks.iter().enumerate() { write_block(&mut bo, b, k + 1 == blocks.len()); }
    bo.flush();
    bo.out
}

// ---------------------------------------------------------------- zlib and gzip framing

pub fn zlib_compress(data: &[u8], level: u32) -> Vec<u8> {
    let flevel = match level { 0..=1 => 0, 2..=5 => 1, 6 => 2, _ => 3 };
    let cmf = 0x78u16;
    let mut flg = (flevel << 6) as u16;
    flg += 31 - ((cmf << 8) + flg) % 31;
    let mut out = vec![cmf as u8, flg as u8];
    out.extend(deflate(data, level));
    out.extend_from_slice(&adler32(data).to_be_bytes());
    out
}

pub fn zlib_decompress(data: &[u8], limit: usize) -> R<Vec<u8>> {
    if data.len() < 6 { return Err("this isn't zlib data (too short)".into()); }
    let (cmf, flg) = (data[0], data[1]);
    if cmf & 0x0f != 8 || ((cmf as u16) << 8 | flg as u16) % 31 != 0 { return Err("this isn't zlib data (bad header)".into()); }
    if flg & 0x20 != 0 { return Err("zlib data with a preset dictionary isn't supported".into()); }
    let (out, used) = inflate(&data[2..], limit)?;
    let end = 2 + used;
    if end + 4 > data.len() { return Err("the zlib data ends too early".into()); }
    if u32::from_be_bytes(data[end..end + 4].try_into().unwrap()) != adler32(&out) { return Err("the zlib checksum doesn't match: the data is damaged".into()); }
    Ok(out)
}

pub fn gzip_compress(data: &[u8], level: u32) -> Vec<u8> {
    let mut out = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, if level >= 9 { 2 } else if level <= 1 { 4 } else { 0 }, 255];
    out.extend(deflate(data, level));
    out.extend_from_slice(&crc32(data).to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out
}

pub fn gzip_decompress(data: &[u8], limit: usize) -> R<Vec<u8>> {
    let mut all = Vec::new();
    let mut p = 0;
    // a gzip file may hold several members one after another
    while p < data.len() {
        let d = &data[p..];
        if d.len() < 18 || d[0] != 0x1f || d[1] != 0x8b || d[2] != 8 {
            if p > 0 && d.iter().all(|&b| b == 0) { break; }
            return Err("this isn't gzip data".into());
        }
        let flg = d[3];
        let mut i = 10;
        let need = |i: usize| -> R<()> { if i > d.len() { Err("the gzip data ends too early".to_string()) } else { Ok(()) } };
        if flg & 4 != 0 { need(i + 2)?; i += 2 + u16::from_le_bytes([d[i], d[i + 1]]) as usize; }
        if flg & 8 != 0 { while i < d.len() && d[i] != 0 { i += 1; } i += 1; }
        if flg & 16 != 0 { while i < d.len() && d[i] != 0 { i += 1; } i += 1; }
        if flg & 2 != 0 { i += 2; }
        need(i)?;
        let (out, used) = inflate(&d[i..], limit.saturating_sub(all.len()))?;
        let end = i + used;
        need(end + 8)?;
        if u32::from_le_bytes(d[end..end + 4].try_into().unwrap()) != crc32(&out) { return Err("the gzip checksum doesn't match: the data is damaged".into()); }
        if u32::from_le_bytes(d[end + 4..end + 8].try_into().unwrap()) != out.len() as u32 { return Err("the gzip size doesn't match: the data is damaged".into()); }
        all.extend(out);
        p += end + 8;
    }
    Ok(all)
}

// ---------------------------------------------------------------- zip archives (PKWARE APPNOTE)

#[derive(Clone)]
pub struct ZipEntry {
    name: String, method: u16, crc: u32, csize: usize, usize_: usize, offset: usize, mtime: (u16, u16),
    flags: u16,
    aes: Option<(u16, u8, u16)>,     // WinZip AES: (AE-1 or AE-2, strength 1-3, the real compression method)
}

// ---------------------------------------------------------------- encrypted entries

const WRONG_PASSWORD: &str = "wrong password (or the entry is damaged)";

/// WinZip AES (AE-1/AE-2): PBKDF2-HMAC-SHA1 (1000 rounds) gives the AES key, an HMAC key and a
/// 2-byte password check; the data is AES in counter mode (little-endian counter from 1),
/// followed by the first 10 bytes of HMAC-SHA1 over the encrypted data.
fn winzip_keys(password: &str, salt: &[u8], klen: usize) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let k = crate::stdcrypto::pbkdf2::<crate::stdcrypto::Sha1>(password.as_bytes(), salt, 1000, 2 * klen + 2);
    (k[..klen].to_vec(), k[klen..2 * klen].to_vec(), k[2 * klen..].to_vec())
}

fn winzip_ctr(key: &[u8], data: &mut [u8]) {
    let aes = crate::stdcrypto::Aes::new(key).expect("AES key");
    let mut counter = 1u128;
    for chunk in data.chunks_mut(16) {
        let mut block = counter.to_le_bytes();
        aes.encrypt_block(&mut block);
        for (b, k) in chunk.iter_mut().zip(block.iter()) { *b ^= k; }
        counter += 1;
    }
}

fn winzip_encrypt(password: &str, plain: &[u8]) -> Vec<u8> {
    let salt = crate::stdcrypto::random_bytes(16);
    let (ek, ak, check) = winzip_keys(password, &salt, 32);
    let mut body = plain.to_vec();
    winzip_ctr(&ek, &mut body);
    let mac = crate::stdcrypto::Hmac::<crate::stdcrypto::Sha1>::mac(&ak, &body);
    let mut out = salt;
    out.extend_from_slice(&check);
    out.extend_from_slice(&body);
    out.extend_from_slice(&mac[..10]);
    out
}

fn winzip_decrypt(password: &str, strength: u8, data: &[u8]) -> R<Vec<u8>> {
    let klen = match strength { 1 => 16, 2 => 24, 3 => 32, _ => return Err("unknown AES strength in the zip entry".into()) };
    let slen = klen / 2;
    if data.len() < slen + 2 + 10 { return Err("the encrypted zip entry is damaged".into()); }
    let (salt, rest) = data.split_at(slen);
    let (check, rest) = rest.split_at(2);
    let (body, mac) = rest.split_at(rest.len() - 10);
    let (ek, ak, want) = winzip_keys(password, salt, klen);
    if check != want.as_slice() { return Err(WRONG_PASSWORD.into()); }
    let got = crate::stdcrypto::Hmac::<crate::stdcrypto::Sha1>::mac(&ak, body);
    if !crate::stdcrypto::ct_eq(&got[..10], mac) { return Err(WRONG_PASSWORD.into()); }
    let mut plain = body.to_vec();
    winzip_ctr(&ek, &mut plain);
    Ok(plain)
}

/// The original PKWARE encryption ("ZipCrypto"). It is weak; Nova reads it (old archives,
/// `zip -P`) but writes AES.
fn zipcrypto_decrypt(password: &str, data: &[u8], check: u8) -> R<Vec<u8>> {
    if data.len() < 12 { return Err("the encrypted zip entry is damaged".into()); }
    let t = crc_table();
    let step = |c: u32, b: u8| t[((c ^ b as u32) & 0xff) as usize] ^ (c >> 8);
    let mut k = [0x12345678u32, 0x23456789, 0x34567890];
    let update = |k: &mut [u32; 3], b: u8| {
        k[0] = step(k[0], b);
        k[1] = k[1].wrapping_add(k[0] & 0xff).wrapping_mul(134775813).wrapping_add(1);
        k[2] = step(k[2], (k[1] >> 24) as u8);
    };
    for &b in password.as_bytes() { update(&mut k, b); }
    let mut out = Vec::with_capacity(data.len());
    for &c in data {
        let tmp = (k[2] | 2) & 0xffff;
        let p = c ^ ((tmp.wrapping_mul(tmp ^ 1) >> 8) & 0xff) as u8;
        update(&mut k, p);
        out.push(p);
    }
    if out[11] != check { return Err(WRONG_PASSWORD.into()); }
    Ok(out.split_off(12))
}

/// The WinZip AES extra field: version, "AE", strength, the real compression method.
fn aes_extra((version, strength, real): (u16, u8, u16)) -> Vec<u8> {
    let mut x = vec![0x01, 0x99, 7, 0];
    x.extend_from_slice(&version.to_le_bytes());
    x.extend_from_slice(b"AE");
    x.push(strength);
    x.extend_from_slice(&real.to_le_bytes());
    x
}

fn dos_time() -> (u16, u16) {
    let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    let days = secs.div_euclid(86400);
    let rem = secs.rem_euclid(86400);
    // civil-from-days (Howard Hinnant)
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + if month <= 2 { 1 } else { 0 };
    let time = ((rem / 3600) << 11 | (rem % 3600 / 60) << 5 | (rem % 60) / 2) as u16;
    let date = (((year - 1980).clamp(0, 127)) << 9 | month << 5 | day) as u16;
    (time, date)
}

#[derive(Clone)]
pub struct NZipWriter { data: Vec<u8>, entries: Vec<ZipEntry>, level: u32, force64: bool, password: Option<String> }
impl crate::Show for NZipWriter { fn show(&self) -> String { format!("ZipWriter({} files)", self.entries.len()) } }

const MAX32: usize = 0xffff_ffff;

impl NZipWriter {
    pub fn create(level: i64, zip64: bool) -> NZipWriter {
        NZipWriter { data: Vec::new(), entries: Vec::new(), level: level.clamp(0, 9) as u32, force64: zip64, password: None }
    }
    /// Files added after this are encrypted with AES-256 (the WinZip format that 7-Zip, WinZip,
    /// WinRAR and macOS's Archive Utility read).
    pub fn setPassword(&mut self, password: Str) { self.password = Some(password.as_str().to_string()); }
    pub fn add(&mut self, name: Str, bytes: &Vec<u8>) {
        let name = name.as_str().replace('\\', "/");
        if name.len() > 65535 { panic!("zip entry name too long"); }
        let crc = crc32(bytes);
        let packed = if self.level == 0 { None } else { Some(deflate(bytes, self.level)) };
        let (mut method, mut body) = match packed { Some(p) if p.len() < bytes.len() => (8u16, p), _ => (0u16, bytes.clone()) };
        let mut flags = 0x0800u16;                               // names are UTF-8
        let (mut crc, mut aes) = (crc, None);
        if let Some(pw) = &self.password {
            body = winzip_encrypt(pw, &body);
            aes = Some((2u16, 3u8, method));                     // AE-2, AES-256
            method = 99;
            flags |= 1;
            crc = 0;                                             // AE-2: no CRC (it would leak data)
        }
        let mtime = dos_time();
        let big = self.force64 || body.len() >= MAX32 || bytes.len() >= MAX32;      // Zip64 sizes
        let e = ZipEntry { name: name.clone(), method, crc, csize: body.len(), usize_: bytes.len(), offset: self.data.len(), mtime, flags, aes };
        let d = &mut self.data;
        d.extend_from_slice(&0x04034b50u32.to_le_bytes());
        d.extend_from_slice(&(if big { 45u16 } else if aes.is_some() { 51u16 } else { 20u16 }).to_le_bytes());
        d.extend_from_slice(&flags.to_le_bytes());
        d.extend_from_slice(&method.to_le_bytes());
        d.extend_from_slice(&mtime.0.to_le_bytes());
        d.extend_from_slice(&mtime.1.to_le_bytes());
        d.extend_from_slice(&crc.to_le_bytes());
        d.extend_from_slice(&(if big { MAX32 as u32 } else { body.len() as u32 }).to_le_bytes());
        d.extend_from_slice(&(if big { MAX32 as u32 } else { bytes.len() as u32 }).to_le_bytes());
        d.extend_from_slice(&(name.len() as u16).to_le_bytes());
        d.extend_from_slice(&((if big { 20u16 } else { 0u16 }) + if aes.is_some() { 11 } else { 0 }).to_le_bytes());
        d.extend_from_slice(name.as_bytes());
        if big {
            d.extend_from_slice(&1u16.to_le_bytes());           // Zip64 extra: both sizes
            d.extend_from_slice(&16u16.to_le_bytes());
            d.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
            d.extend_from_slice(&(body.len() as u64).to_le_bytes());
        }
        if let Some(a) = aes { d.extend_from_slice(&aes_extra(a)); }
        d.extend_from_slice(&body);
        self.entries.push(e);
    }
    pub fn addText(&mut self, name: Str, text: Str) { self.add(name, &text.as_str().as_bytes().to_vec()) }
    pub fn finish(&self) -> Vec<u8> {
        let mut d = self.data.clone();
        let cd_start = d.len();
        for e in &self.entries {
            let (bu, bc, bo) = (self.force64 || e.usize_ >= MAX32, self.force64 || e.csize >= MAX32, self.force64 || e.offset >= MAX32);
            let mut extra = Vec::new();
            if bu { extra.extend_from_slice(&(e.usize_ as u64).to_le_bytes()); }
            if bc { extra.extend_from_slice(&(e.csize as u64).to_le_bytes()); }
            if bo { extra.extend_from_slice(&(e.offset as u64).to_le_bytes()); }
            d.extend_from_slice(&0x02014b50u32.to_le_bytes());
            d.extend_from_slice(&0x032du16.to_le_bytes());       // made by: Unix, 4.5
            d.extend_from_slice(&(if !extra.is_empty() { 45u16 } else if e.aes.is_some() { 51u16 } else { 20u16 }).to_le_bytes());
            d.extend_from_slice(&e.flags.to_le_bytes());
            d.extend_from_slice(&e.method.to_le_bytes());
            d.extend_from_slice(&e.mtime.0.to_le_bytes());
            d.extend_from_slice(&e.mtime.1.to_le_bytes());
            d.extend_from_slice(&e.crc.to_le_bytes());
            d.extend_from_slice(&(if bc { MAX32 as u32 } else { e.csize as u32 }).to_le_bytes());
            d.extend_from_slice(&(if bu { MAX32 as u32 } else { e.usize_ as u32 }).to_le_bytes());
            d.extend_from_slice(&(e.name.len() as u16).to_le_bytes());
            let aes_len = if e.aes.is_some() { 11u16 } else { 0 };
            d.extend_from_slice(&((if extra.is_empty() { 0u16 } else { extra.len() as u16 + 4 }) + aes_len).to_le_bytes());
            d.extend_from_slice(&[0u8; 6]);                      // comment, disk, internal attrs
            d.extend_from_slice(&(0o100644u32 << 16).to_le_bytes());
            d.extend_from_slice(&(if bo { MAX32 as u32 } else { e.offset as u32 }).to_le_bytes());
            d.extend_from_slice(e.name.as_bytes());
            if !extra.is_empty() {
                d.extend_from_slice(&1u16.to_le_bytes());
                d.extend_from_slice(&(extra.len() as u16).to_le_bytes());
                d.extend_from_slice(&extra);
            }
            if let Some(a) = e.aes { d.extend_from_slice(&aes_extra(a)); }
        }
        let cd_len = d.len() - cd_start;
        let n = self.entries.len();
        let big = self.force64 || n >= 0xffff || cd_len >= MAX32 || cd_start >= MAX32;
        if big {
            let z64 = d.len();
            d.extend_from_slice(&0x06064b50u32.to_le_bytes());   // Zip64 end of central directory
            d.extend_from_slice(&44u64.to_le_bytes());
            d.extend_from_slice(&0x032du16.to_le_bytes());
            d.extend_from_slice(&45u16.to_le_bytes());
            d.extend_from_slice(&[0u8; 8]);                      // this disk, directory's disk
            d.extend_from_slice(&(n as u64).to_le_bytes());
            d.extend_from_slice(&(n as u64).to_le_bytes());
            d.extend_from_slice(&(cd_len as u64).to_le_bytes());
            d.extend_from_slice(&(cd_start as u64).to_le_bytes());
            d.extend_from_slice(&0x07064b50u32.to_le_bytes());   // its locator
            d.extend_from_slice(&0u32.to_le_bytes());
            d.extend_from_slice(&(z64 as u64).to_le_bytes());
            d.extend_from_slice(&1u32.to_le_bytes());
        }
        d.extend_from_slice(&0x06054b50u32.to_le_bytes());
        d.extend_from_slice(&[0u8; 4]);
        let n16 = if big { 0xffffu16 } else { n as u16 };
        d.extend_from_slice(&n16.to_le_bytes());
        d.extend_from_slice(&n16.to_le_bytes());
        d.extend_from_slice(&(if big { MAX32 as u32 } else { cd_len as u32 }).to_le_bytes());
        d.extend_from_slice(&(if big { MAX32 as u32 } else { cd_start as u32 }).to_le_bytes());
        d.extend_from_slice(&0u16.to_le_bytes());
        d
    }
}

#[derive(Clone)]
pub struct NZipArchive { data: std::sync::Arc<Vec<u8>>, entries: Vec<ZipEntry>, password: Option<String> }
impl crate::Show for NZipArchive { fn show(&self) -> String { format!("ZipArchive({} files)", self.entries.len()) } }

impl NZipArchive {
    pub fn open(bytes: &Vec<u8>, password: Option<Str>) -> Result<NZipArchive, Str> {
        let mut z = Self::parse(bytes.clone()).map_err(s)?;
        z.password = password.map(|p| p.as_str().to_string());
        Ok(z)
    }
    pub(crate) fn set_password(&mut self, p: &str) { self.password = Some(p.to_string()); }
    pub fn isEncrypted(&self, name: Str) -> bool { self.entries.iter().any(|e| e.name == name.as_str() && e.flags & 1 != 0) }

    pub(crate) fn parse(data: Vec<u8>) -> R<NZipArchive> {
        let damaged = || -> String { "the zip archive is damaged".into() };
        let le16 = |p: usize| -> R<usize> { data.get(p..p + 2).map(|b| u16::from_le_bytes([b[0], b[1]]) as usize).ok_or_else(damaged) };
        let le32 = |p: usize| -> R<usize> { data.get(p..p + 4).map(|b| u32::from_le_bytes(b.try_into().unwrap()) as usize).ok_or_else(damaged) };
        let le64 = |p: usize| -> R<usize> { data.get(p..p + 8).map(|b| u64::from_le_bytes(b.try_into().unwrap()) as usize).ok_or_else(damaged) };
        let min = data.len().saturating_sub(65535 + 22);
        let eocd = (min..data.len().saturating_sub(21)).rev().find(|&p| data[p..p + 4] == [0x50, 0x4b, 0x05, 0x06])
            .ok_or("this isn't a zip archive (no end-of-directory record)")?;
        let mut count = le16(eocd + 10)?;
        let mut p = le32(eocd + 16)?;
        if count == 0xffff || p == MAX32 || le32(eocd + 12)? == MAX32 {
            // Zip64: the real numbers are in the Zip64 end record, found through its locator
            let loc = eocd.checked_sub(20).filter(|&l| le32(l).ok() == Some(0x07064b50))
                .ok_or("the zip archive's Zip64 directory is missing")?;
            let z = le64(loc + 8)?;
            if le32(z)? != 0x06064b50 { return Err("the zip archive's Zip64 directory is damaged".into()); }
            count = le64(z + 32)?;
            p = le64(z + 48)?;
        }
        let mut entries = Vec::new();
        for _ in 0..count {
            if le32(p)? != 0x02014b50 { return Err("the zip archive's directory is damaged".into()); }
            let flags = le16(p + 8)?;
            let method = le16(p + 10)? as u16;
            let (mt, md) = (le16(p + 12)? as u16, le16(p + 14)? as u16);
            let crc = le32(p + 16)? as u32;
            let (mut csize, mut usize_) = (le32(p + 20)?, le32(p + 24)?);
            let (nlen, xlen, clen) = (le16(p + 28)?, le16(p + 30)?, le16(p + 32)?);
            let mut offset = le32(p + 42)?;
            let raw = data.get(p + 46..p + 46 + nlen).ok_or_else(damaged)?;
            let name = if flags & 0x800 != 0 { String::from_utf8_lossy(raw).into_owned() } else { raw.iter().map(|&b| b as char).collect() };
            // extra fields: Zip64 (the 8-byte values of the fields that hold 0xffffffff, in order)
            // and WinZip AES (0x9901)
            let mut aes = None;
            let mut x = p + 46 + nlen;
            let xend = x + xlen;
            while x + 4 <= xend {
                let (id, len) = (le16(x)?, le16(x + 2)?);
                if id == 1 {
                    let mut q = x + 4;
                    if usize_ == MAX32 { usize_ = le64(q)?; q += 8; }
                    if csize == MAX32 { csize = le64(q)?; q += 8; }
                    if offset == MAX32 { offset = le64(q)?; }
                } else if id == 0x9901 && len >= 7 {
                    let strength = *data.get(x + 8).ok_or_else(damaged)?;
                    aes = Some((le16(x + 4)? as u16, strength, le16(x + 9)? as u16));
                }
                x += 4 + len;
            }
            entries.push(ZipEntry { name, method, crc, csize, usize_, offset, mtime: (mt, md), flags: flags as u16, aes });
            p += 46 + nlen + xlen + clen;
        }
        Ok(NZipArchive { data: std::sync::Arc::new(data), entries, password: None })
    }

    pub fn names(&self) -> Vec<Str> { self.entries.iter().map(|e| s(e.name.clone())).collect() }
    pub fn size(&self, name: Str) -> Option<i64> { self.entries.iter().find(|e| e.name == name.as_str()).map(|e| e.usize_ as i64) }

    pub fn read(&self, name: Str) -> Result<Vec<u8>, Str> {
        let e = self.entries.iter().find(|e| e.name == name.as_str()).ok_or_else(|| s(format!("'{}' isn't in the zip archive", name.as_str())))?;
        self.read_entry(e).map_err(s)
    }

    fn read_entry(&self, e: &ZipEntry) -> R<Vec<u8>> {
        let d = &self.data;
        let p = e.offset;
        if d.get(p..p + 4) != Some(&[0x50, 0x4b, 0x03, 0x04][..]) { return Err(format!("'{}': the zip archive is damaged", e.name)); }
        let nlen = u16::from_le_bytes([d[p + 26], d[p + 27]]) as usize;
        let xlen = u16::from_le_bytes([d[p + 28], d[p + 29]]) as usize;
        let start = p + 30 + nlen + xlen;
        let body = d.get(start..start + e.csize).ok_or(format!("'{}': the zip archive is damaged", e.name))?;
        let mut method = e.method;
        let mut check_crc = true;
        let decrypted;
        let body: &[u8] = if e.flags & 1 != 0 {
            let pw = self.password.as_deref()
                .ok_or_else(|| format!("'{}' is encrypted: open the archive with its password", e.name))?;
            decrypted = match e.aes {
                Some((version, strength, real)) => {
                    method = real;
                    check_crc = version == 1;          // AE-2 leaves the CRC out (it would leak data)
                    winzip_decrypt(pw, strength, body)
                }
                None => {
                    // the check byte: the CRC's top byte, or the time's when sizes follow the data
                    let check = if e.flags & 8 != 0 { (e.mtime.0 >> 8) as u8 } else { (e.crc >> 24) as u8 };
                    zipcrypto_decrypt(pw, body, check)
                }
            }.map_err(|m| format!("'{}': {}", e.name, m))?;
            &decrypted
        } else { body };
        let out = match method {
            0 => body.to_vec(),
            8 => inflate(body, e.usize_.max(1) * 2 + 1024)?.0,
            m => return Err(format!("'{}' uses compression method {}, which isn't supported (only stored and deflate)", e.name, m)),
        };
        if out.len() != e.usize_ || (check_crc && crc32(&out) != e.crc) {
            return Err(format!("'{}': the checksum doesn't match: {}", e.name,
                               if e.flags & 1 != 0 { "wrong password, or damaged data" } else { "the data is damaged" }));
        }
        Ok(out)
    }

    pub fn readText(&self, name: Str) -> Result<Str, Str> {
        let b = self.read(name)?;
        String::from_utf8(b).map(s).map_err(|_| s("the file isn't UTF-8 text"))
    }
}

// ---------------------------------------------------------------- Nova API

const DEFAULT_LIMIT: usize = 1 << 30;   // refuse to inflate past 1 GB unless asked (zip bombs)

fn limit_of(max: Option<i64>) -> usize { max.map(|m| m.max(0) as usize).unwrap_or(DEFAULT_LIMIT) }

pub struct NGzip;
impl NGzip {
    pub fn compress(bytes: &Vec<u8>, level: i64) -> Vec<u8> { gzip_compress(bytes, level.clamp(0, 9) as u32) }
    pub fn compressText(text: Str, level: i64) -> Vec<u8> { gzip_compress(text.as_str().as_bytes(), level.clamp(0, 9) as u32) }
    pub fn decompress(bytes: &Vec<u8>, maxSize: Option<i64>) -> Result<Vec<u8>, Str> { gzip_decompress(bytes, limit_of(maxSize)).map_err(s) }
    pub fn decompressText(bytes: &Vec<u8>, maxSize: Option<i64>) -> Result<Str, Str> {
        String::from_utf8(gzip_decompress(bytes, limit_of(maxSize)).map_err(s)?).map(s).map_err(|_| s("the data isn't UTF-8 text"))
    }
}

pub struct NZlib;
impl NZlib {
    pub fn compress(bytes: &Vec<u8>, level: i64) -> Vec<u8> { zlib_compress(bytes, level.clamp(0, 9) as u32) }
    pub fn decompress(bytes: &Vec<u8>, maxSize: Option<i64>) -> Result<Vec<u8>, Str> { zlib_decompress(bytes, limit_of(maxSize)).map_err(s) }
}

pub struct NDeflate;
impl NDeflate {
    pub fn compress(bytes: &Vec<u8>, level: i64) -> Vec<u8> { deflate(bytes, level.clamp(0, 9) as u32) }
    pub fn decompress(bytes: &Vec<u8>, maxSize: Option<i64>) -> Result<Vec<u8>, Str> { inflate(bytes, limit_of(maxSize)).map(|r| r.0).map_err(s) }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(n: usize, seed: u64) -> Vec<u8> {
        // text-like data: words from a small vocabulary, plus some noise
        let words = ["the ", "quick ", "brown ", "fox ", "jumps ", "over ", "lazy ", "dog ", "nova ", "compiler ", "\n"];
        let mut x = seed;
        let mut v = Vec::new();
        while v.len() < n {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            if x >> 60 == 0 { v.push((x >> 32) as u8); } else { v.extend_from_slice(words[(x >> 33) as usize % words.len()].as_bytes()); }
        }
        v.truncate(n);
        v
    }

    #[test]
    fn checksums() {
        assert_eq!(crc32(b"123456789"), 0xcbf43926);
        assert_eq!(adler32(b"Wikipedia"), 0x11E60398);
    }

    #[test]
    fn known_streams() {
        // "hello" compressed by zlib (fixed Huffman) and by gzip -n
        let z = [0x78, 0x9c, 0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00, 0x06, 0x2c, 0x02, 0x15];
        assert_eq!(zlib_decompress(&z, 100).unwrap(), b"hello");
        let g = [0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0xe7, 0x02, 0x00,
                 0x20, 0x30, 0x3a, 0x36, 0x06, 0x00, 0x00, 0x00];
        assert_eq!(gzip_decompress(&g, 100).unwrap(), b"hello\n");
    }

    #[test]
    fn round_trips() {
        for n in [0usize, 1, 2, 3, 100, 1000, 70_000, 300_000] {
            for level in [0u32, 1, 6, 9] {
                let d = sample(n, n as u64 + level as u64);
                let c = deflate(&d, level);
                assert_eq!(inflate(&c, usize::MAX).unwrap().0, d, "n={} level={}", n, level);
                assert_eq!(gzip_decompress(&gzip_compress(&d, level), usize::MAX).unwrap(), d);
                assert_eq!(zlib_decompress(&zlib_compress(&d, level), usize::MAX).unwrap(), d);
            }
        }
        let rep = vec![b'a'; 100_000];
        assert!(deflate(&rep, 6).len() < 300);
        let text = sample(200_000, 7);
        assert!(deflate(&text, 6).len() < text.len() / 3);
        let mut x = 1u64;
        let noise: Vec<u8> = (0..50_000).map(|_| { x = x.wrapping_mul(6364136223846793005).wrapping_add(1); (x >> 56) as u8 }).collect();
        assert_eq!(inflate(&deflate(&noise, 9), usize::MAX).unwrap().0, noise);
    }

    #[test]
    fn limits_and_damage() {
        let d = vec![0u8; 1_000_000];
        let c = gzip_compress(&d, 6);
        assert!(gzip_decompress(&c, 1000).is_err());
        let mut bad = c.clone();
        let n = bad.len();
        bad[n - 6] ^= 1;
        assert!(gzip_decompress(&bad, usize::MAX).is_err());
        assert!(gzip_decompress(b"not gzip at all, sorry", 100).is_err());
        for cut in 0..c.len() { let _ = gzip_decompress(&c[..cut], usize::MAX); }   // never panics
    }

    #[test]
    fn zip() {
        let mut w = NZipWriter::create(6, false);
        w.addText(Str::from("readme.txt".to_string()), Str::from("hello zip ".repeat(100)));
        w.add(Str::from("data/bin.dat".to_string()), &vec![1, 2, 3]);
        let z = w.finish();
        let a = NZipArchive::open(&z, None).unwrap();
        assert_eq!(a.names().iter().map(|n| n.as_str().to_string()).collect::<Vec<_>>(), vec!["readme.txt", "data/bin.dat"]);
        assert_eq!(a.readText(Str::from("readme.txt".to_string())).unwrap().as_str(), "hello zip ".repeat(100));
        assert_eq!(a.read(Str::from("data/bin.dat".to_string())).unwrap(), vec![1, 2, 3]);
        assert!(a.read(Str::from("nope".to_string())).is_err());
    }

    #[test]
    fn zip_encrypted() {
        let mut w = NZipWriter::create(6, false);
        w.addText(Str::from("open.txt"), Str::from("not secret"));
        w.setPassword(Str::from("pa55"));
        w.addText(Str::from("secret.txt"), Str::from("hidden ".repeat(50)));
        w.add(Str::from("tiny.bin"), &vec![7]);
        let z = w.finish();
        let a = NZipArchive::open(&z, Some(Str::from("pa55"))).unwrap();
        assert!(!a.isEncrypted(Str::from("open.txt")) && a.isEncrypted(Str::from("secret.txt")));
        assert_eq!(a.readText(Str::from("secret.txt")).unwrap().as_str(), "hidden ".repeat(50));
        assert_eq!(a.read(Str::from("tiny.bin")).unwrap(), vec![7]);
        let wrong = NZipArchive::open(&z, Some(Str::from("nope"))).unwrap();
        assert!(wrong.read(Str::from("secret.txt")).is_err());
        let none = NZipArchive::open(&z, None).unwrap();
        assert!(none.read(Str::from("secret.txt")).is_err());
        assert_eq!(none.readText(Str::from("open.txt")).unwrap().as_str(), "not secret");
        // ZipCrypto, made by Info-ZIP's `zip -P pw` (one 3-byte file "abc")
        let mut k = [0x12345678u32, 0x23456789, 0x34567890];
        let t = crc_table();
        let step = |c: u32, b: u8| t[((c ^ b as u32) & 0xff) as usize] ^ (c >> 8);
        let update = |k: &mut [u32; 3], b: u8| {
            k[0] = step(k[0], b);
            k[1] = k[1].wrapping_add(k[0] & 0xff).wrapping_mul(134775813).wrapping_add(1);
            k[2] = step(k[2], (k[1] >> 24) as u8);
        };
        for &b in b"pw" { update(&mut k, b); }
        // encrypt a header whose last byte is the CRC's top byte, then "abc"
        let crc = crc32(b"abc");
        let mut plain = vec![0x5au8; 11];
        plain.push((crc >> 24) as u8);
        plain.extend_from_slice(b"abc");
        let enc: Vec<u8> = plain.iter().map(|&p| {
            let tmp = (k[2] | 2) & 0xffff;
            let c = p ^ ((tmp.wrapping_mul(tmp ^ 1) >> 8) & 0xff) as u8;
            update(&mut k, p);
            c
        }).collect();
        assert_eq!(zipcrypto_decrypt("pw", &enc, (crc >> 24) as u8).unwrap(), b"abc");
        assert!(zipcrypto_decrypt("px", &enc, (crc >> 24) as u8).is_err() || zipcrypto_decrypt("px", &enc, (crc >> 24) as u8).unwrap() != b"abc");
    }
}
