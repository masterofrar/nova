fn main() { let n = 30000000usize; let mut c = vec![false; n + 1]; let mut count = 0;
 for i in 2..=n { if !c[i] { count += 1; let mut j = i * i; while j <= n { c[j] = true; j += i; } } }
 println!("{}", count); }
