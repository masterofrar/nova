use std::collections::HashMap;
fn main() { let mut counts: HashMap<String, i64> = HashMap::new(); let mut seed: i64 = 12345;
 for _ in 0..2000000 { seed = (seed * 1103515245 + 12345) % 2147483648; let key = format!("w{}", seed % 50000);
  *counts.entry(key).or_insert(0) += 1; }
 let best = counts.values().max().unwrap(); println!("{} {}", counts.len(), best); }
