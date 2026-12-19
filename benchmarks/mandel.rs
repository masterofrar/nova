fn main() { let size = 1200; let mut total: i64 = 0;
 for py in 0..size { for px in 0..size {
  let cx = px as f64 * 3.0 / size as f64 - 2.0; let cy = py as f64 * 2.0 / size as f64 - 1.0;
  let (mut x, mut y, mut it) = (0.0f64, 0.0f64, 0);
  while it < 200 && x * x + y * y <= 4.0 { let t = x * x - y * y + cx; y = 2.0 * x * y + cy; x = t; it += 1; }
  total += it; } }
 println!("{}", total); }
