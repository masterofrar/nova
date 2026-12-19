struct P { x: f64, y: f64, vx: f64, vy: f64 }
impl P { fn step(&mut self, dt: f64) { self.x += self.vx * dt; self.y += self.vy * dt;
  if self.x < 0.0 || self.x > 100.0 { self.vx = -self.vx } if self.y < 0.0 || self.y > 100.0 { self.vy = -self.vy } } }
fn main() { let mut ps = Vec::new();
 for i in 0..200000 { let f = i as f64; ps.push(P { x: f % 100.0, y: (f * 7.0) % 100.0, vx: (f % 13.0) - 6.0, vy: (f % 7.0) - 3.0 }); }
 for _ in 0..200 { for p in ps.iter_mut() { p.step(0.01) } }
 let sx: f64 = ps.iter().map(|p| p.x + p.y).sum(); println!("{}", (sx * 1000.0) as i64); }
