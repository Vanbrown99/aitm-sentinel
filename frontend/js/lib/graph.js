// Force-directed layout (Fruchterman-Reingold) for the relationship graph. Pure and deterministic: the same
// input always gives the same picture, so the layout does not "jump" on refresh.
export function layout(nodes, edges, { width = 900, height = 560, iterations = 220 } = {}) {
  const n = nodes.length;
  const pos = new Map();
  if (n === 0) return pos;
  const cx = width / 2;
  const cy = height / 2;
  nodes.forEach((node, i) => {
    const angle = (2 * Math.PI * i) / n;
    const radius = Math.min(width, height) * 0.35;
    pos.set(node.id, { x: cx + radius * Math.cos(angle), y: cy + radius * Math.sin(angle), dx: 0, dy: 0 });
  });
  if (n === 1) return pos;

  const area = width * height;
  const k = Math.sqrt(area / n) * 0.8;
  const pairs = edges.filter((e) => pos.has(e.source) && pos.has(e.target) && e.source !== e.target);
  let temperature = width / 8;

  for (let step = 0; step < iterations; step++) {
    for (const p of pos.values()) { p.dx = 0; p.dy = 0; }
    for (let i = 0; i < n; i++) {
      for (let j = i + 1; j < n; j++) {
        const a = pos.get(nodes[i].id);
        const b = pos.get(nodes[j].id);
        let dx = a.x - b.x;
        let dy = a.y - b.y;
        let dist = Math.hypot(dx, dy);
        if (dist < 0.01) { dx = 0.01 * (i + 1); dy = 0.01 * (j + 1); dist = Math.hypot(dx, dy); }
        const force = (k * k) / dist;
        a.dx += (dx / dist) * force; a.dy += (dy / dist) * force;
        b.dx -= (dx / dist) * force; b.dy -= (dy / dist) * force;
      }
    }
    for (const e of pairs) {
      const a = pos.get(e.source);
      const b = pos.get(e.target);
      const dx = a.x - b.x;
      const dy = a.y - b.y;
      const dist = Math.max(Math.hypot(dx, dy), 0.01);
      const force = (dist * dist) / k;
      a.dx -= (dx / dist) * force; a.dy -= (dy / dist) * force;
      b.dx += (dx / dist) * force; b.dy += (dy / dist) * force;
    }
    for (const p of pos.values()) {
      p.dx += (cx - p.x) * 0.02; // gentle pull to the centre keeps disconnected parts on screen
      p.dy += (cy - p.y) * 0.02;
      const disp = Math.max(Math.hypot(p.dx, p.dy), 0.01);
      const move = Math.min(disp, temperature);
      p.x = Math.min(width - 30, Math.max(30, p.x + (p.dx / disp) * move));
      p.y = Math.min(height - 30, Math.max(30, p.y + (p.dy / disp) * move));
    }
    temperature *= 0.97;
  }
  return pos;
}
