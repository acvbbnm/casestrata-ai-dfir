// Layout of the causal graph of the board. The steps of a chain are cards in rows of ``PER_ROW``, read left to
// right and then down, so that a chain of eleven steps is read at its own size (a card 220 wide, its text 12px)
// and not shrunk into one row the width of three screens. Pure: chains in, coordinates out.
export const CARD = { w: 220, h: 64, gx: 48, gy: 44, left: 16, top: 20, title: 22 };
export const PER_ROW = 3;

// A link from card a to card b: along the row, down to the next row, or round to a card that is not next to it.
function path(a, b) {
  const { w, h, gx, gy } = CARD;
  if (a.y === b.y && b.x > a.x) {                    // further right in the same row
    const y = a.y + h / 2;
    if (b.x - a.x <= w + gx) return `M${a.x + w},${y} C${a.x + w + gx / 2},${y} ${b.x - gx / 2},${y} ${b.x},${y}`;
    const lift = a.y - gy / 3;                       // over the cards in between
    return `M${a.x + w / 2},${a.y} C${a.x + w / 2},${lift} ${b.x + w / 2},${lift} ${b.x + w / 2},${b.y}`;
  }
  if (a.y === b.y) {                                 // back to the left in the same row: under the cards
    const drop = a.y + h + gy / 3;
    return `M${a.x + w / 2},${a.y + h} C${a.x + w / 2},${drop} ${b.x + w / 2},${drop} ${b.x + w / 2},${b.y + h}`;
  }
  const down = b.y > a.y;                            // another row: from the edge that faces it
  const y1 = down ? a.y + h : a.y, y2 = down ? b.y : b.y + h, mid = (y1 + y2) / 2;
  return `M${a.x + w / 2},${y1} C${a.x + w / 2},${mid} ${b.x + w / 2},${mid} ${b.x + w / 2},${y2}`;
}

export function layout(chains, perRow = PER_ROW) {
  const { w, h, gx, gy, left, top, title } = CARD;
  let y = top, width = left * 2 + w;
  const out = [];
  for (const chain of chains) {
    const start = y;
    y += title;
    const at = new Map();
    const boxes = chain.steps.map((step, i) => {
      const box = { step, x: left + (i % perRow) * (w + gx), y: y + Math.floor(i / perRow) * (h + gy) };
      at.set(step.step_uid, box);
      width = Math.max(width, box.x + w + left);
      return box;
    });
    const links = [];
    for (const link of chain.links) {
      const a = at.get(link.from_step), b = at.get(link.to_step);
      if (a && b && a !== b) links.push({ link, d: path(a, b), temporal: link.basis === "temporal_hypothesis" });
    }
    const rows = Math.max(1, Math.ceil(chain.steps.length / perRow));
    out.push({ chain, y: start, boxes, links });
    y += rows * (h + gy);
  }
  return { width, height: Math.max(y, 120), chains: out };
}
