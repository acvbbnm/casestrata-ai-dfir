// Layout of the investigation map (second redesign of 2026-11-29): time runs left to right. The x of a point
// is its place in time order, not the gap between times: the map is there to show the flow, and the exact
// time is in the point's panel. The lines are the way the AI actually went, a pivot back to an earlier
// record included (drawn as it is, marked as a jump back). A point with no time of its own (a hypothesis,
// an IP or account the AI asked about) sits above the record its question started from, and what the AI
// found from it follows below it to the right. Labels sit to the right of their points; a row takes a point
// only where the label before it in that row has ended, so labels never run into each other.
// Pure: data in, coordinates out.
export const STEP = 30;    // between two points next in time
export const ROWH = 34;
export const PAD = 60;
export const TOP = 52;     // room above the first row for the day marks
const GAP_ROWS = 0.8;      // between the parts of the map no line joins
const MAX_ROWS = 14;       // rows of one part; past them time takes more room instead
export const STAR_TEXT = "수사 시작점 · ";

const WIDE = /[ᄀ-ᇿ⺀-鿿가-힯豈-﫿＀-￯]/;

// Whether the side branches (dead ends, hypotheses that were dropped) are drawn: only once a person asks for
// them (``max``). A map opens on the way that led somewhere (``min``), whatever its size: the looks that found
// nothing are how the AI worked, not what happened in the case.
export function branchesShown(chosen) {
  return chosen === true;
}

// A point's label in ``chars`` characters. Looks that found nothing for one reason are one point that says how
// many they were (``×7``), and the number is never what is cut.
export function label(p, chars) {
  const times = p.repeat_count > 1 ? ` ×${p.repeat_count}` : "";
  const room = Math.max(4, chars - times.length);
  const s = String(p.label ?? "");
  return (s.length > room ? s.slice(0, room - 1) + "…" : s) + times;
}

// the room a label takes in map units, at text scale k: 14 from the point, a little before the next one
export function labelWidth(text, k = 1) {
  let w = 0;
  for (const ch of text) w += WIDE.test(ch) ? 11.6 : 6.7;
  return 14 + w * k + 14;
}

const ownTime = (p) => (p && p.time && p.time.ts_us !== null && p.time.ts_us !== undefined ? p.time.ts_us : null);
const dayOf = (us) => new Date(Math.floor(us / 1000)).toISOString().slice(0, 10);

export function layout(data, { branches = true, actor = null, k = 1, chars = 22 } = {}) {
  const undated = new Set(data.undated || []);
  let points = data.points.filter((p) => !undated.has(p.id));
  if (!branches) points = points.filter((p) => p.kind !== "dead_end" && !(p.kind === "hypothesis" && p.state === "closed"));
  const byId = new Map(points.map((p) => [p.id, p]));
  const lines = data.lines.filter((l) => byId.has(l.from) && byId.has(l.to) && l.from !== l.to);
  const near = new Map(points.map((p) => [p.id, new Set()]));
  for (const l of lines) { near.get(l.from).add(l.to); near.get(l.to).add(l.from); }

  // the first step each point took part in
  const firstStep = new Map();
  const seen = (id, s) => {
    if (s === null || s === undefined) return;
    const was = firstStep.get(id);
    if (was === undefined || s < was) firstStep.set(id, s);
  };
  for (const p of points) for (const s of p.steps || []) seen(p.id, s);
  for (const l of lines) if (l.kind === "explore") { seen(l.from, l.step); seen(l.to, l.step); }

  // where the AI came to a point from: a line of the first step it took part in (a line into it in a later
  // step is a return to it, not where it came from), or the hypothesis it was split from
  const origin = new Map();
  const reachedBy = new Map();
  for (const l of lines) {
    if (l.kind !== "explore") continue;
    const first = firstStep.get(l.to);
    if (first !== undefined && l.step !== null && l.step !== undefined && l.step > first) continue;
    const was = reachedBy.get(l.to);
    if (!was || (l.step ?? 0) < (was.step ?? 0)) reachedBy.set(l.to, l);
  }
  // A clue the AI started a step from with no step leading to it (an IP it asked about) came from what it was
  // looking at just before: the latest record of the last earlier step that touched one.
  const touched = new Map();
  const touch = (step, id) => {
    if (step === null || step === undefined || ownTime(byId.get(id)) === null) return;
    if (!touched.has(step)) touched.set(step, new Set());
    touched.get(step).add(id);
  };
  for (const l of lines) if (l.kind === "explore") { touch(l.step, l.from); touch(l.step, l.to); }
  for (const p of points) for (const s of p.steps || []) touch(s, p.id);
  const stepOrder = [...touched.keys()].sort((a, b) => a - b);
  const before = (id) => {
    const first = firstStep.get(id);
    if (first === undefined) return null;
    const earlier = stepOrder.filter((s) => s < first);
    if (!earlier.length) return null;
    return [...touched.get(earlier[earlier.length - 1])].sort((a, b) => ownTime(byId.get(a)) - ownTime(byId.get(b))).pop();
  };
  for (const p of points) {
    if (ownTime(p) !== null) continue;
    const by = reachedBy.get(p.id);
    const parentHyp = lines.find((l) => l.kind === "hypothesis" && l.to === p.id && l.from.startsWith("hyp:"));
    origin.set(p.id, by ? by.from : parentHyp ? parentHyp.from : before(p.id));
  }

  // the order points are placed in: a record by its time; a point without one just after the point it came
  // from (above it, at its x; one deeper than it, so it always follows it), or, with nothing it came from, just
  // before the earliest point it leads to
  const key = new Map();
  for (const p of points) if (ownTime(p) !== null) key.set(p.id, [ownTime(p), 0, p.id]);
  for (let grew = true; grew;) {
    grew = false;
    for (const p of points) {
      if (key.has(p.id)) continue;
      const from = origin.get(p.id);
      if (from && key.has(from)) {
        const [t, depth] = key.get(from);
        key.set(p.id, [t, Math.max(depth, 0) + 1, p.id]);
        grew = true;
        continue;
      }
      if (!from) {
        const times = [...near.get(p.id)].filter((n) => key.has(n)).map((n) => key.get(n)[0]);
        if (times.length) { key.set(p.id, [Math.min(...times), -1, p.id]); grew = true; }
      }
    }
  }
  for (const p of points) if (!key.has(p.id)) key.set(p.id, [Infinity, 0, p.id]);
  const cmp = (a, b) => {
    const x = key.get(a), y = key.get(b);
    return (x[0] - y[0]) || (x[1] - y[1]) || (x[2] < y[2] ? -1 : x[2] > y[2] ? 1 : 0);
  };

  // the parts no line joins, each in rows of its own, stacked in the order they start; the points with no line
  // at all share one part at the bottom
  const part = new Map();
  const parts = [];
  const alone = [];
  for (const id of [...byId.keys()].sort(cmp)) {
    if (part.has(id)) continue;
    if (!near.get(id).size) { alone.push(id); part.set(id, -1); continue; }
    const stack = [id];
    part.set(id, parts.length);
    while (stack.length) {
      const at = stack.pop();
      for (const n of near.get(at)) if (!part.has(n)) { part.set(n, parts.length); stack.push(n); }
    }
    parts.push({ rows: new Map(), minRow: 0, maxRow: -1, last: null });
  }
  if (alone.length) {
    for (const id of alone) part.set(id, parts.length);
    parts.push({ rows: new Map(), minRow: 0, maxRow: -1, last: null });
  }

  const x = new Map();
  const row = new Map();
  const timeless = (id) => ownTime(byId.get(id)) === null;
  const free = (P, r, at) => (P.rows.get(r) ?? -Infinity) <= at;
  const take = (P, r, at, id, star) => {
    const text = (star ? STAR_TEXT : "") + label(byId.get(id), chars);
    P.rows.set(r, Math.max(P.rows.get(r) ?? -Infinity, at + labelWidth(text, k)));
    P.minRow = Math.min(P.minRow, r);
    P.maxRow = Math.max(P.maxRow, r);
    x.set(id, at);
    row.set(id, r);
    P.last = id;
  };
  const parentOf = (id) => {
    const from = origin.get(id) ?? (reachedBy.get(id) || {}).from;
    if (from && row.has(from)) return from;
    return [...near.get(id)].filter((n) => row.has(n)).sort(cmp).pop() ?? null;
  };
  let cursor = PAD - STEP;
  const days = [];
  const dayEnds = [-Infinity, -Infinity];   // where the date written on each of the two lines ends
  for (const id of [...byId.keys()].sort(cmp)) {
    const P = parts[part.get(id)];
    const p = byId.get(id);
    const from = origin.get(id);
    if (from && row.has(from) && timeless(id)) {
      // above the point its question started from, at its x
      const at = x.get(from);
      let r;
      if (part.get(from) === part.get(id)) {
        r = row.get(from) - 1;
        while (!free(P, r, at)) r -= 1;
      } else {   // what it was looking at is in another part of the map: at that time, in its own part's rows
        const near = P.last === null ? 0 : row.get(P.last);
        r = [...Array(P.maxRow - P.minRow + 1).keys()].map((i) => P.minRow + i)
          .sort((a, b) => Math.abs(a - near) - Math.abs(b - near)).find((c) => free(P, c, at));
        if (r === undefined) r = P.minRow - 1;
      }
      take(P, r, at, id, p.star);
      continue;
    }
    const at = cursor + STEP;
    const parent = parentOf(id);
    let pref;
    if (parent === null) pref = P.last === null ? 0 : row.get(P.last);
    else pref = timeless(parent) ? row.get(parent) + 1 : row.get(parent);
    const count = P.maxRow - P.minRow + 1;
    const lo = count >= MAX_ROWS ? P.minRow : Math.min(P.minRow, pref) - 1;
    const hi = count >= MAX_ROWS ? P.maxRow : Math.max(P.maxRow, pref) + 1;
    const order = [pref];
    for (let d = 1; pref + d <= hi || pref - d >= lo; d += 1) {
      if (pref + d <= hi) order.push(pref + d);
      if (pref - d >= lo) order.push(pref - d);
    }
    const rows = order.filter((r) => r >= lo && r <= hi);
    let r = rows.find((c) => free(P, c, at));
    let place = at;
    if (r === undefined) {   // every row is taken here: the row that frees first, and time takes the room
      r = rows.reduce((best, c) => ((P.rows.get(c) ?? -Infinity) < (P.rows.get(best) ?? -Infinity) ? c : best), rows[0]);
      place = Math.max(at, P.rows.get(r));
    }
    take(P, r, place, id, p.star);
    cursor = place;
    const t = ownTime(p);
    if (t !== null) {
      const day = dayOf(t);
      if (!days.length || days[days.length - 1].day !== day) {
        // the date goes on the first of two lines where the date before it has ended; with both still taken the
        // mark is the rule alone (its tooltip has the date), or the dates would overlap
        const mx = place - STEP / 2;
        const line = dayEnds.findIndex((end) => end <= mx);
        if (line >= 0) dayEnds[line] = mx + 130 * k;
        days.push({ day, x: mx, line: line >= 0 ? line : null });
      }
    }
  }

  // rows to y: each part below the one before
  let top = TOP;
  const y = new Map();
  for (const P of parts) {
    P.top = top;
    top += (P.maxRow - P.minRow + 1) * ROWH + ROWH * GAP_ROWS;
  }
  let right = 0;
  for (const id of byId.keys()) {
    const P = parts[part.get(id)];
    y.set(id, P.top + (row.get(id) - P.minRow) * ROWH + ROWH / 2);
    right = Math.max(right, P.rows.get(row.get(id)));
  }

  const nodes = points.map((p) => ({ p, x: x.get(p.id), y: y.get(p.id), timeless: timeless(p.id),
                                     dim: actor && !p.actors.includes(actor) }));
  const at = new Map(nodes.map((n) => [n.p.id, n]));
  // the way the AI went (a step's lines, a hypothesis split from another) is always drawn; a citation or a
  // chain link across the map only next to the point picked, or they would cut through everything. A way
  // to a record left of where it starts went back in time: from a record, or from a value or hypothesis,
  // which sits at the x of the record its question started from (an IP searched across the whole case)
  const edges = lines.map((l) => {
    const a = at.get(l.from), b = at.get(l.to);
    const way = l.kind === "explore" || (l.kind === "hypothesis" && l.from.startsWith("hyp:"));
    return { l, a, b, tree: way, back: way && !b.timeless && b.x < a.x,
             dim: actor && !(a.p.actors.includes(actor) && b.p.actors.includes(actor)) };
  });

  // the attack's way: each attacker's kill chain steps in time order, one step to the next, left to right
  const paths = [];
  for (const band of data.bands || []) {
    const steps = band.stages.filter((s) => at.has(s.ref));
    for (let i = 1; i < steps.length; i += 1) {
      if (steps[i - 1].ref === steps[i].ref) continue;
      paths.push({ actor: band.actor, from: steps[i - 1].ref, to: steps[i].ref,
                   points: [at.get(steps[i - 1].ref), at.get(steps[i].ref)],
                   state: steps[i - 1].state === "adopted" && steps[i].state === "adopted" ? "adopted" : "ai",
                   dim: actor && band.actor !== actor });
    }
  }
  const width = Math.max(right, cursor) + PAD;
  const height = top + PAD / 2;
  return { nodes, edges, paths, days, width, height };
}

// The zoom of "전체 맞춤". A map of three hundred points is many times wider than it is tall: fitted to the
// width of the screen it was 259px high with the lower half of the screen empty. So the whole map is fitted
// only while that leaves it MAP_MIN_HEIGHT high (or its own height, if it is lower); past that it fills the
// height there is and scrolls sideways, along time. ``wide`` and ``tall``: the room of the box it is drawn in.
export const MAP_MIN_HEIGHT = 540;
export function fitZoom(box, wide, tall, least = 0.5) {
  const whole = Math.min(wide / box.width, tall / box.height);
  const readable = Math.min(tall, MAP_MIN_HEIGHT) / box.height;
  return Math.min(1, Math.max(least, whole, readable));
}
