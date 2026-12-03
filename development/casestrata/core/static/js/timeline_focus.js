// Which stretch of time the timeline opens on. The first and the last event of a case can be years apart for
// reasons that are no part of it (the build time inside a program file is an event of 2008): drawn from the
// first to the last, a case of three days was one bar in a chart twelve years wide. The dense stretch is the
// run of hours with no gap longer than ``GAP_US`` that holds most of the events; what lies outside is counted
// and said, and one click away. Pure: the lane counts in, a range out.
export const HOUR = 3_600_000_000;
export const DAY = 24 * HOUR;
export const GAP_US = 7 * DAY;     // a longer silence than this ends a stretch
const MOST = 0.5;                  // a stretch is the dense one when it holds more than this share of the events

// bucket (the start of an hour, microseconds) -> events of all lanes; events without a time are in no bucket
export function buckets(items) {
  const out = new Map();
  for (const item of items || []) {
    const bucket = item.key[item.key.length - 1];
    if (bucket === null || bucket === undefined) continue;
    out.set(bucket, (out.get(bucket) || 0) + item.count);
  }
  return out;
}

const side = (found) => (found.count ? found : null);

// The dense stretch: {from_us, to_us (the end of its last hour), inside, total, before, after}; ``before`` and
// ``after`` are what lies outside ({count, from_us, to_us}) or null. null when there is no event with a time, or
// when no stretch holds most of them (a log scattered over months: nothing is folded).
export function dense(items) {
  const counts = buckets(items);
  const times = [...counts.keys()].sort((a, b) => a - b);
  if (!times.length) return null;
  const runs = [];
  for (const t of times) {
    const last = runs[runs.length - 1];
    if (last && t - last.to <= GAP_US) { last.to = t; last.count += counts.get(t); }
    else runs.push({ from: t, to: t, count: counts.get(t) });
  }
  const total = runs.reduce((sum, run) => sum + run.count, 0);
  const best = runs.reduce((a, b) => (b.count > a.count ? b : a));
  if (best.count <= total * MOST && runs.length > 1) return null;
  const before = { count: 0, from_us: null, to_us: null }, after = { count: 0, from_us: null, to_us: null };
  for (const run of runs) {
    if (run === best) continue;
    const where = run.to < best.from ? before : after;
    where.count += run.count;
    where.from_us = where.from_us === null ? run.from : Math.min(where.from_us, run.from);
    where.to_us = where.to_us === null ? run.to + HOUR : Math.max(where.to_us, run.to + HOUR);
  }
  return { from_us: best.from, to_us: best.to + HOUR, inside: best.count, total, before: side(before), after: side(after) };
}

// The end of the last hour of the case that has an event (of any lane), or null when no event has a time.
// Corrupt far-future timestamps (e.g. a 2090 PE header date) are ignored when any non-future bucket exists
// (allowing one day of clock skew ahead of ``nowUs``).
export function latest(items, nowUs = Date.now() * 1000) {
  const cutoff = nowUs + DAY;
  let last = null;
  let any = null;
  for (const bucket of buckets(items).keys()) {
    if (any === null || bucket > any) any = bucket;
    if (bucket <= cutoff && (last === null || bucket > last)) last = bucket;
  }
  const picked = last !== null ? last : any;
  return picked === null ? null : picked + HOUR;
}

// The range a preset stands for; null is everything. "last" is counted back from the last hour of the case
// that has an event, not from today: the evidence is of when it was collected. Not from the end of the dense
// stretch either: a case of two waves of the same size has none (and the presets did nothing), and when an
// attacker came back two weeks after the stretch, "the last 24 hours" left the return out.
export function range(period, items, custom = null, nowUs = Date.now() * 1000) {
  if (period === "custom") return custom && (custom.from_us || custom.to_us) ? custom : null;
  if (period === "all") return null;
  if (period === "last24" || period === "last7") {
    const end = latest(items, nowUs);
    return end === null ? null : { from_us: end - (period === "last24" ? DAY : 7 * DAY), to_us: end };
  }
  const found = dense(items);
  return found ? { from_us: found.from_us, to_us: found.to_us } : null;
}
