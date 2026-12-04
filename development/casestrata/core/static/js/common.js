// What several screens share: the unlock dialog, the judgment dialog, the evidence dialog.
import * as api from "./api.js";
import { COMPLETENESS, TACTIC, coverageReason } from "./labels.js";
import { area, badge, choice, dialog, failure, field, h, kv, short, text, time, toast } from "./ui.js";

// A screen the case has nothing for (a case of cloud logs alone has no $MFT): its link stays where it is,
// marked and saying why, so the menu does not change shape from case to case.
export function screenAvailable(link, available, why) {
  link.classList.toggle("off", !available);
  if (available) { link.removeAttribute("aria-disabled"); link.removeAttribute("title"); return; }
  link.setAttribute("aria-disabled", "true");
  link.setAttribute("title", why);
}

export async function ensureUnlocked() {
  if (api.unlocked()) return true;
  await unlockDialog();
  return api.unlocked();
}

export function unlockDialog() {
  return new Promise((resolve) => {
    api.get("/api/unlock").then((status) => {
      const first = !status.has_passphrase;
      dialog(first ? "승인 암호구 정하기" : "잠금 해제", (body) => {
        const pass = text("passphrase", "", { type: "password", autocomplete: first ? "new-password" : "current-password",
                                              minlength: 12, required: true });
        const again = first ? text("again", "", { type: "password", autocomplete: "new-password", required: true }) : null;
        body.append(h("p", { class: "meta" }, first
          ? "사건의 승인 암호구를 정합니다(12자 이상). 디스크에 저장되지 않으며, 잃으면 이전 승인은 검증할 수 없게 됩니다."
          : "판정·채택·보고서 작성은 잠금 해제 뒤에 합니다. 15분 동안 쓰지 않으면 다시 잠깁니다."),
                    field("승인 암호구", pass));
        if (again) body.append(field("한 번 더", again));
        setTimeout(() => pass.focus(), 0);
        return () => ({ pass: pass.value, again: again ? again.value : pass.value });
      }, async ({ pass, again }) => {
        if (pass !== again) throw new Error("두 암호구가 다릅니다");
        if (first) await api.setup(pass); else await api.unlock(pass);
        toast("잠금을 풀었습니다");
        resolve(true);
      }, { ok: first ? "정하기" : "잠금 해제" });
      document.getElementById("dialog").addEventListener("close", () => resolve(api.unlocked()), { once: true });
    }).catch((e) => { failure(e); resolve(false); });
  });
}

const DECISION_TEXT = { accept: "채택(근거 인정)", reject: "기각", needs_more: "추가 조사", adopt: "채택",
                        unrelated: "무관", authorize: "승인", revoke: "철회" };

function units(review) {
  const items = review.digest_input.units || [];
  if (!items.length) return h("p", { class: "meta" }, "인용한 증거가 없습니다.");
  return h("ul", {}, items.map((u) => h("li", {}, h("span", { class: "mono" }, u.unit), " ",
    badge(u.basis === "observed" ? "원본 관측" : u.basis === "declared" ? "선언(내보내기)" : "근거 없음",
          u.basis === "observed" ? "ok" : "warn"),
    " ", badge(`스트림 ${u.streams.length} · ${u.worst}`), u.warnings.length ? badge(`경고 ${u.warnings.length}`, "warn") : null)));
}

function value(v) {
  if (v === null || v === undefined || v === "") return "-";
  return typeof v === "object" ? short(JSON.stringify(v), 400) : String(v);
}

// What the judgment dialog calls a target and its fields (digest.py ``_target``); a field not listed
// keeps its own name.
const TARGET_TEXT = { hypothesis: "가설", expectation: "기대 증거", candidate: "남은 후보", pin: "사실로 올린 증거",
                      annotation: "주석", chain: "킬체인", chain_step: "킬체인 단계", chain_link: "단계 사이 연결",
                      review_note: "교차 검토 의견", actor: "공격자", report: "보고서", reinterpretation: "다시 읽기",
                      evidence_root: "증거 폴더", source_manifest: "내보내기 선언", ingest_request: "적재 요청",
                      allowlist: "허용 목록" };
const FIELD_TEXT = {
  title: "제목", statement: "내용", status: "상태", status_reason: "상태 이유", parent: "상위 가설",
  expectations: "기대 증거", description: "설명", polarity: "있어야/없어야", template_id: "템플릿", params: "조건 값",
  predicate: "찾는 조건", kind: "종류", target: "대상", why: "근거", score_micro: "점수(백만분율)", cite: "인용",
  tag: "태그", note: "메모", comment: "의견", ioc_type: "IOC 종류", ioc_value: "IOC 값", name: "이름", steps: "단계",
  links: "연결", position: "순서", stage: "킬체인 단계", summary: "요약", chain: "킬체인", from: "앞 단계",
  to: "뒤 단계", basis: "근거 등급", rationale: "이유", notes: "의견", members: "구성원", snapshot_sha256: "스냅숏 해시",
  chain_head: "승인 체인 머리", record_sha256: "수사 기록 해시", host: "호스트", tz: "시간대", year: "연도",
  path: "경로", label: "라벨",
};

const STANCE_TEXT = { supports: "뒷받침", refutes: "반박", context: "맥락" };

// The target as the digest saw it (``target_body``): the judgment is drawn from this, not from the
// screen behind the dialog, which may be older (design spec 10.5 step 1).
function targetBody(seen) {
  const body = seen.target_body;
  const target = seen.digest_input.target;
  const rows = [["대상", h("span", {}, `${TARGET_TEXT[target.kind] || target.kind} `, h("span", { class: "mono" }, target.id))],
                ["판", String(target.rev)]];
  if (body && typeof body === "object") for (const [k, v] of Object.entries(body)) rows.push([FIELD_TEXT[k] || k, value(v)]);
  return kv(rows);
}

// The judgment screen. Every choice's review comes from one read (``decisions``), so switching the
// choice approves nothing the screen did not show. On 409 the dialog is drawn again from the new state.
export async function judge(args) {
  const { kind, id, title, decisions, proposal, needsReason = ["reject", "unrelated", "revoke"], onDone, notice,
          reauth = false } = args;   // reauth: a grant, which takes the passphrase again (design spec 10.2)
  if (!(await ensureUnlocked())) return;
  let reviews;
  try {
    reviews = (await api.get(`/api/review/${encodeURIComponent(kind)}/${encodeURIComponent(id)}`,
                             { decisions: decisions.join(","), proposal })).reviews;
  } catch (e) { failure(e); return; }
  const seen = reviews[decisions[0]];
  dialog(title, (body) => {
    const pick = choice("decision", decisions.map((d) => [d, DECISION_TEXT[d] || d]));
    const note = area("note", "", { placeholder: "판정 이유(기각·무관·철회는 필수)" });
    const digestLine = h("p", { class: "digest" }, `본 화면의 다이제스트 ${seen.view_digest}`);
    pick.addEventListener("change", () => { digestLine.textContent = `본 화면의 다이제스트 ${reviews[pick.value].view_digest}`; });
    const state = seen.state;
    if (notice) body.append(h("p", { class: "notice" }, notice));
    body.append(
      h("h3", {}, "판정할 대상"), targetBody(seen),
      kv([["지금 상태", state ? `${DECISION_TEXT[state.decision] || state.decision}${state.stale ? " (근거 바뀜)" : ""}` : "판정 없음"],
          ["인용", seen.digest_input.citations.map((c) => `${STANCE_TEXT[c.stance] || c.stance} ${c.cite}`).join("\n") || "없음"],
          ["사라진 인용", seen.orphans.length ? seen.orphans.join(", ") : "없음"]]),
      h("h3", {}, "근거가 속한 로그 단위"), units(seen),
      field("판정", pick), field("이유", note), digestLine);
    const pass = reauth ? text("passphrase", "", { type: "password", autocomplete: "current-password", required: true }) : null;
    if (pass) body.append(field("승인 암호구(다시 입력)", pass));
    return () => ({ decision: pick.value, note: note.value, passphrase: pass ? pass.value : null });
  }, async ({ decision, note, passphrase }) => {
    if (needsReason.includes(decision) && !note.trim()) throw new Error("이 판정에는 이유가 필요합니다");
    try {
      if (reauth) {
        await api.post("/api/approvals/grant", { target_kind: kind, target_id: id, decision, note: note || null, proposal,
                                                 passphrase }, reviews[decision].view_digest);
      } else {
        await api.approve(reviews[decision], { kind, id, decision, note: note || null, proposal });
      }
    } catch (e) {
      if (e.code === "E_DIGEST_MISMATCH") {
        document.getElementById("dialog").close();
        setTimeout(() => judge({ ...args, notice: "화면을 연 뒤 대상이 바뀌었습니다(409). 바뀐 내용을 다시 보고 판정하세요." }), 0);
        return;
      }
      throw e;
    }
    toast("판정을 기록했습니다");
    if (onDone) onDone();
  }, { ok: "판정 기록" });
}

export function revoke(kind, id, state, onDone) {
  return judge({ kind, id, title: "판정 철회", decisions: ["revoke"], proposal: { revokes: state.approval_uid }, onDone });
}

// One piece of evidence: its normalized fields and its raw record, with the person's actions.
export async function openEvidence(cite, { onChange } = {}) {
  let row = null;
  let raw = null;
  try {
    if (cite.startsWith("ev:")) {
      row = (await api.get(`/api/event/${encodeURIComponent(cite)}`)).row;
      raw = await api.get(`/api/raw/${encodeURIComponent(cite)}`, { limit: 65536 });
    } else if (cite.startsWith("fs:")) {
      row = (await api.get(`/api/file/${encodeURIComponent(cite)}`)).row;
    }
  } catch (e) { failure(e); return; }
  dialog(`증거 ${short(cite, 40)}`, (body) => {
    if (row && cite.startsWith("fs:")) {
      body.append(kv([["경로", row.path || row.name], ["호스트", row.host], ["사용 중", row.in_use ? "예" : "아니오(삭제)"],
                      ["$SI 생성", time(row.si_created_us)], ["$FN 생성", time(row.fn_created_us)],
                      ["$SI < $FN", row.si_lt_fn ? "예(타임스톰핑 의심)" : "아니오"], ["크기", row.size]]));
    } else if (row) {
      body.append(kv([["시각", `${time(row.ts_us)} (${row.tz_conf}, ${row.tz_basis})`], ["호스트", row.host],
                      ["아티팩트", `${row.artifact} / ${row.channel}`], ["출처", row.origin === "original" ? "원본" : row.origin],
                      ["요약", row.summary], ["계정", [row.actor_account, row.target_account].filter(Boolean).join(" → ")],
                      ["주소", [row.src_ip, row.dst_ip].filter(Boolean).join(" → ")], ["프로세스", row.process_name],
                      ["명령줄", row.command_line], ["규칙", (row.rules || []).join(", ")]]));
    }
    if (raw) {
      body.append(h("h3", {}, "원문"), h("pre", { class: "raw" }, raw.text));
      if (raw.clipped) body.append(h("p", { class: "meta" }, `원문 ${raw.size}바이트 중 앞부분만 보입니다.`));
    }
    body.append(
      h("div", { class: "node-actions" },
        h("button", { type: "button", class: "ghost small", onclick: () => pinDialog(cite, row, onChange) }, "지도에 사실로 올리기(핀)"),
        h("button", { type: "button", class: "ghost small", onclick: () => noteDialog(cite, onChange) }, "메모 · IOC")));
    return null;
  }, async () => {}, { ok: null });
}

export async function pinDialog(cite, row, onChange) {
  if (!(await ensureUnlocked())) return;
  dialog("핀 고정", (body) => {
    const title = text("title", row ? short(row.summary || "", 80) : "", { required: true });
    const tag = text("tag");
    const note = area("note");
    body.append(h("p", { class: "mono" }, cite), field("제목", title), field("태그", tag), field("메모", note));
    return () => ({ title: title.value, tag: tag.value || null, note: note.value || null });
  }, async (v) => {
    await api.post("/api/board/pins", { cite, ...v });
    toast("핀을 고정했습니다");
    if (onChange) onChange();
  });
}

// A record put on the attack's way: a step of a kill chain there is, or of a new one named here. It goes in by
// the board's writes as a person's step (unlocked, as every write), and the map draws the way again with it.
export const NEW_CHAIN = "__new__";
export function stepRequests(cite, v) {
  const step = { cite, title: v.title, stage: v.stage || null, technique: v.technique || null, summary: v.summary || null };
  if (v.chain !== NEW_CHAIN) return { chain: null, step: { chain_uid: v.chain, ...step } };
  return { chain: { name: v.name }, step };
}

export async function chainStepDialog(cite, { title = "" } = {}, onChange) {
  if (!(await ensureUnlocked())) return;
  const { chains } = await api.get("/api/board");
  // A new chain made by a try whose step was then refused (the session ran out, the record was gone): the
  // next try of the same dialog puts its step there, and makes no second chain of that name.
  const made = new Map();
  dialog("공격 경로에 추가", (body) => {
    const chain = choice("chain", [...chains.map((c) => [c.chain_uid, `${c.name} (${c.steps.length}단계)`]), [NEW_CHAIN, "새 킬체인"]]);
    const name = text("name", "", { maxlength: 200 });
    const named = field("새 킬체인 이름", name);
    const shown = () => named.classList.toggle("hidden", chain.value !== NEW_CHAIN);
    chain.addEventListener("change", shown);
    shown();
    const head = text("title", short(title || "", 120), { required: true });
    const stage = choice("stage", [["", "전술 미정"], ...Object.entries(TACTIC)]);
    const technique = text("technique", "", { placeholder: "T1114.003 (선택)", pattern: "T[0-9]{4}(\\.[0-9]{3})?" });
    const summary = area("summary");
    body.append(h("p", { class: "mono" }, cite), field("킬체인", chain), named, field("단계 제목", head),
      field("전술", stage), field("ATT&CK 기법 ID", technique), field("행위 요약(선택)", summary));
    return () => ({ chain: chain.value, name: name.value.trim(), title: head.value.trim(), stage: stage.value,
                    technique: technique.value.trim(), summary: summary.value.trim() });
  }, async (v) => {
    if (v.chain === NEW_CHAIN && !v.name) throw new Error("새 킬체인 이름을 적으세요");
    if (!v.title) throw new Error("단계 제목을 적으세요");
    const asked = stepRequests(cite, v);
    if (asked.chain) {
      if (!made.has(asked.chain.name)) made.set(asked.chain.name, (await api.post("/api/board/chains", asked.chain)).chain_uid);
      asked.step.chain_uid = made.get(asked.chain.name);
    }
    await api.post("/api/board/steps", asked.step);
    toast("공격 경로에 단계를 넣었습니다");
    if (onChange) onChange();
  }, { ok: "추가" });
}

export async function noteDialog(cite, onChange) {
  if (!(await ensureUnlocked())) return;
  dialog("메모 · 태그 · IOC", (body) => {
    const kind = choice("kind", [["comment", "메모"], ["tag", "태그"], ["ioc", "IOC"]]);
    const comment = area("comment");
    const tag = text("tag");
    const iocType = choice("ioc_type", [["ip", "IP"], ["domain", "도메인"], ["url", "URL"], ["sha256", "SHA-256"],
                                        ["md5", "MD5"], ["file_name", "파일 이름"], ["account", "계정"]]);
    const iocValue = text("ioc_value");
    body.append(h("p", { class: "mono" }, cite), field("종류", kind), field("메모", comment), field("태그", tag),
                field("IOC 종류", iocType), field("IOC 값", iocValue));
    return () => ({ kind: kind.value, comment: comment.value || null, tag: tag.value || null,
                    ioc_type: kind.value === "ioc" ? iocType.value : null, ioc_value: kind.value === "ioc" ? iocValue.value : null });
  }, async (v) => {
    await api.post("/api/board/annotations", { cite, ...v });
    toast("기록했습니다");
    if (onChange) onChange();
  });
}

export function citeLink(cite, opts) {
  return h("button", { type: "button", class: "ghost small mono", onclick: () => openEvidence(cite, opts) }, short(cite, 22));
}

// A page of rows with "next page" (keyset cursor) and the envelope's completeness.
// ``back``: {number, onPrev} where the screen keeps the pages it came through (the timeline, patch 9-2: a person
// following a run of events back up had no way but to start again from the first page)
export function pager(page, onNext, back = null) {
  return h("div", { class: "pager" },
    back && back.number > 1 ? h("button", { type: "button", class: "ghost small", onclick: back.onPrev }, "이전 쪽") : null,
    h("span", { class: "meta" }, `${back ? `${back.number}쪽 · ` : ""}${page.rows.length}건 표시 · 전체 ${page.total_kind === "exact" ? page.total + "건" :
      page.total_kind === "lower_bound" ? page.total + "건 이상" : "미상"} · 범위 ${COMPLETENESS[page.completeness] || page.completeness}`),
    page.has_more ? h("button", { type: "button", class: "ghost small", onclick: () => onNext(page.next_cursor) }, "다음 쪽") : null);
}

export function incomplete(page) {
  if (!page || page.completeness === "complete") return null;
  const reasons = [...new Set((page.reasons || []).map(coverageReason).filter(Boolean))].slice(0, 6).join(", ");
  return h("p", { class: "notice" }, page.completeness === "incomplete"
    ? `이 범위는 적재·파싱이 끝나지 않았거나 공백이 있습니다. 0건은 "없음"이 아닙니다. ${reasons}`
    : `이 범위의 로그 단위를 판단할 수 없습니다. ${reasons}`);
}

// The label a folder gets as an evidence root: its name, with what a lineage cannot hold made "_".
export function rootLabel(path) {
  const name = String(path || "").replace(/[\\/]+$/, "").split(/[\\/]/).pop() || "";
  const label = name.normalize("NFC").replace(/[^0-9A-Za-z가-힣._-]/g, "_").replace(/^[._]+|[._]+$/g, "").slice(0, 64);
  return label || "evidence";
}

// A case made on the home page (casestrata app): the person named its evidence folder there. On the first
// screen of the case they set the passphrase (or give it) and sign, once, that the folder is registered and
// read; the viewer's own engine then reads it. Asked once a page; "나중에" leaves it to the 실행 이력 screen.
let appAsked = false;
export async function appProposal() {
  if (appAsked || document.getElementById("dialog").open) return;
  let found, status;
  try {
    found = await api.get("/api/app");
    if (!found.app || !found.app.original || found.roots) { appAsked = true; return; }
    status = await api.get("/api/unlock");
  } catch { return; }
  if (appAsked || document.getElementById("dialog").open) return;
  appAsked = true;
  const first = !status.has_passphrase;
  const path = found.app.original;
  const label = rootLabel(path);
  dialog("증거 폴더 등록과 적재", (body) => {
    const pass = text("passphrase", "", { type: "password", autocomplete: first ? "new-password" : "current-password",
                                          minlength: 12, required: true });
    const again = first ? text("again", "", { type: "password", autocomplete: "new-password", required: true }) : null;
    body.append(
      kv([["원본 폴더", h("span", { class: "mono" }, path)], ["라벨", label],
          ["룰 폴더", (found.app.rules || []).join(", ") || "없음"]]),
      h("p", { class: "meta" }, "원본 폴더는 읽기만 합니다. 확인하면 이 폴더를 증거 루트로 등록하고 바로 적재를 시작합니다. "
        + "이 확인은 승인 체인에 서명으로 남고, 적재는 이 화면이 띄운 엔진이 합니다."),
      field(first ? "승인 암호구 정하기(12자 이상)" : "승인 암호구", pass));
    if (again) body.append(field("한 번 더", again));
    setTimeout(() => pass.focus(), 0);
    return () => ({ passphrase: pass.value, again: again ? again.value : pass.value });
  }, async ({ passphrase, again }) => {
    if (passphrase !== again) throw new Error("두 암호구가 다릅니다");
    if (!api.unlocked()) { if (first) await api.setup(passphrase); else await api.unlock(passphrase); }
    const proposal = { path, label, source_class: "collection", ingest: true };
    const seen = await api.review("evidence_root", label, "authorize", proposal);
    await api.post("/api/roots", { path, label, ingest: true, passphrase }, seen.view_digest);
    toast("등록과 적재를 시작합니다. 진행은 실행 이력에서 봅니다.");
  }, { ok: "등록하고 적재 시작" });
}

// The AI proposed an evidence folder (Phase E, E7): the person reads the path and confirms once with the
// passphrase, which also unlocks the screen. Registering and reading it then start together.
const asked = new Set();
export async function rootProposals() {
  let jobs;
  try { jobs = (await api.get("/api/mission", { limit: 1 })).jobs || []; } catch { return; }
  const job = jobs.find((j) => j.type === "register_root" && j.state === "awaiting_human" && !asked.has(j.job_uid));
  // one dialog serves every form: never replace one the person is filling in
  if (!job || document.getElementById("dialog").open) return;
  let status, seen;
  try {
    status = await api.get("/api/unlock");
    seen = (await api.get(`/api/review/job/${encodeURIComponent(job.job_uid)}`, { decisions: "authorize,reject" })).reviews;
  } catch (e) { failure(e); return; }   // not marked asked: the next round asks again
  // the person may have opened another form while the two reads were on their way
  if (document.getElementById("dialog").open || asked.has(job.job_uid)) return;
  asked.add(job.job_uid);
  const first = !status.has_passphrase;
  const p = job.params || {};
  dialog("AI가 증거 폴더를 적재하려 합니다", (body) => {
    const pass = text("passphrase", "", { type: "password", autocomplete: first ? "new-password" : "current-password",
                                          minlength: 12, required: true });
    const again = first ? text("again", "", { type: "password", autocomplete: "new-password", required: true }) : null;
    const decision = choice("decision", [["authorize", "이 폴더를 증거로 쓴다(등록하고 적재)"], ["reject", "거절"]]);
    const reason = area("note", "", { rows: 2, placeholder: "거절할 때만: 이유" });
    body.append(
      kv([["경로", h("span", { class: "mono" }, p.path)], ["라벨", p.label], ["수집 출처", p.note || "적지 않음"]]),
      h("p", { class: "meta" }, "원본 폴더는 읽기만 합니다. 이 확인은 승인 체인에 서명으로 남습니다."),
      field("결정", decision), field("거절 이유", reason),
      field(first ? "승인 암호구 정하기(12자 이상)" : "승인 암호구", pass));
    if (again) body.append(field("한 번 더", again));
    setTimeout(() => pass.focus(), 0);
    return () => ({ decision: decision.value, passphrase: pass.value, again: again ? again.value : pass.value,
                    note: reason.value.trim() || null });
  }, async ({ decision, passphrase, again, note }) => {
    if (passphrase !== again) throw new Error("두 암호구가 다릅니다");
    if (decision === "reject" && !note) throw new Error("거절 이유를 적어 주세요");
    if (!api.unlocked()) { if (first) await api.setup(passphrase); else await api.unlock(passphrase); }
    await api.post(`/api/jobs/${encodeURIComponent(job.job_uid)}/authorize`, { decision, passphrase, note },
                   seen[decision].view_digest);
    toast(decision === "authorize" ? "등록과 적재를 시작합니다" : "거절했습니다");
  }, { ok: "확인" });
}
