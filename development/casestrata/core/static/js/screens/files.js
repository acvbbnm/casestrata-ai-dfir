// 5. 파일시스템: $MFT rows, deleted files, the four $SI times, $SI < $FN (timestomping).
import * as api from "../api.js";
import { citeLink, incomplete, pager, pinDialog } from "../common.js";
import { badge, choice, clear, clipped, field, h, table, text, time } from "../ui.js";

let filter = {};
let cursor = null;

export default async function render(root) {
  const refresh = () => render(root);
  const page = await api.get("/api/files", { filter, cursor, limit: 100 });
  const name = text("name", (filter.names || []).join(","), { placeholder: "파일 이름(쉼표)" });
  const path = text("path", filter.path_contains || "", { placeholder: "경로 일부" });
  const state = choice("state", [["", "전체"], ["deleted", "삭제된 것"], ["stomped", "$SI < $FN"], ["usec", "초 미만 0"]],
                       filter.in_use === false ? "deleted" : filter.stomped ? "stomped" : filter.usec_zero ? "usec" : "");
  const apply = () => {
    filter = { names: name.value ? name.value.split(",").map((s) => s.trim()).filter(Boolean) : undefined,
               path_contains: path.value || undefined, in_use: state.value === "deleted" ? false : undefined,
               stomped: state.value === "stomped" ? true : undefined, usec_zero: state.value === "usec" ? true : undefined };
    cursor = null;
    refresh();
  };
  // No row and nothing asked for: is it that the case has no file-system evidence at all (a case of cloud
  // logs alone)? Said as that, not as a search that found nothing.
  const asked = Object.values(filter).some((v) => v !== undefined);
  const none = !page.rows.length && !asked && !cursor
    && Number((await api.get("/api/overview")).file_sources) === 0;
  clear(root,
    h("div", { class: "toolbar" }, field("이름", name), h("div", { class: "grow" }, field("경로", path)), field("상태", state),
      h("button", { type: "button", onclick: apply }, "검색")),
    incomplete(page),
    none ? h("p", { class: "notice" }, "이 사건에는 $MFT·$J 증거가 없습니다(클라우드 로그나 내보낸 로그만 있는 사건). "
      + "디스크 이미지나 $MFT, $J를 증거 루트에 넣어 적재하면 여기에 파일의 이름과 시각이 나옵니다.") : null,
    // the same path on two machines is two files: whose disk a row is of comes first
    table([{ title: "호스트", render: (r) => r.host || "(호스트 미상)" },
           { title: "경로", render: (r) => clipped(r.path || r.name, 80) },
           { title: "상태", render: (r) => [r.in_use ? null : badge("삭제", "bad"), r.si_lt_fn ? badge("$SI<$FN", "warn") : null,
                                             r.usec_zero ? badge("초 미만 0") : null] },
           { title: "$SI 생성", render: (r) => h("span", { class: "mono" }, time(r.si_created_us)) },
           { title: "$SI 수정", render: (r) => h("span", { class: "mono" }, time(r.si_modified_us)) },
           { title: "$FN 생성", render: (r) => h("span", { class: "mono" }, time(r.fn_created_us)) },
           { title: "크기", key: "size" }, { title: "인용", render: (r) => citeLink(r.cite) },
           { title: "", render: (r) => h("button", { type: "button", class: "ghost small",
               onclick: () => pinDialog(r.cite, { summary: r.path || r.name }) }, "핀") }],
          page.rows, { empty: "$MFT 행이 없습니다." }),
    pager(page, (next) => { cursor = next; refresh(); }));
}
