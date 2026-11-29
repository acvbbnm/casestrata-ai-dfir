// 5. 파일시스템: $MFT rows, deleted files, the four $SI times, $SI < $FN (timestomping).
import * as api from "../api.js";
import { citeLink, incomplete, pager, pinDialog } from "../common.js";
import { badge, choice, clear, field, h, short, table, text, time } from "../ui.js";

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
  clear(root,
    h("div", { class: "toolbar" }, field("이름", name), h("div", { class: "grow" }, field("경로", path)), field("상태", state),
      h("button", { type: "button", onclick: apply }, "검색")),
    incomplete(page),
    table([{ title: "경로", render: (r) => short(r.path || r.name, 80) },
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
