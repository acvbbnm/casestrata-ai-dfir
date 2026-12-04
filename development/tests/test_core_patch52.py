"""Patch 5-2 (2026-12-03), what the second alpha test of an O365 business email compromise case found besides
the screens (tests/js/ux_overhaul.test.mjs): the AI asked for a raw record in 1,162 of 1,284 calls because the
summaries of the unified audit log left out what a BEC turns on; a kill chain step saved without a technique
was a card "기법 미지정" nobody was asked to fill; and the sealed report left the timeline "(작성 전)", put two
chains of one attacker in one table with no technique, and named the tenant by a GUID alone."""
from __future__ import annotations

import html
import json
from contextlib import closing

import orjson
import pytest

from casestrata.core import board, connect, docx, normalize, report
from casestrata.core.mcp_server import RAW_BATCH, TECHNIQUE_MISSING, Server
from casestrata.core.parsers.cloud_more import M365UalParser, ual_detail
from casestrata.core.store import query as store_query
from query_case import SECOND, T0, Case, reader, rec
from test_core_cloud_memory import norm, parsed, records
from test_core_report_hardening import SEAL, document, text_of

NORM = normalize.default()
TENANT = "0873ee4d-6c2f-4b11-9a3e-5d1f00c0ffee"

# --- the summaries of the unified audit log --------------------------------------------------------------

ACCESS = {"CreationTime": "2026-04-16T09:00:00", "Id": "u1", "Operation": "MailItemsAccessed", "OrganizationId": TENANT,
          "UserId": "ceo@dutch.onmicrosoft.com", "Workload": "Exchange", "ClientIP": "203.0.113.7",
          "ClientAppId": "00000002-0000-0ff1-ce00-000000000000", "SessionId": "a1b2c3d4-9999-8888-7777-666655554444",
          "OperationProperties": [{"Name": "MailAccessType", "Value": "Bind"}, {"Name": "IsThrottled", "Value": "False"}],
          "Folders": [{"Path": "\\Inbox", "FolderItems": [{"Id": "1"}, {"Id": "2"}]}, {"Path": "\\Sent Items",
                                                                                       "FolderItems": [{"Id": "3"}]}]}
RULE = {"CreationTime": "2026-04-16T09:05:00", "Id": "u2", "Operation": "New-InboxRule", "OrganizationId": TENANT,
        "UserId": "ceo@dutch.onmicrosoft.com", "Workload": "Exchange", "ClientIP": "203.0.113.7", "ObjectId": "ceo\\..",
        "Parameters": [{"Name": "Name", "Value": ".."}, {"Name": "ForwardTo", "Value": "evil@mail.example"},
                       {"Name": "SubjectContainsWords", "Value": "invoice;payment"}, {"Name": "MoveToFolder", "Value": "RSS Feeds"},
                       {"Name": "MarkAsRead", "Value": "True"}]}
TRANSPORT = {"CreationTime": "2026-04-16T09:06:00", "Id": "u3", "Operation": "New-TransportRule", "OrganizationId": TENANT,
             "UserId": "admin@dutch.onmicrosoft.com", "Workload": "Exchange",
             "Parameters": [{"Name": "Name", "Value": "copy all"}, {"Name": "BlindCopyTo", "Value": "evil@mail.example"}]}
SEND = {"CreationTime": "2026-04-16T09:10:00", "Id": "u4", "Operation": "Send", "OrganizationId": TENANT,
        "UserId": "ceo@dutch.onmicrosoft.com", "Workload": "Exchange", "ClientIP": "203.0.113.7",
        "ClientAppId": "app-1", "SessionId": "s9s9s9s9-0000", "Item": {"Subject": "Urgent wire", "Attachments": "inv.pdf (2048b)"}}
GRANT = {"CreationTime": "2026-04-16T09:12:00", "Id": "u5", "Operation": "Add-MailboxPermission", "OrganizationId": TENANT,
         "UserId": "admin@dutch.onmicrosoft.com", "Workload": "Exchange", "ObjectId": "ceo",
         "Parameters": [{"Name": "Identity", "Value": "ceo"}, {"Name": "User", "Value": "evil@dutch.onmicrosoft.com"},
                        {"Name": "AccessRights", "Value": "FullAccess"}]}
CONSENT = {"CreationTime": "2026-04-16T09:15:00", "Id": "u6", "Operation": "Add delegated permission grant.",
           "OrganizationId": TENANT, "UserId": "ceo@dutch.onmicrosoft.com", "Workload": "AzureActiveDirectory",
           "ObjectId": "EvilApp", "Target": [{"ID": "ServicePrincipal_1234", "Type": 2}],
           "ModifiedProperties": [{"Name": "DelegatedPermissionGrant.Scope", "NewValue": "Mail.Read Mail.Send", "OldValue": ""},
                                  {"Name": "DelegatedPermissionGrant.ConsentType", "NewValue": "AllPrincipals", "OldValue": ""}]}
ROLE = {"CreationTime": "2026-04-16T09:16:00", "Id": "u7", "Operation": "Add member to role.", "OrganizationId": TENANT,
        "UserId": "admin@dutch.onmicrosoft.com", "Workload": "AzureActiveDirectory", "ObjectId": "evil@dutch.onmicrosoft.com",
        "ModifiedProperties": [{"Name": "Role.DisplayName", "NewValue": "Global Administrator", "OldValue": ""}]}


def test_what_a_bec_turns_on_is_in_the_line_of_each_kind_of_record():
    assert ual_detail(ACCESS) == ("방식 Bind · 앱 00000002-0000-0ff1-ce00-000000000000 · 세션 a1b2c3d4 · "
                                  "폴더 2개(\\Inbox, \\Sent Items) · 항목 3개")
    rule = ual_detail(RULE)
    for part in ("규칙 ..", "전달 evil@mail.example", "제목 낱말 invoice;payment", "이동 RSS Feeds", "읽음 표시 True"):
        assert part in rule, part
    assert ual_detail(TRANSPORT) == "규칙 copy all · 숨은 참조 evil@mail.example"
    assert ual_detail(SEND) == "제목 Urgent wire · 첨부 inv.pdf (2048b) · 앱 app-1 · 세션 s9s9s9s9"
    assert ual_detail(GRANT) == "대상 ceo · 받는 계정 evil@dutch.onmicrosoft.com · 권한 FullAccess"
    consent = ual_detail(CONSENT)
    assert "동의 유형 AllPrincipals" in consent and "범위 Mail.Read Mail.Send" in consent and "대상 ID ServicePrincipal_1234" in consent
    assert ual_detail(ROLE) == "역할 Global Administrator"
    assert ual_detail({"Operation": "UserLoggedIn"}) is None
    # an operation none of the sets holds: what it says was changed or searched for (no line always "-")
    update = {"Operation": "Update user.", "Target": [{"ID": "User_1", "Type": 2}],
              "ModifiedProperties": [{"Name": "StrongAuthenticationMethod", "NewValue": "[]", "OldValue": "[1]"}]}
    assert ual_detail(update) == "변경 StrongAuthenticationMethod [] · 대상 ID User_1"
    assert ual_detail({"Operation": "SearchQueryInitiatedExchange", "QueryText": "invoice"}) == "질의 invoice"
    assert ual_detail({"Operation": "MailItemsAccessed"}) is None            # a record with none of them says none
    long = ual_detail({**RULE, "Parameters": [{"Name": "BodyContainsWords", "Value": "w" * 5000}]})
    assert len(long) <= 400 and long.endswith("…")


def test_the_summary_an_ai_reads_carries_the_line():
    data = b"\n".join(orjson.dumps(r) for r in (ACCESS, RULE, SEND, GRANT, CONSENT, {**ACCESS, "Folders": None,
                                                                                    "OperationProperties": None,
                                                                                    "ClientAppId": None, "SessionId": None}))
    access, rule, send, grant, consent, bare = records(parsed(M365UalParser(), data, "root:c/m365/audit.json"))
    got, _ = norm(access, "m365")
    # the action is a keyword: kept in lower case
    assert got.summary.startswith("메일 접근 mailitemsaccessed 계정 ceo@dutch.onmicrosoft.com 출발 203.0.113.7 · 방식 Bind")
    assert got.attrs["cloud_detail"].startswith("방식 Bind")
    assert "전달 evil@mail.example" in norm(rule, "m365")[0].summary
    assert "제목 Urgent wire" in norm(send, "m365")[0].summary
    got, kind = norm(grant, "m365")
    assert (got.event_type, kind) == ("account_changed", "account")          # a mailbox delegated is an account change
    assert got.summary.startswith("메일함 권한 부여 add-mailboxpermission") and "권한 FullAccess" in got.summary
    assert "AllPrincipals" in norm(consent, "m365")[0].summary
    assert norm(bare, "m365")[0].summary.endswith(" · -")                    # nothing to add: the mark of nothing


# --- MCP: a technique asked for, raw records many at a time ------------------------------------------------

@pytest.fixture
def case(tmp_path):
    made = Case(tmp_path)
    made.stream([rec(str(i), at=T0 + i * SECOND, fields={"m": f"alpha {'x' * 3000} {i}"}) for i in range(30)])
    yield made
    made.close()


@pytest.fixture
def server(case):
    with closing(Server(case.dir)) as made:
        made.handle({"jsonrpc": "2.0", "id": 0, "method": "initialize",
                     "params": {"clientInfo": {"name": "test", "version": "1"}}})
        yield made


def call(server, tool, **arguments):
    reply = server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                           "params": {"name": tool, "arguments": arguments}})
    result = reply["result"]
    return json.loads(result["content"][0]["text"]), result["isError"]


def cites(case, n):
    with reader(case) as ev:
        return [r["cite"] for r in store_query.select_events(ev, limit=n).rows]


def test_a_step_without_a_technique_is_saved_and_the_ai_is_asked_to_fill_it(server, case):
    first, second = cites(case, 2)
    chain, _ = call(server, "draft_chain", name="침입")
    body, error = call(server, "draft_step", chain_uid=chain["chain_uid"], cite=first, title="규칙 생성", stage="collection")
    assert not error and body["step_uid"] and body["hint"] == TECHNIQUE_MISSING and "edit_step" in body["hint"]
    body, error = call(server, "draft_step", chain_uid=chain["chain_uid"], cite=second, title="전달", technique="T1114.003")
    assert not error and "hint" not in body


def test_raw_records_are_given_many_at_a_time_in_the_budget_and_what_did_not_fit_is_named(server, case):
    keys = cites(case, 25)
    body, error = call(server, "get_raw", cites=keys[:3] + ["ev:" + "0" * 32])
    assert not error and body["untrusted_evidence"] is True
    assert [r["cite"] for r in body["raws"]] == keys[:3] + ["ev:" + "0" * 32]
    assert all("alpha" in r["text"] for r in body["raws"][:3])
    assert body["raws"][3]["error"] == "E_NOT_FOUND"                       # one key that names nothing loses no other
    assert body["not_returned"] == [] and body["next"] is None
    small, _ = call(server, "get_raw", cites=keys[:RAW_BATCH], max_bytes=8192)
    given = [r["cite"] for r in small["raws"]]
    assert given and small["not_returned"] == keys[len(given):RAW_BATCH] and small["not_returned"]
    assert len(json.dumps(small, ensure_ascii=False).encode()) <= 8192 + 512
    assert "not_returned" in small["next"]
    one, _ = call(server, "get_raw", cite=keys[0])                          # one record: as it always was
    assert one["cite"] == keys[0] and "raws" not in one
    for wrong in ({"cites": keys[:RAW_BATCH + 1]}, {"cites": []}, {"cite": keys[0], "cites": keys[:2]}, {},
                  {"cites": keys[:2], "offset": 10}):
        body, error = call(server, "get_raw", **wrong)
        assert error and body["code"] == "E_INVALID_PARAMS", wrong


# --- the sealed report ------------------------------------------------------------------------------------

@pytest.fixture
def bare(tmp_path):
    made = Case(tmp_path)
    yield made
    made.close()


def report_case(case):
    account = {"event_code": "New-InboxRule", "outcome": "success", "actor_account": "ceo@dutch.onmicrosoft.com"}
    case.stream([rec("a", host=TENANT, at=T0 + 60 * SECOND, columns=account),
                 rec("b", host=TENANT, at=T0, columns=account),
                 rec("c", host=TENANT, at=T0 + 3600 * SECOND, columns={**account, "actor_account": "cfo@dutch.onmicrosoft.com"}),
                 rec("d", host=TENANT, at=T0 + 7200 * SECOND, columns={**account, "actor_account": "cfo@dutch.onmicrosoft.com"})])
    with reader(case) as ev:
        rows = {r["cite"]: r for r in store_query.select_events(ev).rows}
    by_time = sorted(rows, key=lambda k: rows[k]["ts_us"])
    with reader(case) as ev, closing(connect.open_analysis(case.dir, "mcp")) as an:
        april = board.chain(an, "4월 침입", origin="human")
        june = board.chain(an, "6월 침입", origin="human")
        board.add_step(an, ev, april, by_time[1], "받은편지함 규칙", stage="collection", technique="T1114.003", origin="human")
        board.add_step(an, ev, april, by_time[0], "첫 로그인", stage="initial_access", origin="human")
        board.add_step(an, ev, june, by_time[2], "다시 들어옴", stage="initial_access", technique="T1078.004", origin="human")
        drafts = board.chain(an, "AI 초안")              # the AI adds no step to a chain a person made
        board.add_step(an, ev, drafts, by_time[3], "AI가 본 발송", stage="exfiltration")    # not adopted
    return by_time


def built(case):
    with reader(case) as ev, closing(connect.open_analysis(case.dir, "viewer")) as an:
        return report.build(ev, an)


def test_the_report_has_the_chains_by_name_the_timeline_in_time_order_and_the_tenant_by_its_domain(bare):
    by_time = report_case(bare)
    body = built(bare)
    assert [(c["name"], [s["title"] for s in c["steps"]]) for c in body["kill_chains"]] == [
        ("4월 침입", ["받은편지함 규칙", "첫 로그인"]), ("6월 침입", ["다시 들어옴"])]
    assert [s["title"] for s in body["timeline"]] == ["첫 로그인", "받은편지함 규칙", "다시 들어옴", "AI가 본 발송"]
    assert [s["adopted"] for s in body["timeline"]] == [True, True, True, False]
    assert body["timeline"][0]["where"] == f"{TENANT} (dutch.onmicrosoft.com)"
    host = next(i for i in body["impact"] if i["kind"] == "host")
    assert host["value"] == TENANT and host["display"] == f"{TENANT} (dutch.onmicrosoft.com)"
    assert not any("display" in i for i in body["impact"] if i["kind"] != "host")
    assert body["timeline"][0]["cite"] == by_time[0]

    rows = docx.timeline_rows(body)
    assert rows[0] == (docx.utc_text(T0, "Z"), f"{TENANT} (dutch.onmicrosoft.com)", "최초 침투", "첫 로그인", by_time[0])
    assert rows[-1][3] == "AI가 본 발송 (AI 초안)"
    markdown, page = report.render_markdown(body), html.unescape(report.render_html(body))
    word = text_of(document(docx.report(body, SEAL)))
    timeline_title = next(s["title"] for s in body["sections"] if s["id"] == docx.TIMELINE_SECTION)
    for text in (markdown, page, word):
        assert docx.TIMELINE_NOTE in text and "첫 로그인" in text and "(dutch.onmicrosoft.com)" in text
        assert docx.CLOUD_IP_NOTE in text
    assert markdown.split(f"## {timeline_title}")[1].split("##")[0].count("| ") >= 4
    assert "(작성 전)" not in word.split(timeline_title)[1].split("4.")[0]
    for part in ("킬체인: 4월 침입", "킬체인: 6월 침입", "기법(ATT&CK)", "T1114.003", "T1078.004"):
        assert part in word, part
    assert word.index("킬체인: 4월 침입") < word.index("받은편지함 규칙", word.index("킬체인: 4월 침입")) < word.index("킬체인: 6월 침입")
    assert "AI가 본 발송" not in word.split("공격자별 킬체인")[1].split("영향 범위")[0], "a draft is no adopted step"


def test_a_written_timeline_is_the_one_written_and_a_report_sealed_before_reads_as_it_did(bare):
    case = bare
    report_case(case)
    body = built(case)
    for section in body["sections"]:
        if section["id"] == docx.TIMELINE_SECTION:
            section["body"] = "09:00 첫 로그인"
    assert docx.TIMELINE_NOTE not in report.render_markdown(body)
    assert "09:00 첫 로그인" in text_of(document(docx.report(body, SEAL)))
    old = {k: v for k, v in built(case).items() if k not in ("kill_chains", "timeline", "cloud_hosts")}
    for item in old["impact"]:
        item.pop("display", None)
    word = text_of(document(docx.report(old, SEAL)))
    assert "(작성 전)" in word and "킬체인:" not in word                      # as such a seal was made
    assert docx.CLOUD_IP_NOTE not in word


def test_a_tenant_is_named_only_by_the_one_domain_its_accounts_share():
    # patch 6-1: every account of one domain, and one tenant among the hosts (an outside onmicrosoft.com
    # domain among several was taken for the victim's)
    item = lambda kind, value: {"kind": kind, "value": value}
    host = item("host", TENANT)
    assert report.tenant_of([item("account", "a@x.onmicrosoft.com"), item("account", "b@partner.com"), host]) is None
    assert report.tenant_of([item("account", "a@x.com"), item("account", "b@y.com"), host]) is None
    # patch 9-3: two accounts of one domain alone, without the case, name no tenant (two guests of one partner)
    assert report.tenant_of([item("account", "a@x.com"), item("account", "b@X.com"), host]) is None
    assert report.tenant_of([item("account", "a@x.com"), item("account", "b@X.com")]) is None      # no tenant host
    assert report.tenant_of([item("account", "alice"), host]) is None
    assert report.tenant_label(TENANT, "x.com") == f"{TENANT} (x.com)"
    assert report.tenant_label("ws01", "x.com") == "ws01" and report.tenant_label(TENANT, None) == TENANT
