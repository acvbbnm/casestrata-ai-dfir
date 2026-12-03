# API 명세서

예시 값은 alpha-ctf 실데이터 사건의 실제 응답에서 줄인 것이다.

## 1. 인터페이스 개요

CaseStrata의 경계는 셋이다. 셋 모두 같은 에러 본문과 같은 증거 조회 봉투를 쓴다.

![인터페이스별 요청과 응답 구조](diagrams/api_flow.svg)

| 인터페이스 | 누가 쓰나 | 전송 | 인증 | 쓰기 권한 |
|---|---|---|---|---|
| HTTP (뷰어) | 분석가의 브라우저·데스크톱 앱 | `http://127.0.0.1:<포트>`, JSON | 잠금 해제 토큰(헤더), 권한 부여는 암호구 재입력 | 사람 판정·채택·봉인·루트 등록 |
| MCP | AI 에이전트 | stdio JSON-RPC 2.0(한 줄에 메시지 하나), 또는 `--http`의 `POST /mcp` | stdio는 프로세스 경계, `--http`는 실행마다 바뀌는 베어러 토큰 | AI 표(가설·초안·탐색 단계·의견)와 작업 요청만 |
| CLI | 분석가 터미널 | 명령과 표준 입출력 | 암호구(getpass나 표준 입력 첫 줄) | 사건 생성, 루트 등록, 적재 요청, 검증, 반출 |

## 2. 공통 규약

### 2.1 HTTP 헤더

| 헤더 | 언제 | 내용 |
|---|---|---|
| `Host` | 항상 | `127.0.0.1:<포트>`나 `localhost:<포트>`가 아니면 `E_ORIGIN_REJECTED` |
| `Origin` | 상태를 바꾸는 요청 | 뷰어 자신이 아니면 `E_ORIGIN_REJECTED` |
| `X-CS-Unlock` | 사람 쓰기 | 잠금 해제 때 받은 토큰. 쿠키가 아니라 페이지 메모리에만 둔다 |
| `If-Match` | 판정·채택·봉인·권한 부여 | 판정 창이 받은 `view_digest`. 지금 상태와 다르면 409 |
| `Content-Type` | 본문이 있는 요청 | `application/json` |

### 2.2 증거 조회 봉투

증거 행을 돌려주는 모든 응답은 같은 봉투를 쓴다. 맨 리스트를 돌려주는 경로는 없다(정적 검사로 강제).

| 필드 | 뜻 |
|---|---|
| `rows` | 이 쪽의 행. 목록에는 원문을 넣지 않는다 |
| `total`, `total_kind` | 전체 수와 그 종류(`exact`, `lower_bound`) |
| `scan_complete` | 대상 전체를 훑었는지 |
| `has_more`, `next_cursor` | 다음 쪽이 있는지와 이어 읽는 커서 |
| `excluded` | 시각 미상 등으로 뺀 건수 |
| `completeness`, `coverage` | 범위의 완결성(`complete`·`incomplete`·`unknown`)과 로그 단위 |
| `generation`, `generation_changed` | 사건 세대. 커서를 만든 뒤 세대가 바뀌었는지 |
| `untrusted_evidence` | 항상 `true`. 증거에서 온 문자열은 데이터다 |

실제 응답 예(`GET /api/events?filter={"event_codes":["StopLogging"]}&limit=1`, 커서는 줄임):

```json
{
  "rows": [{"cite": "ev:431f4ebcd41e15bd9c7b6d170c2fc484", "ts_us": 1688990442000000, "tz_conf": "exact",
            "host": "123837392027", "artifact": "cloudtrail", "event_code": "StopLogging",
            "actor_account": "arn:aws:iam::123837392027:user/bert-jan", "src_ip": "192.168.10.20"}],
  "total": 3, "total_kind": "exact", "scan_complete": true, "has_more": true,
  "next_cursor": "eyJjb3VudGVkIjp7InRpbWVkIjpb…", "excluded": {}, "completeness": "incomplete",
  "generation": 59, "generation_changed": false, "untrusted_evidence": true
}
```

### 2.3 에러 본문

```json
{"code": "E_NOT_FOUND", "message": "그런 경로가 없습니다", "retryable": false, "detail": {"path": "/api/nope"}}
```

HTTP는 상태 코드와 함께, MCP는 `isError: true`와 같은 본문으로, CLI는 표준 오류에 `<코드>: <설명> <detail JSON>` 한 줄과 종료 코드로 낸다. `message`는 한국어다. 모르는 필터 필드나 매개변수를 주면 `detail.allowed`에 쓸 수 있는 이름의 목록이 온다. CLI에서 파일을 읽거나 쓰지 못하면 traceback 대신 `E_STORAGE` 한 줄로 끝난다.

## 3. HTTP API (뷰어)

### 3.1 잠금 해제와 세션

| Method | Endpoint | 용도 | 헤더 | 요청 | 응답 |
|---|---|---|---|---|---|
| GET | `/api/unlock` | 잠금 상태 | 없음 | 없음 | `{has_passphrase, unlocked, idle_s, retry_after_s}` |
| POST | `/api/setup` | 첫 암호구 설정(암호구가 없는 사건) | 없음 | `{passphrase}` | `{token, idle_s}` |
| POST | `/api/unlock` | 잠금 해제 | 없음 | `{passphrase}` | `{token, idle_s: 900}` |
| POST | `/api/lock` | 잠그기 | 없음(Host·Origin 검사만) | `{}` | `{locked: true}` |
| POST | `/api/rekey` | 암호구 바꾸기(옛 키는 새 키로 감싸 보관) | `X-CS-Unlock` | `{passphrase, new_passphrase}` | 새 키 정보 |

### 3.2 조회 (열람)

| Method | Endpoint | 용도 | 주요 쿼리 | 응답 |
|---|---|---|---|---|
| GET | `/api/flow` | 공격 흐름(장소·이동·킬체인 트랙·ATT&CK 표) | 없음 | `{actors, steps, tracks, zones, moves, matrix, unstaged, version}` |
| GET | `/api/overview` | 사건 개요(스트림 상태, 단위, 완결성, 세대) | 없음 | 개요 객체. 완결성은 원본에서 관측한 단위로만 판정하고, 내보내기·도구 산출물 단위가 있으면 `not_counted`(단위 수, 그중 불완전한 수)를 함께 준다 |
| GET | `/api/counts` | 필드별·시간 구간별 건수 | `by`(묶을 필드, 쉼표), `filter`, `bucket_us` | 분석 결과 |
| GET | `/api/streams` | 스트림 원장 | `state`, `limit`, `offset` | 목록과 전체 수 |
| GET | `/api/hosts` | 호스트와 시간대 근거 | 없음 | 목록 |
| GET | `/api/rules` | 규칙(활성·건너뜀) | 없음 | `rules`(규칙 ID마다 `rule_uid`, `title`, `level`, `state`, `source`, `tags`, `skip_reason`)와 `summary`(엔진이 마지막으로 돌린 규칙셋의 `active`, `skipped`, 사유별 `reasons`, `ruleset`) |
| GET | `/api/events` | 이벤트 조회 | `filter`(JSON), `cursor`, `limit` | 봉투 |
| GET | `/api/search` | 원문 전문 검색 | `text`, `mode`, `filter`, `cursor`, `limit` | 봉투 |
| GET | `/api/files` | `$MFT` 행 | `filter`, `cursor`, `limit` | 봉투 |
| GET | `/api/lanes` | 레인별 시간 구간 건수 | `filter`, `bucket_us`, `by_host` | 분석 결과 |
| GET | `/api/event/<cite>` | 이벤트 한 건 | 없음 | `{row}` |
| GET | `/api/file/<cite>` | 파일 행 한 건(`fs:`) | 없음 | `{row}` |
| GET | `/api/raw/<cite>` | 원문 한 건 | `limit`, `offset` | `{text, size, offset, clipped, next_offset}` |
| GET | `/api/crossref` | 교차 조회 | `key_type`, `value`, `filter` | 분석 결과 |
| GET | `/api/corroborate/<cite>` | 교차 확인 | `window_seconds` | 분석 결과 |
| GET | `/api/lateral` | 호스트 간 이동 | `filter` | 분석 결과와 경로(`chains`). 경로가 20개를 넘어 잘렸으면 `chains_truncated`가 참이다 |
| GET | `/api/hybrid` | 온프레미스-클라우드 연결 | `filter`, `window_minutes` | 분석 결과 |
| GET | `/api/contradictions` | 모순 | `filter` | 분석 결과 |
| GET | `/api/anomalies` | 이상치 순위 | `filter` | 분석 결과 |
| GET | `/api/triage` | 트리아지 브리프 | `filter` | 분석 결과 |
| GET | `/api/candidates` | 남은 후보와 처리 | `kinds`, `states` | 목록(항목마다 판정 상태) |
| GET | `/api/reasoning/tree` | 가설 나무 | 없음 | 가설·기대 증거·인용·공백·판단 |
| GET | `/api/board` | 킬체인·핀·메모 | 없음 | 항목마다 `judgment` |
| GET | `/api/actors` | 공격자와 판정 | 없음 | `{actors}` |
| GET | `/api/map` | 수사 지도 | 없음 | `{points, lines, actors, bands, stages, undated, version}` |
| GET | `/api/changes` | 지도 변경 토큰 | 없음 | `{version, pid, case_uid}` |
| GET | `/api/review_notes` | 교차 검토 의견과 처리 | 없음 | `{notes}` |
| GET | `/api/graph/near` | 관계 그래프에서 이어진 것 | `kind`, `value`, `limit` | `{point, total, truncated, lines}`. 기록이 많은 선부터 `limit`개이고, 더 있으면 `truncated`가 참이며 `total`이 전체 수다 |
| GET | `/api/focus` | 공유 시야(사람·AI 칸) | 없음 | `{human, ai}` |
| GET | `/api/memory` | 사건 메모리 | `type` | `{entries}` |
| GET | `/api/coverage/units` | 로그 단위와 공백 | `filter` | 목록 |
| GET | `/api/coverage/gaps` | 공백 | `filter` | 목록 |
| GET | `/api/coverage/matrix` | 공격 영역 커버리지 | 없음 | 목록 |
| GET | `/api/coverage/requests` | 추가 수집 요청 목록 | 없음 | 목록 |
| GET | `/api/coverage/scope` | 해석 범위: 호스트별 기준 표 항목의 해석 상태, 수집 도구가 보통 모으는데 없는 항목 | 없음 | `{hosts, collectors, unclassified, counts}` |
| GET | `/api/coverage/recheck` | 새 증거로 바뀌었을 수 있는 기대 증거 | 없음 | 목록 |
| GET | `/api/scope/impact` | 영향 범위 목록 | 없음 | 등급별 항목 |
| GET | `/api/findings` | 정적 분석 결과 | 없음 | 목록 |
| GET | `/api/mission` | AI 호출·세션·작업 | `after`, `before`, `limit` | 최근 호출과 전체 수 |
| GET | `/api/report` | 보고서 절과 잠금 절, 스냅숏 목록 | `template` | 객체 |
| GET | `/api/report/history` | 절의 버전 이력 | `section`, `template` | 목록 |
| GET | `/api/report/preview` | 봉인 미리보기 | `template` | `{body, snapshot_sha256, stale, view_digest}` |
| GET | `/api/report/snapshot/<sha256>` | 봉인본 | `format`: `json`·`html`·`md`·`docx`·`timeline.csv`·`ioc.csv`·`impact.csv` | JSON, 페이지, 또는 파일 |
| GET | `/api/export/stix` | STIX 2.1 번들(사람이 표시한 IOC) | 없음 | 파일 |
| GET | `/api/seal/head` | 승인 체인 머리 | 없음 | `{seq, mac}` |
| GET | `/api/seal/verify` | 승인 체인 검증 | `head`(선택), 헤더 `X-CS-Unlock` | 행별 상태와 결과 |
| GET | `/api/review/<종류>/<ID>` | 판정 창의 재료 | `decision` 또는 `decisions`(쉼표), `proposal`(JSON) | `decision`: `{digest_input, view_digest, target_body, orphans, state}`. `decisions`: `{reviews: {결정: 같은 객체}}` |
| GET | `/api/review/job/<job_uid>` | AI 요청 승인 창의 재료 | `decisions` | `{reviews, job}` |

### 3.3 사람 쓰기 (`X-CS-Unlock`)

| Method | Endpoint | 용도 | 요청 본문 | 응답 |
|---|---|---|---|---|
| POST | `/api/approvals` | 판정·채택·후보 처리·정상 예외·의견 처리·철회. 헤더 `If-Match` | `{target_kind, target_id, decision, note, proposal}` | `{approval}` |
| POST | `/api/hypotheses` | 사람이 가설 열기 | `{title, statement, parent_uid}` | 가설 ID |
| POST | `/api/board/pins` | 핀(지도에 사실로 올리기) | `{cite, title, tag, note}` | 핀 ID |
| POST | `/api/board/annotations` | 메모·태그·IOC | `{cite, kind, comment, tag, ioc_type, ioc_value}` | 메모 ID |
| POST | `/api/board/chains` | 킬체인 | `{name, description}` | 체인 ID |
| POST | `/api/board/steps` | 단계 | `{chain_uid, cite, title, stage, summary, technique}` | 단계 ID |
| POST | `/api/board/links` | 인과 연결 | `{chain_uid, from_step, to_step, basis, rationale}` | 연결 ID |
| POST | `/api/board/refs` | 단계와 추론 원장 연결 | `{step_uid, target_kind, target_id, note}` | `{saved: true}` |
| PUT | `/api/board/edit` | 사람이 쓴 항목 고치기 | `{kind, uid, fields}` | 새 판 |
| POST | `/api/actors` | 공격자 만들기, 구성원 더하기·빼기 | `{name, rationale, add}` 또는 `{actor_uid, add, remove}` | 공격자 ID |
| PUT | `/api/actors/label` | 공격자 이름·색 | `{actor_uid, name, color}` | 갱신 결과 |
| POST | `/api/saved` | 검색 저장 | `{name, params}` | 검색 ID |
| POST | `/api/rules/rescan` | 지금 규칙으로 탐지를 다시 계산하는 작업 요청 | 없음 | `job`(`rescan_rules`)과 `already`(이미 기다리거나 도는 작업이 있어 그것을 돌려줬는가) |
| POST | `/api/report/section` | 보고서 절 새 버전 | `{section_id, body, template, negative_claims}` | 판 |
| POST | `/api/export/impact` | 영향 범위 목록 반출 | `{format}` | 파일 |
| POST | `/api/export/requests` | 추가 수집 요청 목록 CSV | `{}` | 파일 |
| PUT | `/api/focus` | 공유 시야의 사람 칸(잠금 해제 없이) | `{payload: {screen, selected, label}}` | `{saved: true}` |

### 3.4 권한 부여 (`X-CS-Unlock` + 본문 `passphrase` + `If-Match`)

| Method | Endpoint | 용도 | 요청 본문 | 응답 |
|---|---|---|---|---|
| POST | `/api/roots` | 증거 루트 등록 | `{path, label, query_export, manifest, passphrase}` | `{approval, job}` |
| POST | `/api/jobs/<uid>/authorize` | AI 요청 승인·거절(폴더 제안이면 등록과 적재) | `{decision: authorize·reject, note, passphrase}` | `{job}` |
| POST | `/api/host_tz` | 호스트 연도·시간대 지정 | `{host, tz, year?, passphrase}` | `{approval, job}` |
| POST | `/api/approvals/grant` | 그 밖의 권한 부여(신원 매핑 등) | `{target_kind, target_id, decision, note, proposal, passphrase}` | `{approval}` |
| POST | `/api/report/seal` | 보고서 봉인 | `{passphrase, template}` | `{approval, snapshot_sha256}` |

판정 창의 재료 예(`GET /api/review/chain_step/stp_87f4742ee8c0655c?decision=adopt`, 줄임):

```json
{
  "digest_input": {
    "v": 1,
    "target": {"kind": "chain_step", "id": "stp_87f4742ee8c0655c", "rev": 1, "body_sha256": "c34091…650f0b"},
    "decision": "adopt",
    "citations": [{"cite": "ev:64595c88cef377fad34df2e9c2bb5172", "rev": 0, "stance": "supports"}],
    "units": [{"unit": "quickem-s7utk0s/evtx/Microsoft-Windows-Sysmon/Operational/live", "basis": "observed",
               "worst": "completed", "warnings": [["st:ecc27c…", "normalization", "info", "no_mapping:12", 400]]}]
  },
  "view_digest": "…", "target_body": {"title": "PowerShell 실행", "stage": "execution", "…": "…"},
  "orphans": [], "state": null
}
```

변경 토큰 예(`GET /api/changes`):

```json
{"version": "64:19:2026-11-28T14:16:02+00:00:5:…:59.1.1.58", "pid": 12664,
 "case_uid": "bd2153fb1dc644e2a332823f06af12a6", "untrusted_evidence": true}
```

## 4. MCP 도구

- 메서드: `initialize`(서버 정보와 안내문, 같이 보는 화면 주소), `tools/list`, `tools/call`.
- 공통 인자: 도구 50개 중 44개가 `from`(출발 단서 참조 목록, `<종류>:<값>`)과 `because`(이유)를 받는다. 이 둘이 탐색 단계로 남아 수사 지도에 그려진다. `focus_read`, `focus_suggest`, `job_status`, `templates`, `reasoning_tree`, `report_sections` 6개는 탐색 단계를 남기지 않으며, `from`·`because`를 넣으면 `E_INVALID_PARAMS`(모르는 인자)다.
- 응답: `content[0].text`에 JSON. 기본 바이트 예산 24KiB(`max_bytes`로 조정). 쪽 응답은 온전한 행만 싣고 예산 때문에 덜 실었으면 `truncated: true`와 `limit_lowered_to`, 행 밖에서 자른 필드는 `clipped_fields`, 증거 문자열은 `untrusted_evidence: true`. `draft_report_section`은 본문의 인용 키가 가리키는 증거가 없으면 `E_CITE_NOT_FOUND`로 거부하고, 인용 옆의 호스트·주소·UTC 시각이 증거와 어긋나면 `citation_checks`로 알린다.
- 사람 전용 도구가 없다: 판정, 채택, 후보 처리, 봉인, 증거 루트 등록(제안만), 내보내기 조건 선언, 정책·한도 변경, 잠금 해제.

호출 예(실데이터, `from`·`because` 포함):

```json
{"jsonrpc": "2.0", "id": 1, "method": "tools/call",
 "params": {"name": "query_events",
            "arguments": {"filter": {"event_codes": ["StopLogging", "DeleteTrail"]}, "limit": 10,
                          "from": ["ev:94dfa15f1313f53f50223e87417eb6b7"], "because": "로그 중지·삭제를 누가 했나"}}}
```

거부 예(네트워크 경로 제안):

```json
{"code": "E_INVALID_PARAMS", "message": "a network or device path cannot be proposed; the analyst copies the evidence to a local folder or registers it on the screen",
 "retryable": false, "detail": {"argument": "path"}}
```

도구 목록(50개, 실행 중인 서버의 `tools/list`에서 뽑았다):

| 도구 | 묶음 | 필수 인자 | 선택 인자 | 설명 |
|---|---|---|---|---|
| `case_overview` | 오리엔테이션 | 없음 | 없음 | 사건의 호스트, 스트림 상태, 로그 단위와 완결성, 세대, 해석 범위 요약(`artifact_scope`: 상태별 개수, 해석 안 됨 목록, 종류 없는 레코드만 낸 파일이 있는 항목 목록 `untyped`(`호스트:항목 그 파일 수/파일 수`)). 판정에서 빠진 내보내기 단위는 `not_counted`. `rules`: 엔진이 마지막으로 돌린 규칙셋의 활성·건너뜀 수와 많이 건너뛴 사유(`active`, `skipped`, `skipped_for`) |
| `coverage_units` | 오리엔테이션 | 없음 | `filter` | 로그 단위별 상태·경고·공백(필터 범위) |
| `artifact_scope` | 오리엔테이션 | 없음 | 없음 | 수집본을 무엇으로 읽었나: 호스트별 기준 표 항목의 해석 상태(해석: 증거로 인용할 종류 있는 레코드가 나왔다, 해석 안 됨, 종류 없음, 기록 없음, 원문만, 미지원, 처리 중, 잃음)와 그 이유, 항목마다 종류 없는 레코드만 낸 파일 수, 분류 안 된 스트림 수, 알아본 수집 도구가 보통 모으는데 빠진 항목. 해석이 아닌 상태는 '없다'의 근거가 아니다(Phase F1, 2026-11-30) |
| `streams` | 오리엔테이션 | 없음 | `states`, `limit`, `offset`, `max_bytes` | 스트림 원장(발견 순서, 상태, 사유) |
| `case_memory` | 오리엔테이션 | 없음 | `entry_type`, `offset`, `max_bytes` | 사건 메모리(사람이 승인한 항목에는 approval이 있다) |
| `collection_requests` | 오리엔테이션 | 없음 | `offset`, `max_bytes` | 추가 수집 요청 목록(확인 불가 사유·공백·못 읽은 스트림) |
| `recheck_candidates` | 오리엔테이션 | 없음 | `offset`, `max_bytes` | 새 증거로 결과가 바뀌었을 수 있는 기대 증거(자동으로 돌리지 않는다) |
| `query_events` | 탐색과 교차 | 없음 | `filter`, `cursor`, `limit`, `max_bytes` | 필터로 이벤트를 시간순으로 조회(QueryPage). 탐지로 거르면(`detected`, `rules`) 응답에 `rules`(활성·건너뜀 수)가 같이 온다: 탐지 0건이 "탐지할 것이 없다"가 아닐 수 있다 |
| `search` | 탐색과 교차 | `text` | `mode`, `filter`, `cursor`, `limit`, `max_bytes` | 낱말(기본)·구문·부분 문자열 검색 |
| `get_event` | 탐색과 교차 | `cite` | 없음 | 이벤트 한 건(인용 키 ev:) |
| `get_raw` | 탐색과 교차 | `cite` | `limit`, `offset`, `max_bytes` | 원문 한 건(인용 키 ev:)을 offset부터 limit바이트. 더 있으면 clipped와 next_offset |
| `files` | 탐색과 교차 | 없음 | `filter`, `cursor`, `limit`, `max_bytes` | $MFT 행 조회(이름, 경로 일부, 시각 조작 표시) |
| `group_counts` | 탐색과 교차 | `by` | `filter`, `bucket_us`, `offset`, `max_bytes` | 필드별(·시간 구간별) 건수 |
| `timeline_lanes` | 탐색과 교차 | 없음 | `filter`, `bucket_us`, `by_host`, `offset`, `max_bytes` | 레인별 시간 구간 건수 |
| `cross_reference` | 탐색과 교차 | `key_type`, `value` | `filter`, `offset`, `max_bytes` | 계정·호스트·IP·세션·해시·프로그램 이름을 모든 출처에서 교차 조회(등급 포함). `hash`는 MD5·SHA-1·SHA-256을 이벤트 열과 속성(Amcache SHA-1, 메일 첨부, UAC 해시 목록 등)에서 찾는다(Phase F16) |
| `lateral_movement` | 탐색과 교차 | 없음 | `filter`, `offset`, `max_bytes` | 장비 사이 이동과 이어진 경로. 경로가 잘렸으면 `chains_truncated` |
| `hybrid_pivot` | 탐색과 교차 | 없음 | `filter`, `window_minutes`, `offset`, `max_bytes` | 온프레미스와 클라우드 사이 연결(동명 계정은 입증 전까지 낮은 신뢰) |
| `contradictions` | 탐색과 교차 | 없음 | `filter`, `offset`, `max_bytes` | 증거끼리 어긋나는 곳(시각 조작, 로그 공백, 기록 없는 실행, 내보내기에만 있는 이벤트) |
| `anomalies` | 탐색과 교차 | 없음 | `filter`, `offset`, `max_bytes` | 눈에 띄는 것의 순위(탐지가 아니다) |
| `corroborate` | 탐색과 교차 | `cite` | `window_seconds`, `offset`, `max_bytes` | 한 이벤트를 다른 출처가 뒷받침하는지(사본은 독립 근거가 아니다) |
| `triage_brief` | 오리엔테이션 | 없음 | `filter`, `offset`, `max_bytes` | 첫 판단용 요약(분석가 핀·입증된 연결만 위 단계로) |
| `candidates` | 탐색과 교차 | 없음 | `kinds`, `states`, `offset`, `max_bytes` | 남은 후보와 상태(사람이 처리해야 끝난다) |
| `open_hypothesis` | 추론 기록 | `title`, `statement` | `parent_uid` | 가설 열기 |
| `update_hypothesis` | 추론 기록 | `hypothesis_uid` | `status`, `reason`, `statement` | 가설의 상태 제안이나 본문 수정(판정은 사람) |
| `add_expectation` | 추론 기록 | `hypothesis_uid`, `description`, `polarity` | `template_id`, `params`, `predicate` | 기대 증거(서버 템플릿과 매개변수, 또는 자유 술어). 기간은 `params`의 `from_us`·`to_us`나 `window: {from_us, to_us}`로 준다. 확장자 없이 준 프로그램 이름(`sdclt`)은 `.exe`도 맞춘다. 모르는 매개변수를 주면 `detail.allowed`에 허용 목록이 온다 |
| `templates` | 추론 기록 | 없음 | 없음 | 기대 증거 서버 템플릿 목록과 정책 해시 |
| `check_expected` | 추론 기록 | `expectation_uid` | 없음 | 기대 증거 검사(absent는 서버 템플릿과 여섯 조건에서만) |
| `cite` | 추론 기록 | `target_kind`, `target_id`, `cite`, `stance` | `note` | 증거를 추론 기록에 잇는다(없는 증거는 거부) |
| `mark_gap` | 추론 기록 | `description`, `reason` | `hypothesis_uid`, `coverage` | 확인할 수 없는 공백을 적는다(엔진 집계와 따로 보인다) |
| `record_decision` | 추론 기록 | `question`, `chosen`, `rationale` | `options`, `hypothesis_uid` | 분기점의 선택과 이유 |
| `reasoning_tree` | 추론 기록 | 없음 | 없음 | 가설 나무(기대 증거와 최근 결과, 인용, 공백, 판단) |
| `propose_link` | 추론 기록 | `candidate_uid`, `proposal` | `link_key`, `cites` | 남은 후보에 연결을 제안한다(처리는 사람) |
| `report_sections` | 보고서 | 없음 | `template` | 보고서 절과 버전(사람의 판이 본문, 그 뒤 AI 초안은 pending_ai)과 자동 고정 절 |
| `draft_report_section` | 보고서 | `section_id`, `body` | `template`, `negative_claims` | 보고서 절 초안(AI). 잠금 절은 거부. 흔적 없음 주장은 absent 검사 run_id를 단다 |
| `impact_list` | 보고서 | 없음 | 없음 | 영향 범위 목록(채택된 근거는 confirmed, 초안·후보는 suspected). 반출은 사람이 한다 |
| `draft_pin` | 킬체인 초안 | `cite`, `title` | `tag`, `note` | 핀 초안 |
| `draft_chain` | 킬체인 초안 | `name` | `description` | 인과 사슬 초안 |
| `draft_step` | 킬체인 초안 | `chain_uid`, `cite`, `title` | `stage`, `summary`, `technique` | 사슬 단계 초안(전술, 행위 요약, ATT&CK 기법 ID). 응답의 `technique_hints`는 인용한 이벤트의 매핑이 적은 기법 후보다. 판정이 아니라 힌트다(Phase F16) |
| `edit_step` | 킬체인 초안 | `step_uid` | `title`, `stage`, `summary`, `technique` | AI가 쓴 단계 고치기. 사람이 쓰거나 채택한 단계는 못 고친다 |
| `draft_link` | 킬체인 초안 | `chain_uid`, `from_step`, `to_step`, `basis`, `rationale` | 없음 | 사슬 연결 초안 |
| `actors` | 공격자와 교차 검토 | 없음 | 없음 | 공격자 구분 목록(구성원 포함). 채택은 사람이 한다 |
| `propose_actor` | 공격자와 교차 검토 | `name`, `members`, `rationale` | 없음 | 공격자 구분 제안(이름, 구성원 참조, 근거). 다른 공격자로 보이는 이유를 rationale에 |
| `assign_actor` | 공격자와 교차 검토 | `actor_uid` | `add`, `remove` | 공격자에 구성원을 더하거나 뺀다(채택된 공격자는 사람이 다시 확인해야 한다) |
| `review_note` | 공격자와 교차 검토 | `kind`, `body` | `target_ref`, `cites` | 분석가의 결론에 대한 교차 검토 의견(빠진 후보, 약한 연결, 어긋나는 증거). 근거 인용을 단다. 처리(반영·무시)는 사람이 한다 |
| `review_notes` | 공격자와 교차 검토 | 없음 | 없음 | 교차 검토 의견과 사람의 처리 상태 |
| `request_ingest` | 적재와 작업 | `root` | 없음 | 등록된 증거 루트의 적재 요청(새 경로 등록은 propose_evidence_root) |
| `propose_evidence_root` | 적재와 작업 | `path`, `label` | `note` | 증거 폴더를 증거 루트로 제안한다. 분석가가 화면에서 암호구로 한 번 확인하면 등록과 적재가 함께 시작된다. note에 어디서 수집한 것인지 적는다 |
| `job_status` | 적재와 작업 | `job_uid` | 없음 | 작업 상태 |
| `focus_read` | 공유 시야 | 없음 | 없음 | 사람이 지금 보는 화면과 수사 지도에서 고른 점(selected, label) |
| `focus_suggest` | 공유 시야 | `payload` | 없음 | 사람에게 보일 제안. payload.highlight(지도에서 강조할 참조 목록)와 payload.note(한 줄). 화면을 바꾸지는 않는다 |

## 5. CLI

| 명령 | 하는 일 | 표준 출력 | 종료 코드 |
|---|---|---|---|
| `casestrata init CASE [--case-uid UID] [--passphrase-later]` | 사건 폴더와 세 DB 생성, 승인 암호구 설정 | `case_uid` | 0·1·2 |
| `casestrata root add CASE PATH --label L [--query-export]` | 서명한 승인과 루트 등록 작업 | 작업 ID | 0·1·2 |
| `casestrata ingest CASE ROOT` | 등록된 루트의 적재 작업 | 작업 ID | 0·1 |
| `casestrata tool CASE TOOL STREAM` | 외부 도구(`hayabusa`, `evtxecmd`, `mftecmd`, `plaso`)를 원본 스트림 하나(인용 키 `st:...`나 계보)의 사본에 돌려 달라는 작업. 엔진은 `CASESTRATA_TOOL_<프로그램>`에 전체 경로가 적힌 프로그램만 돌린다 | 작업 ID | 0·1·2 |
| `casestrata engine CASE [--once] [--workers N] [--rules FOLDER]...` | 엔진 기동. 다른 엔진이 있으면 한 줄 쓰고 0. `--rules`는 내장 규칙과 함께 읽을 Sigma 규칙 폴더(하위 폴더 포함, 없으면 `CASESTRATA_RULES`) | 없음 | 0·1 |
| `casestrata jobs CASE [JOB] [--limit N] [--cancel]` | 작업 목록(탭 구분), 또는 한 작업의 JSON과 진행 로그. `--cancel`은 그 작업을 취소한다(기다리면 바로, 도는 중이면 엔진에 요청) | 목록·JSON | 0·1 |
| `casestrata viewer CASE [--port N]` | 뷰어 기동(0이면 빈 포트) | 주소 한 줄 | 0·1 |
| `casestrata mcp CASE [--http [--port N]] [--no-viewer] [--no-browser]` | MCP 서버. 시작할 때 같이 보는 화면을 띄운다 | JSON-RPC, 또는 주소와 토큰 줄 | 0·1 |
| `casestrata verify-seals CASE [--head MAC]` | 승인 체인 검증 | 탭 구분 목록과 머리 | 0·1·3 |
| `casestrata seal-head CASE` | 체인 머리 | `seq`와 `mac` 한 줄 | 0·1 |
| `casestrata export CASE OUT.zip` | 사건 패키지 반출(사건 폴더 안에는 쓰지 않는다) | 경로·세대·머리 한 줄 | 0·1 |
| `casestrata verify-export ZIP [--head MAC] [--passphrase]` | 패키지 검증: 파일 해시, DB 무결성 검사, 승인 체인 전 행의 구조(`--passphrase`를 주면 행마다 서명) | 문제 목록, 머리, 체인 요약 | 0·1·3 |

- 종료 코드: 0 성공, 1 오류, 2 사용법(`E_INVALID_PARAMS`), 3 무결성 검증 실패(`E_SEAL_CHAIN`).
- 암호구는 명령 인자·환경 변수·파일로 받지 않는다. 터미널이면 `getpass`, 파이프면 표준 입력의 첫 줄이다.
- `migrate CASE`: 이전 판이 만든 사건을 이 판의 스키마로 올린다. 분석 DB를 먼저 `backups/`에 복사하고, 이미 최신이면 `current`를 출력한다. 뷰어·MCP·엔진은 판이 다른 사건을 `E_SCHEMA_UNSUPPORTED`(`action: migrate`)로 거부한다.
- 아직 없는 명령: `verify-originals`, `doctor`, `rules fetch`. 규칙은 지금 사람이 받아 둔 폴더를 `engine --rules`로 가리켜 읽는다.

## 6. 에러 코드

| 코드 | HTTP | 재시도 | 뜻 |
|---|---|---|---|
| `E_INVALID_PARAMS` | 400 | 아니오 | 인자 형식이나 값이 틀렸다 |
| `E_CURSOR_INVALID` | 400 | 아니오 | 커서가 손상됐거나 다른 필터의 것이다 |
| `E_NOT_FOUND` | 404 | 아니오 | 대상이 없다 |
| `E_UNLOCK_REQUIRED` | 401 | 아니오 | 잠금 해제 세션이 없다 |
| `E_UNLOCK_INVALID` | 401 | 아니오 | 암호구가 틀렸다 |
| `E_UNLOCK_LOCKED` | 429 | 예(`retry_after_s`) | 실패 누적으로 잠겼다 |
| `E_REAUTH_REQUIRED` | 401 | 아니오 | 봉인·권한 부여에는 암호구를 다시 넣어야 한다 |
| `E_HUMAN_ONLY` | 403 | 아니오 | 사람 전용 동작을 다른 경로가 요청했다 |
| `E_ORIGIN_REJECTED` | 403 | 아니오 | Host나 Origin 검사에 걸렸다 |
| `E_DIGEST_MISMATCH` | 409 | 화면 갱신 후 | 화면이 본 상태와 지금 상태가 다르다(`detail.refresh`) |
| `E_SEAL_STALE` | 409 | 아니오 | stale 승인을 근거로 봉인하려 했다 |
| `E_SEAL_CHAIN` | 409 | 아니오 | 승인 체인의 연속성이 깨졌다 |
| `E_LOCKED_SECTION` | 403 | 아니오 | 잠금 절에 쓰려 했다 |
| `E_ABSENT_POLICY` | 422 | 아니오 | 조건을 채우지 못한 `absent`를 기록하려 했다 |
| `E_CITE_NOT_FOUND` | 422 | 아니오 | 인용이 가리키는 증거가 없다 |
| `E_ROOT_NOT_REGISTERED` | 422 | 아니오 | 등록되지 않은 증거 루트다 |
| `E_OUTPUT_UNDER_INPUT` | 422 | 아니오 | 산출물 경로와 증거 루트가 겹친다 |
| `E_DB_PATH_UNSAFE` | 422 | 아니오 | 사건 폴더가 동기화 폴더나 네트워크 경로다 |
| `E_CASE_MISMATCH` | 409 | 아니오 | DB의 `case_uid`가 기대와 다르다 |
| `E_SCHEMA_UNSUPPORTED` | 409 | 아니오 | 이전 설계로 만든 DB이거나 실행 파일보다 새 스키마다 |
| `E_INGEST_RUNNING` | 409 | 예 | 적재 중에는 할 수 없는 동작이다 |
| `E_BUSY_RETRY` | 503 | 예 | DB 잠금 대기 시간을 넘겼다 |
| `E_STORAGE` | 507 | 예 | 사건 폴더에 쓸 수 없다(디스크 부족, 입출력 오류) |
| `E_UNSUPPORTED_SQLITE` | 기동 실패 | 아니오 | SQLite 버전이나 빌드 옵션이 맞지 않는다 |
| `E_IMMUTABLE` | 500 | 아니오 | 불변 열을 바꾸려 했다(코드 버그) |

AI의 적재 요청은 사람 승인을 기다리는 상태(`state: "awaiting_human"`)로 정상 응답한다. 스캔 예산을 넘긴 조회도 `lower_bound`로 정상 응답한다.

## 7. 확장 규격

| 확장 | 필요한 것 |
|---|---|
| 새 로그 형식 | 파서 1개(기존 형식이면 0개), 매핑 YAML, 골든 테스트 1건 |
| 새 EDR·SIEM 제품 | 내보내기 프로필 1개와 골든 테스트 1건 |
| 새 보고서 양식 | 템플릿 파일 1개 |
