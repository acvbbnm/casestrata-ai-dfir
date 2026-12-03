# CaseStrata 아키텍처와 인터페이스 명세

- 지위: CaseStrata의 구조와 인터페이스 문서다. 이전 프로젝트 Evidence Atlas의 아키텍처 문서를 대체한다.
- 함께 읽는 문서: [05_DESIGN_SPEC.md](05_DESIGN_SPEC.md)(계약의 근거), [03_ERD_DATA_MODEL.md](03_ERD_DATA_MODEL.md), [02_SRS_FR_NFR.md](02_SRS_FR_NFR.md)
- 구현 현황: 이 문서의 모듈과 함수는 Phase 0~D에서 만든 계약이다. 모듈 표의 마지막 열이 그 모듈을 만든 단계다.

---

## 1. 프로세스 구조

![그림 1. 프로세스와 데이터베이스 접근 권한. 빨강은 사람 경로, 파랑은 AI 경로, 점선은 읽기 전용이다.](diagrams/arch_processes.svg)

프로세스는 넷이다. 역할마다 열 수 있는 파일과 가질 수 있는 비밀이 다르다.

| 프로세스 | 명령 | `evidence.sqlite` | `analysis.sqlite` | `control.sqlite` | 봉인 키 |
|---|---|---|---|---|---|
| 엔진 | `casestrata engine` | 읽기·쓰기 (유일한 쓰기 주체) | 읽기 전용 | 읽기·쓰기 | 없음 |
| 파서 워커 | 엔진이 띄운다 | 접근 없음 | 접근 없음 | 접근 없음 | 없음 |
| 뷰어 | `casestrata viewer` | 읽기 전용 | 읽기·쓰기 | 작업 요청 삽입 | 잠금 해제 동안 메모리에만 |
| MCP | `casestrata mcp` (stdio 또는 `--http`) | 읽기 전용 | AI 표만 쓰기 | 승인 대기 요청 삽입 | 없음 |

설계의 요점은 세 가지다.

1. **쓰기 주체를 파일로 나눈다.** 증거 DB는 엔진만 쓴다. 뷰어와 MCP는 `mode=ro` 연결이라 버그가 있어도 증거를 고칠 수 없다.
2. **승인 키를 가진 프로세스는 AI 요청을 처리하지 않는다.** MCP는 stdio든 HTTP든 뷰어와 다른 프로세스다. Evidence Atlas는 `/mcp`가 뷰어 안에 있었다.
3. **증거를 읽는 코드는 엔진과도 분리한다.** 증거는 공격자가 만든 입력이다. 파서는 스트림마다 서브프로세스에서 돌고, 죽거나 한도를 넘으면 그 스트림만 실패한다.

위협 모델의 다섯 행위자와 보증은 `05_DESIGN_SPEC.md` 2장에 있다. 같은 OS 계정으로 도는 로컬 에이전트는 파일을 직접 고칠 수 있으므로 막지 못하고, 승인 체인 검증으로 탐지한다.

### 1.1 사건 폴더

```text
<work>/<case>/
  evidence.sqlite     증거 계보, 표준 이벤트, 파일시스템 색인, 파생 그래프와 탐지
  analysis.sqlite     가설, 인용, 판정, 보드, 승인 체인, 보고서
  control.sqlite      작업 큐, 엔진 상태
  engine.lock         엔진 단일성 OS 락
  spool/              적재 중 임시 사본 (스트림 봉인 뒤 삭제)
  exports/            반출물
```

사건 폴더는 로컬 디스크에만 둔다. 동기화 폴더, 네트워크 드라이브, UNC 경로면 `E_DB_PATH_UNSAFE`로 거부한다.

### 1.2 적재 흐름

![그림 2. 적재 파이프라인](diagrams/flow_ingest.svg)

1. 사람이 증거 루트를 등록한다. 경로 겹침을 검사하고 승인 체인에 행이 남는다.
2. 엔진이 루트 아래를 모두 나열해 스트림마다 `pending` 행을 먼저 넣는다.
3. 원본을 한 번 순차로 읽으면서 해시하고 스풀에 쓴다. 파서는 스풀만 읽는다.
4. 워커가 스풀을 파싱하고 정규화, 시각 해석, 규칙 평가를 한 뒤 레코드를 프레임으로 엔진에 보낸다.
5. 엔진의 writer가 5,000건 단위로 커밋한다. 봉인 전 행은 어떤 조회에도 나오지 않는다.
6. 워커가 정상 종료하면 한 트랜잭션에서 상태, 로그 단위, 공백, 경고를 확정하고 봉인한다.

### 1.3 조회 흐름

1. 뷰어나 MCP가 `store/query.py`를 부른다. 이 모듈만 `events`를 조회하고, 여기서 봉인 필터가 붙는다.
2. 색인으로 풀리는 술어는 정확한 총건수를 낸다. 그 밖의 술어는 예산(1.0초) 안에 끝나면 정확한 값, 아니면 하한과 이어 세는 커서를 준다.
3. 질의가 건드린 로그 단위의 상태로 완결성(`complete`, `incomplete`, `unknown`)을 계산해 응답에 싣는다.
4. MCP 응답은 서버가 바이트 예산(24KiB)에 맞춘다. 쪽 응답은 온전한 행만 싣고 예산 때문에 덜 실었으면 `truncated`와 `limit_lowered_to`를 붙여 `next_cursor`로 잇는다. 행 밖에서 자른 필드는 `clipped_fields`로 알린다.

### 1.4 승인 흐름

1. 사람이 뷰어에서 승인 암호구로 잠금을 푼다. 뷰어가 키를 유도해 메모리에 두고 세션 토큰을 준다.
2. 판정 화면을 여는 GET이 다이제스트의 재료(`digest_input`)와 값(`view_digest`)을 준다. 화면은 그 재료로 그린다.
3. 승인 POST가 `X-CS-Unlock` 토큰과 `If-Match: "<view_digest>"`를 싣는다.
4. 뷰어가 `BEGIN IMMEDIATE` 안에서 현재 상태로 다이제스트를 다시 계산한다. 다르면 409, 같으면 같은 트랜잭션에서 HMAC을 계산해 `approvals`에 행을 넣는다.
5. 봉인과 권한 부여(루트 등록, 선언, 재해석, AI 요청 승인)는 세션이 열려 있어도 암호구를 다시 받는다.

---

## 2. 패키지 구조와 모듈 계약

코어는 `casestrata/core/`에 있다.

```text
casestrata/core/
  connect.py        연결 팩토리 (sqlite3.connect를 부르는 유일한 곳, 구현됨)
  errors.py         에러 코드 (구현됨)
  ids.py            결정론 ID와 인용 키 (구현됨)
  control.py        제어 DB 작업 큐 (구현됨)
  cli.py            casestrata 명령 (구현됨: init, root add, ingest, tool, engine, jobs, viewer, mcp, verify-seals, seal-head, export, verify-export, migrate)
  accessor/         루트 등록, 발견, 스풀, 아카이브 한도, 디스크 이미지(disk.py)
  parsers/          파서 플러그인: 계약, 등록부, 형식별 파서(설계 명세 6.1과 6.1.1의 표가 파일 이름을 적는다)
  frames.py         엔진과 워커가 주고받는 프레임 형식 (구현됨)
  worker.py         워커 진입점 (구현됨)
  normalize/        필드 사전, 매핑 YAML 컴파일러, Normalizer, 내보내기 프로필
  timeliner.py      시각 해석
  rules/            Sigma 평가, 내장 규칙(builtin/), 사람이 준 규칙 폴더 읽기
  rules/patterns.py 끝나지 않는 꼴의 정규식 패턴 가려내기 (구현됨)
  rules/serve.py    엔진이 묻는 규칙 평가 프로세스의 진입점 (구현됨)
  ingest/ruleguard.py  재탐지·재정규화의 규칙 평가를 자기 프로세스에 묻고 시간 제한을 건다 (구현됨)
  ingest/engine.py  엔진 루프: 락, 재기동 정리, 작업 실행 (구현됨)
  ingest/lock.py    엔진 단일성 락 (구현됨)
  ingest/tools.py   사람이 경로를 정한 외부 도구의 어댑터와 실행 (구현됨, 결정 기록 006)
  ingest/writer.py  단일 writer: 배치, 봉인, 정리, 집계 경고 (구현됨)
  ingest/fsrows.py  $MFT·$J 레코드를 fs_rows·usn_rows 행으로 (구현됨)
  ingest/gaps.py    봉인 때 로그 단위의 공백 기록 (구현됨)
  ingest/supervisor.py  워커 감독: 한도, 포이즌 재시도 (구현됨)
  store/schema/     스키마 DDL (구현됨)
  store/casedir.py  사건 폴더와 세 DB 생성 (구현됨)
  store/migrate.py  마이그레이션 러너 (구현됨)
  store/migrations/ 마이그레이션 SQL (NNNN_*.sql). baseline/은 버전 1의 스키마로, 마이그레이션 테스트의 출발점이다
  store/query.py    events를 조회하는 유일한 모듈
  store/rawstore.py 원문을 푸는 유일한 모듈
  query/            QueryPage, 검색, 커서
  coverage.py       로그 단위, 공백, 완결성
  expect.py         부재 판정, 추가 수집 요청 목록
  seal.py           암호구와 봉인 키, 정규형, HMAC 승인 체인 (구현됨, Phase D)
  digest.py         판정 대상의 다이제스트 재료와 stale 판정 (구현됨, Phase D)
  unlock.py         뷰어의 잠금 해제 세션 (구현됨, Phase D)
  decide.py         사람 판정·채택·권한 부여·보고서 봉인 (seal.sign을 부르는 곳, 구현됨, Phase D)
  report.py         보고서 절, 잠금 절, 스냅숏 본문, 렌더링 (구현됨, Phase D)
  impact.py         영향 범위 목록과 CSV 수식 주입 차단 (구현됨, Phase D)
  stix.py           사람이 표시한 IOC의 STIX 2.1 묶음 (구현됨, Phase D)
  case_export.py    사건 패키지 반출과 검증 (구현됨, Phase D)
  accuracy_ai.py    정확도 벤치 AI 층 채점 (구현됨, Phase D)
  static/           뷰어의 화면 (Phase D의 9개, Phase E에서 수사 지도·보고서·공격 흐름을 더해 12개)
  actors.py         공격자 구분: AI 제안, 사람 채택(승인 체인) (구현됨, Phase E)
  map.py            수사 지도: 탐색 단계·가설·보드·공격자를 점과 선으로, 변경 토큰, 봉인할 수사 기록 (구현됨, Phase E)
  review_notes.py   AI 교차 검토 의견과 사람의 반영·무시 (구현됨, Phase E)
  docx.py           보고서 뼈대 DOCX(표준 라이브러리만) (구현됨, Phase E)
  launch.py         MCP가 뷰어를 별도 프로세스로 띄우기, viewer.json (구현됨, Phase E)
  ingest/graph.py   관계 그래프 파생(nodes·edges·edge_events) (구현됨, Phase E)
  policy/           내장 정책 YAML (기대 증거 템플릿, 사유별 조치 구분)
```

### 2.1 모듈별 책임과 공개 계약

| 모듈 | 단일 책임 | 공개 계약 | 단계 |
|---|---|---|---|
| `connect.py` | 연결 종류별 설정 고정(`schema.REQUIRED_PRAGMAS` 포함), SQLite 버전 확인, 사건 폴더 위치 확인, 형식과 `case_uid` 대조, 연결별 권한 검사 | `open_evidence(case_dir, role, expect_case_uid=None)`, `open_analysis(case_dir, role, expect_case_uid=None)`, `open_control(case_dir)`. `role`은 `engine`, `viewer`, `mcp`. `immediate(conn)`(쓰기 트랜잭션), `check_sqlite()`, `check_case_dir(path)`, `MCP_WRITABLE`, `LOCKED_PRAGMAS`. 스키마 작업 전용: `open_admin(case_dir, name, create=False)`, `read_format(conn, name)`, `backup(conn, dest)`, `migration_statements(conn)` | 0 (구현됨) |
| `errors.py` | 에러 코드와 본문 형식 | `class CaseStrataError(code, message=None, detail=None)`. `retryable`은 카탈로그가 정한다. `body()`, `to_http()`, `to_mcp()`, `to_cli()`, `CATALOG`(코드 25개), `from_sqlite(exc)` | 0 (구현됨) |
| `ids.py` | ID와 인용 키 계산 | `stream_uid(case_uid, lineage, sha256)`, `event_uid(stream_uid, record_ref, ts_field)`, `fs_uid(stream_uid, entry, sequence, ordinal)`, `usn_uid(stream_uid, usn)`, `format_cite(kind, uid)`, `parse_cite(text) -> Cite(kind, uid)`, `canonical_lineage(label, rel_path, members=())` | 0 (구현됨) |
| `store/schema` | DDL 보관과 생성(전부 만들거나 하나도 만들지 않는다). 형식 표식(`schema_family`, `schema_version`, `user_version`)을 같은 트랜잭션에 찍는다 | `ddl(name)`, `create(conn, name, meta=None)`, `REQUIRED_PRAGMAS`, `SCHEMA_VERSION`, `FAMILIES` | 0 (구현됨) |
| `store/casedir.py` | 사건 폴더와 세 DB 생성. 실패하면 만든 파일을 지운다 | `create(case_dir, case_uid=None) -> case_uid` | 0 (구현됨) |
| `store/migrate.py` | 옛 스키마에서 지금 스키마로 이전. 분석 DB 백업, DB마다 한 트랜잭션 | `load(source=None, after=BASE_VERSION) -> tuple[Migration, ...]`, `versions(case_dir)`, `migrate(case_dir) -> list[Applied]` | 0 (구현됨) |
| `control.py` | 제어 DB의 작업 큐와 상태 전이. 전이마다 쓰기 트랜잭션 하나 | `request(conn, job_type, params, requested_by, approval_uid=None) -> Job`, `authorize(conn, job_uid, approval_uid)`, `reject(conn, job_uid, approval_uid)`, `cancel(conn, job_uid)`. 엔진 쪽: `claim_next(conn)`, `set_stage`, `finish`, `fail`, `confirm_cancel`, `requeue_interrupted(conn)`. 조회: `get`, `list_jobs`, `events`, `add_event`. 워커가 붙은 스트림: `set_inflight(conn, job_uid, lineage, attempt, worker_pid=0)`, `end_inflight`, `list_inflight`, `clear_inflight`. 엔진 표시: `engine_started(conn, pid, boot_token, engine_version)`, `heartbeat(conn)`, `engine_state(conn)` | A (구현됨) |
| `accessor/` | 원본을 읽는 유일한 계층 | 구현됨: `roots.register_root(conn, case_dir, path, label, source_class, approval_uid) -> Root`, `roots.get_root(conn, root_id)`, `roots.list_roots(conn)`, `discover.walk(root) -> Iterator[StreamEntry]`(DB를 건드리지 않는다), `discover.discover(conn, root) -> list[Discovered]`(원장에 `pending`·`blocked` 행을 넣는다), `discover.record(conn, root, entries, parent_stream_id=None)`(아카이브 멤버도 같은 함수로 원장에 넣는다), `overlap.check_overlap(root, case_dir)`, `spool.Spool(case_dir).file(root, os_path) -> SpooledSource`와 `.stream(chunks, max_bytes=None)`(읽지 못하면 `Blocked(reason)`), `archive.kind_of(name, head)`, `archive.members(kind, source, lineage, spool, budget) -> Iterator[Member \| Notice]`(DB를 건드리지 않는다), `archive.open_member(source, member, spool, budget) -> SpooledSource`(ZIP 멤버 하나), `archive.Budget.for_spool(spool)`, `source.SpooledSource(sha256, size, data, path)`와 `source.MEMORY_MAX`(워커가 DB 모듈 없이 import하도록 따로 둔 모듈) | A |
| `ingest/writer.py` | 스트림의 행과 원장 상태를 쓰는 곳. 배치, 봉인, 봉인 전 행 정리, 집계 경고 | `open_stream(conn, stream_id, source, parser, parser_version, fidelity, artifact, origin="original") -> Stream`, `StreamWriter(conn, stream).add(frame)`, `.seal(end) -> state`, `retry(conn, stream) -> Stream`, `abandon(conn, stream_id, state, reason)`, `close_unread(conn, stream_id, state, reason=None, source=None, artifact=None)`, `cleanup_unsealed(conn) -> [(stream_id, attempts)]`, `interrupted(conn, stream_id, limit) -> bool`, `find_twin(conn, sha256, parser, parser_version, origin) -> stream_id | None`, `close_duplicate(conn, stream_id, source, twin_id) -> state`, `warn(conn, stream_id, kind, severity, reason, count=1, ref=None, sample=None)`, `clear(conn, stream_id)`. 받은 것이 그 스트림의 행이 될 수 없으면 `Rejected(reason)` | A (구현됨) |
| `ingest/supervisor.py` | 워커 수명과 한도(메모리, 시간, 무응답), 포이즌 재시도, `inflight_streams` | `Supervisor(case_dir, evidence, control_conn, job_uid, workers=None, limits=Limits(), command=worker.command, clock=time.monotonic)`, `.start(Task)`, `.poll(timeout) -> [Done]`, `.cancel() -> [Done]`, `.close()`, `.free`, `.busy`, `.confined`. `Task(stream, source, parser, parser_version, notes=())`, `Done(task, state, reason, attempts, note)`, `Limits(memory, seconds, seconds_per_100mb, silence)`, `default_workers()` | A (구현됨) |
| `ingest/engine.py` | 엔진 루프: 락, 재기동 정리, 작업 실행(`register_root`, `ingest`). 적재 한 건의 순서(발견, 우선순위 큐, 아카이브, 같은 내용 처리, 취소)를 정한다. `ingest` 작업에 `tool`과 `stream`이 있으면 외부 도구를 그 스트림의 사본에 돌리고 출력을 적재한다(`ingest/tools.py`: `ADAPTERS`, `adapter(name)`, `executable(program)`, `run(adapter, copy, work) -> Ran`) | `Engine(case_dir, workers=None, limits=Limits(), archive_limits=None, parsers=PARSERS, command=worker.command, rules_dirs=None).run(once=False, idle=0.5) -> bool`(다른 엔진이 사건을 쥐고 있으면 아무것도 하지 않고 `False`), `priority(lineage) -> int`, `sweep_members(conn) -> int` | A (구현됨) |
| `ingest/lock.py` | 사건 폴더마다 엔진 하나. `engine.lock`을 연 채 잡는 OS 락 | `acquire(case_dir) -> EngineLock \| None`(기다리지 않는다. `None`은 다른 엔진이 쥐고 있다는 뜻), `EngineLock.release()`, `EngineLock.held`, `with` 문 지원 | A (구현됨) |
| `frames.py` | 엔진과 워커 사이의 프레임 형식과 검사 | `encode(frame) -> bytes`, `decode(body) -> Frame`, `read(stream) -> Iterator[Frame]`, `take(stream, size)`. 프레임은 `Request`, `Start`, `RawRecord`, `ParseIssue`, `End`. 형식에 맞지 않으면 `FrameError(reason)`. `VERSION`, `FRAME_MAX` | A (구현됨) |
| `worker.py` | 스트림 하나를 파싱해 프레임으로 내보낸다 | `command() -> list[str]`(워커를 띄우는 명령), `main(stdin, stdout) -> int`(종료 코드), `serve(request, source, out, parsers)`. 표준 입력에 요청, 표준 출력에 프레임. 종료 코드 `EXIT_OK`(0), `EXIT_REQUEST`(2), `EXIT_PARSER`(3), `EXIT_PIPE`(4). DB를 열지 않는다 | A (구현됨) |
| `parsers/` | 형식별 레코드 추출 | `class Parser(Protocol)`: `name`, `version`, `artifacts`, `origin`, `fidelity`, `sniff(head, name)`, `parse(src, ctx)`. `RawRecord`, `ParseIssue`, `ParseContext`, `HEAD_BYTES`. `registry.choose(head, name) -> Choice(parser, score, broken)`, `registry.get(name)`, `registry.stream_name(lineage)`, `registry.PARSERS`. `text.TextParser`(범용 텍스트), `windows_evtx.EvtxParser`, `mft.MftParser`, `usn.UsnParser`, `windows_registry.RegistryParser`, `prefetch.PrefetchParser`(`xpress.decompress`), `windows_lnk.LnkParser`, `linux.SyslogParser`·`AuditParser`·`JournalParser`·`EtcTimezoneParser`, `cloud.CloudTrailParser`, `network_logs.ZeekParser`·`SuricataParser`(줄 공통 `lines.LineParser`), `pcap.PcapParser`, `pe.PeParser`, `csvfile.CsvParser`(CSV 공통 `csvfile.CsvReading`), `tool_output.HayabusaCsvParser`·`HayabusaJsonParser`·`PlasoCsvParser`·`PlasoJsonParser`·`EzToolsCsvParser`(`origin='tool_output'`), `export.parsers()`(프로필마다 `export:<이름>`, `export.load`, `export.profiles`). 동반 파일: 파서의 선택 메서드 `companions(name) -> {이름: 파일 이름}`, `companions(parser, name)`, `ParseContext.companions` | A (계약·등록부·텍스트 구현됨), B (EVTX·$MFT·$J·레지스트리·Prefetch·LNK·Linux·CloudTrail·Zeek·Suricata·PCAP·PE·도구 산출물·CSV 구현됨) |
| `ingest/fsrows.py` | `$MFT`·`$J` 레코드를 파일시스템 행으로. 필드 검사, FILETIME 변환(Timeliner), `si_lt_fn`·`usec_zero` 계산 | `Rows(stream_uid, artifact, origin).take(ref, fields) -> row \| None`(행이 될 수 없으면 `ValueError`), `source_id(conn, stream_id, kind, lineage, origin)`, `clear(conn, stream_id, limit)`, `volume(lineage)`, `KINDS` | B (구현됨) |
| `normalize/` | 정규화 열과 `attrs`를 만드는 유일한 계층 | `compile(directory=None) -> Normalizer`(오류는 `MappingError(file, problem)`), `default()`, `norm_hash(dir=None) -> bytes`, `Normalizer.apply(fields, artifact) -> Normalized(artifact, host, channel, event_code, lane, event_type, columns, attrs, summary, times, mapping, issues, fqdn)`, `TimeSource(field, kind, raw, format)`, `Normalizer.sigma`(Sigma 이름 → 표준 필드), `lookup(fields, path)` | B (구현됨) |
| `timeliner.py` | 시각 열을 만드는 유일한 모듈 | `resolve(raw, ctx=TimeContext(origin, tz_name, tz_basis, year_hint), fmt='auto') -> TimeValue(ts_us, ts_naive_us, ts_unc_us, tz_basis, tz_conf, ts_raw)`(오류는 `TimeError`), `FORMATS`, `resolve_time(conn, host_id, tz_name, tz_basis, rev) -> int`, `zone(name)`, `windows_zone(name)`, `year_for(month, day, hint)` | B (구현됨) |
| `rules/` | 정규화된 레코드에 규칙 평가 | `load(folder, aliases, standard, source=, license=) -> Ruleset`, `builtin(normalizer, more=()) -> Ruleset`(`more`는 사람이 준 규칙 폴더), `Ruleset.match(view) -> tuple[rule_uid]`, `Ruleset.explain(view)`(규칙마다 일치한 필드), `Ruleset.candidates(view)`(색인으로 고른 후보), `Ruleset.active`, `Rule.skip_reason`, `Rule.tags`, `view_of(artifact, channel, event_code, lane, columns, attrs, host, raw=None)`(`raw`는 파서가 읽은 레코드. SigmaHQ 이름으로 적은 필드는 거기서 먼저 찾는다), `compile_rule`. DB를 import하지 않는다(워커가 쓴다). 탐지 행과 `rescan_rules`는 `ingest/detections.py`(`ensure`, `rescan`, `counts`), 재정규화는 `ingest/renormalize.py`(`run`) | B (구현됨) |
| `store/query.py` | 봉인 필터를 포함한 이벤트 조회 | `select_events(conn, filter, *, cursor, limit, budget) -> QueryPage`, `count_events(conn, filter, *, budget) -> Count`, `get_event(conn, event_uid \| cite) -> Row \| None`, `scan(conn, filter, *, budget, rows) -> Scanned`(분석 모듈용 전체 훑기), `group_counts(conn, filter, by, *, bucket_us) -> AnalysisResult[GroupCount]`, `select_files(conn, FileFilter, ...) -> QueryPage`($MFT 행), `cited(conn, cite) -> Cited`(인용 실존, `E_CITE_NOT_FOUND`), `candidates_of`, `streams_page`, `overview`, `rules_info`, `hosts_info`, `root_of` | C (구현됨) |
| `store/rawstore.py` | 원문 압축과 해제 | `decode(codec, payload, dictionary)`, `payload(conn, raw_id)`, `get_raw(conn, event_uid) -> bytes`, `text(data)`. import할 수 있는 곳은 원문 보기(`core/raw_view.py`), 재정규화 작업, 구문 검색 검증 셋뿐 | C (구현됨) |
| `query/` | 반환형, 필터, 검색 방식, 커서 | `QueryPage`, `ScanReport`, `AnalysisResult`, `UnitCoverage`, `Filter.of(mapping)`, `Reader`, `search.search(conn, text, mode, filter, *, cursor, limit, budget) -> QueryPage`(낱말·구문·부분 문자열), `encode_cursor(filter_sha256, Position)`, `decode_cursor(cursor, filter_sha256)` | C (구현됨) |
| `coverage.py` | 로그 단위와 완결성 | `measure(conn, filter) -> Coverage(units, completeness, reasons, unclassified)`, `unit_coverage`, `completeness`, `gaps(conn, filter)` | C (구현됨) |
| `expect.py` | 부재 판정과 사유 집계 | `evaluate(conn, template_id, params) -> Verdict`, `evaluate_free`, `check_expected(evidence, analysis, expectation_uid) -> ExpectationRun`, `recheck_candidates(evidence, analysis)`, `collection_requests(evidence, analysis) -> AnalysisResult`, `export_only(conn)`. 정책은 `policy/`(`load`, `builtin`, `policy_hash`) | C (구현됨) |
| `raw_view.py` | 원문 한 건(봉인 확인, `untrusted_evidence`, 자른 것을 알림) | `raw(conn, cite, limit) -> RawView` | C (구현됨) |
| `analysis/` | Evidence Atlas 분석 모듈을 조회 계층 위에 다시 쓴 것. 조회 계층으로만 읽고 `AnalysisResult`(그리고 `notes`)를 돌려준다 | `lateral.lateral_movement`·`chains`·`chains_within`(잘렸는지 함께 돌려준다)·`hybrid_pivot`, `crossref.cross_reference`, `contradictions.detect`, `corroboration.corroborate`, `anomaly.detect`, `triage.brief`, `timeline.page`·`lanes`, `candidates.list_candidates` | C (구현됨) |
| `reasoning.py`, `board.py` | 추론 기록과 보드 초안(분석 DB). 판정·채택은 하지 않는다 | `open_hypothesis`, `update_hypothesis`, `add_expectation`, `cite`, `record_decision`, `mark_gap`, `record_check`, `tree`, `propose_link`, `approved_mappings`, `read_focus`·`write_focus`; `board.pin`·`annotate`·`chain`·`add_step`·`link` | C (구현됨) |
| `ingest/candidates.py` | 엔진이 적재 끝에 남은 후보를 다시 계산 | `refresh(conn)`, `found(conn)` | C (구현됨) |
| `accuracy.py` | 정확도 벤치 엔진 층(합성 세트와 채점기) | `CASES`, `run(folder) -> Report`, `score` | C (구현됨) |
| `mcp_server.py`, `viewer.py` | MCP 서버(stdio, `--http`)와 뷰어(HTTP, 읽기 경로와 사람 쓰기 경로) | `mcp_server.Server(case_dir, transport).serve(stdin, stdout)`, `mcp_server.http_server(server, port) -> (httpd, token)`, `viewer.serve(case_dir, port)`. CLI `casestrata mcp [--http]`, `casestrata viewer` | C, D (구현됨) |
| `seal.py` | 암호구, 봉인 키, 승인 체인 | `check_passphrase`, `derive(passphrase, salt, params)`, `create_key(analysis, passphrase)`, `open_key(analysis, passphrase) -> Key`(틀리면 `E_UNLOCK_INVALID`), `sign(analysis, key, target_kind, target_id, decision, digest_input, policy_hash, note) -> Approval`, `rekey(analysis, old, new_passphrase)`, `reset_key`, `keyring(analysis, passphrase)`·`keyring_from(analysis, key)`, `verify_chain(analysis, ring, expected_head) -> {rows, head, expected_head_found}`, `head(analysis)`, `canonical(value)`, `digest_of(body)` | 0 (형식), D (구현됨) |
| `digest.py` | 본 것과 봉인하는 것의 일치(10.4~10.6) | `digest_input(evidence, analysis, target_kind, target_id, decision, proposal=None) -> dict`, `view_digest(body)`, `review(...) -> {digest_input, view_digest, orphans, state}`, `state_of(evidence, analysis, kind, id) -> {approval_uid, decision, stale} \| None`, `confirmed(...)`, `is_stale(...)`, `verify_seals(evidence, analysis, ring, expected_head) -> {rows(valid/stale/forged/unverifiable_key), head, unapproved, intact}` | D (구현됨) |
| `unlock.py` | 잠금 해제 세션(10.2) | `Unlocker(open_analysis).status()`, `.setup(passphrase)`, `.unlock(passphrase) -> {token, idle_s}`, `.lock()`, `.key(token) -> Key`, `.reauth(token, passphrase)`, `.rekey(token, passphrase, new_passphrase)`. `IDLE_S`, `FAIL_LIMIT`, `LOCK_S` | D (구현됨) |
| `decide.py` | 사람 판정과 그것이 여는 쓰기 | `approve(evidence, analysis, key, target_kind, target_id, decision, view_digest, note, proposal) -> Approval`(`E_DIGEST_MISMATCH`), `grant_job(control, evidence, analysis, key, job_uid, decision, view_digest)`, `register_root(control, evidence, analysis, key, proposal, view_digest)`, `root_proposal`, `mapping_proposal(onprem, cloud)`, `job_kind`, `job_proposal`, `report_review(evidence, analysis)`, `seal_report(evidence, analysis, key, view_digest) -> (Approval, sha256)`(`E_SEAL_STALE`). `DECISIONS` | D (구현됨) |
| `report.py` | 보고서 절과 스냅숏 본문 | `template(id)`, `save_section(analysis, template_id, section_id, body, origin, author, negative_claims)`(`E_LOCKED_SECTION`, `E_ABSENT_POLICY`), `sections`(절마다 `latest`·`active`·`pending_ai`), `history`, `locked_section(evidence, analysis)`, `build(evidence, analysis) -> body`, `snapshot_sha`, `snapshots`, `snapshot(analysis, sha256)`, `render_html(body)`, `render_markdown(body)` | D (구현됨) |
| `impact.py`, `stix.py` | 영향 범위 목록(10.9), 외부 공유용 IOC | `impact.build(evidence, analysis) -> {header, items}`, `to_csv`, `to_json`, `safe_cells`; `stix.bundle(evidence, analysis)` | D (구현됨) |
| `case_export.py` | 사건 패키지 | `export(case_dir, out) -> manifest`, `verify(package, expected_head=None, passphrase=None) -> {problems, intact, manifest, chain}`(`passphrase`를 주면 승인 체인의 행마다 서명까지 본다) | D (구현됨) |
| `accuracy_ai.py` | 정확도 벤치 AI 층(합격선 없음) | `score_run(case_dir, key) -> RunScore`, `summarize(runs)`, `load_key(path)` | D (구현됨) |

단계 열은 그 모듈을 만드는 Phase다.

### 2.2 import 규칙 (정적 검사로 강제)

1. `crossref`, `lateral`, `anomaly`, `candidates`, `contradictions`, `reports`, `mcp_server`는 `store/rawstore`와 `sqlite3`를 import하지 않는다.
2. `parsers/*`는 `store`, `normalize`, `timeliner`를 import하지 않는다.
3. `seal.sign`을 부를 수 있는 곳은 뷰어의 사람 전용 핸들러와 CLI다. `mcp_server`에서 도달할 수 있는 호출 그래프에 있으면 실패다.
4. `sqlite3.connect`는 `connect.py`에서만 부른다.
5. `datetime.utcfromtimestamp`와 `replace(tzinfo=timezone.utc)`는 `timeliner.py` 밖에서 금지한다.
6. 증거 행의 맨 리스트를 반환하는 공개 함수는 실패다. `QueryPage`나 `AnalysisResult`를 반환한다.
7. `worker.py`가 import로 닿는 모듈은 `sqlite3`, `connect`, `store`, 네트워크 모듈을 import하지 않는다(설계 명세 3.4의 규칙 6). 거쳐 가는 패키지의 `__init__`도 닿는 것으로 센다.

검사는 `tests/test_import_boundaries.py`가 한다. 소스를 실행하지 않고 구문 트리로 본다. 규칙마다 검사기가 있고, 검사기는 지어낸 소스 몇 줄로 먼저 시험한 뒤 실제 트리에 적용한다. 코어에는 엄격하게 적용한다. Evidence Atlas 모듈 중 규칙 4와 5를 어기는 것은 목록으로 고정해 두었고(각 6개), 이 목록은 줄어들 수만 있다. Phase D에서 그 모듈을 지워 지금은 비어 있다. 규칙 3과 6도 대상 모듈(`seal.py`, `store/query.py`, `query/`)이 생긴 뒤 실제 트리에 적용하고 있다. 규칙 2와 7은 Phase A 묶음 A6에서 `parsers/`와 `worker.py`가 생기면서 실제 트리에 적용되기 시작했다. 규칙 3과 7은 호출 그래프 대신 모듈 단위 도달 가능성으로 본다(더 엄격하다). 규칙 2는 설계 명세 3.4에 따라 DB(`sqlite3`, `connect`, `store`)와 네트워크 모듈도 함께 금지한다. Phase B에서 워커가 `normalize`, `timeliner`, `rules`를 import하면 그 모듈들도 규칙 7의 대상이 된다.

같은 테스트가 함께 보는 것:

- 규칙 4의 범위. `sqlite3.connect`는 호출뿐 아니라 이름을 언급하는 것(별칭에 담기)도 잡고, `sqlite3.Connection(...)`을 직접 부르는 것도 잡는다. 연결의 권한 검사를 떼는 `set_authorizer`, 검사 없는 연결을 주는 `connect.open_admin`, 팩토리 내부 함수 `connect._connect`, 마이그레이션 동안 검사를 바꿔 끼우는 `connect.migration_statements`를 쓰는 모듈도 고정한다. `scripts/`의 도구도 같이 훑는다.
- 설계 명세 3.4의 원문 저장소 규칙(`store/rawstore`를 import할 수 있는 곳은 세 곳). 허용 목록(원문 보기, 재정규화, 구문 검색 검증) 밖의 모듈이 import하면 테스트가 실패한다.
- 한계. 구문 트리 검사는 별칭을 끝까지 따라가지 못한다(`C = sqlite3.Connection` 뒤의 `C()` 같은 것). 거기서 새는 것은 T3로 본다.

### 2.3 Evidence Atlas 모듈의 처리

Evidence Atlas의 모듈 39개와 테스트 68개는 Phase 0에서 처리 방법을 정했고, Phase D에서 남은 것을 지웠다. 아래는 그 요약이다.

| Evidence Atlas 모듈 | CaseStrata에서 | 비고 |
|---|---|---|
| `model.py`, `kinds.py`, `store.py`, `filesystem.py` | 대체 | `core/ids.py`, 필드 사전, `core/store/*`, `fs_rows` |
| `engine.py`, `pipeline.py`, `bundle_ingest.py`, `parallel_ingest.py` | 대체 | `core/ingest/`, `core/accessor/` |
| `adapters.py`, `adapters_v3.py`, `adapters_f.py`, `pcap_adapter.py`, `cloud.py` | 대체 | `core/parsers/` + 매핑 YAML |
| `orchestrator.py`, `toolchain.py` | 삭제 | v1의 외부 도구 실행기와 버전 고정은 옮기지 않았다. 지금의 외부 도구 실행은 사람이 요청할 때만 하는 `ingest/tools.py`다(결정 기록 006) |
| `sigma_engine.py`, `rule_packs.py` | 대체 | `core/rules/` |
| `timeline.py`, `crossref.py`, `corroboration.py`, `contradictions.py`, `anomaly.py`, `lateral.py`, `triage_brief.py`, `agent_tools.py` | 전환 | 읽기 경로를 `store/query.py`로 바꾸고 `AnalysisResult`를 반환 |
| `reasoning.py`, `candidates.py`, `agent_loop.py`, `reports.py`, `workflow.py`, `case_export.py` | 전환 | 분석 DB 스키마, 승인 체인, 인용 키에 맞춘다 |
| `shared_focus.py` | 대체 | `focus_state` 표 |
| `app_runtime.py`, `viewer.py`, `mcp_server.py`, `__main__.py` | 전환 | 프로세스 분리, 잠금 해제 세션, 응답 봉투 |
| `auth.py`, `mcp_bridge.py` | 삭제 후보 | Evidence Atlas에서 범위 밖으로 뺀 기능 |
| `bench.py` | 대체 | 속도와 용량은 `scripts/bench_core.py`(Phase 0), 탐지 채점은 정확도 벤치(Phase C) |

---

## 3. 역할 경계 매트릭스

이 표는 권한을 우회할 수 없다는 계약이다. MCP 도구나 HTTP 경로를 더할 때 이 표를 통과해야 한다.

| 행위 | 엔진 | AI (MCP) | 사람 (뷰어) | 강제 수단 |
|---|---|---|---|---|
| 증거 읽기, 검색, 교차 조회 | 읽기 | 읽기 | 읽기 | 읽기 전용 연결, 봉인 필터 |
| 증거 루트 등록 | 실행 | 불가 | 전용 (암호구 재입력) | 도구 목록에 없음, `evidence_roots.approval_uid` |
| 내보내기 조건 선언 | 기록 | 불가 | 전용 (암호구 재입력) | 도구 목록에 없음, 승인 체인 |
| 적재 시작 | 실행 | 등록된 루트만. 새 경로는 승인 대기 | 요청과 승인 | 제어 DB의 CHECK |
| 재파싱, 재해석, 시간대 지정 | 실행(재해석과 시간대 지정. 재파싱 작업은 엔진이 아직 하지 않는다) | 승인 대기 요청만(MCP에 이 요청을 만드는 도구는 없다) | 승인 | 제어 DB의 CHECK, `interp_revisions` |
| 가설, 기대 증거, 인용, 공백 작성 | 불가 | 쓰기 | 쓰기 | 인용 형식 CHECK, 실존 확인 |
| 기대 증거 검사 | 불가 | 실행. `absent`는 서버 템플릿으로만 | 실행 | DB 트리거, 정책 해시 |
| 가설과 근거의 판정 | 불가 | 불가 | 전용 | 승인 체인, 도구 목록에 없음 |
| 남은 후보 처리, 정상 예외 등록 | 후보 집계만 | 연결 제안만 | 전용 | `approval_uid` FK와 CHECK |
| 보드 작성 | 불가 | 초안만 | 작성, 수정, 채택 | 채택은 승인 체인의 `adopt` 행 |
| 보고서 절 작성 | 불가 | 초안만. 잠금 절은 거부 | 수정. 잠금 절은 거부 | 추가 전용 트리거, 잠금 절 CHECK |
| 보고서 봉인 | 불가 | 불가 | 전용 (암호구 재입력) | 승인 체인의 `seal` 행, 스냅숏 |
| 반출 | 작업으로는 하지 않는다(사건 패키지는 `casestrata export`가, 보고서·영향 범위·STIX 파일은 뷰어가 직접 쓴다) | 못 한다(MCP에 반출 도구가 없다) | 요청 | 제어 DB의 CHECK |
| 정책과 자원 한도 변경 | 불가 | 불가 | 전용 | 정책 해시, 기록 |
| 공유 시야 | 무관 | 읽기, 제안 칩 | 보고 있는 화면 송신 | `focus_state`의 슬롯 분리 |

---

## 4. 인터페이스 계약

### 4.1 공통 규약

- 에러 본문은 HTTP, MCP, CLI가 같다: `{"code", "message", "retryable", "detail"}`. 코드 목록은 `05_DESIGN_SPEC.md` 11장에 있다.
- 증거 행을 돌려주는 응답은 모두 같은 봉투를 쓴다: `rows`, `total`, `total_kind`, `scan_complete`, `has_more`, `next_cursor`, `excluded`, `completeness`, `coverage`, `generation`, `generation_changed`.
- 밖으로 나가는 식별자는 `*_uid`와 인용 키(`ev:`, `fs:`, `usn:`, `st:`)뿐이다.
- 목록 응답에는 원문을 넣지 않는다. 원문은 한 건씩 받는다.
- 개별 경로와 도구의 전체 목록은 Phase C에서 Evidence Atlas의 HTTP 85개와 MCP 도구를 전환하면서 확정한다. Evidence Atlas 문서마다 MCP 도구 수가 54와 57로 달랐으므로 구현 시점의 실제 수를 적는다.

### 4.2 HTTP (뷰어)

- `127.0.0.1`에만 묶는다. `Host`가 `127.0.0.1:<포트>`나 `localhost:<포트>`가 아니면 거부한다. 상태를 바꾸는 요청은 `Origin`이 뷰어 자신이 아니면 거부한다.
- `GET /`는 토큰이나 쿠키를 주지 않는다.
- 사람 전용 쓰기 API는 `X-CS-Unlock` 헤더가 있어야 한다. 토큰은 페이지의 JS 메모리에만 둔다.

Evidence Atlas와 비교해 새로 생기거나 계약이 바뀌는 경로:

| 경로 | 용도 | 조건 |
|---|---|---|
| `POST /api/unlock`, `POST /api/lock` | 승인 암호구로 잠금 해제와 잠금 | 실패 5회면 잠금(`E_UNLOCK_LOCKED`) |
| `GET /api/review/<kind>/<uid>` | 판정 화면의 재료. `digest_input`과 `view_digest`를 준다 | |
| `POST /api/approvals` | 판정, 채택, 후보 처리 | `X-CS-Unlock`, `If-Match` |
| `POST /api/roots`, `POST /api/roots/<label>/manifest` | 증거 루트 등록, 내보내기 조건 선언 | 암호구 재입력 |
| `POST /api/jobs/<uid>/authorize` | AI가 요청한 작업의 승인 | 암호구 재입력 |
| `POST /api/report/seal` | 보고서 봉인 | 암호구 재입력. stale 근거면 `E_SEAL_STALE` |
| `GET /api/streams`, `GET /api/coverage/units` | 스트림 원장, 로그 단위와 공백 | |
| `GET /api/coverage/requests` | 추가 수집 요청 목록 | |
| `GET /api/scope/impact`, `POST /api/export/impact` | 영향 범위 목록 조회와 반출 | 반출은 `X-CS-Unlock` |
| `GET /api/raw/<event_uid>` | 원문 한 건 | |
| `GET /api/seal/head`, `GET /api/seal/verify` | 승인 체인의 머리, 검증 결과 | 검증은 잠금 해제 필요 |

Evidence Atlas의 조회 경로(타임라인, 파일시스템, 검색, 그래프, 탐지, 교차 조회, 보드, 보고서, AI 관제)는 이름을 유지하고 응답을 4.1의 봉투로 바꾼다.

Phase D에서 구현하며 정한 것(`core/viewer.py`):

- 잠금 해제: `GET /api/unlock`(상태), `POST /api/setup`(암호구가 없는 사건의 첫 설정), `POST /api/unlock`, `POST /api/lock`, `POST /api/rekey`(옛 암호구와 새 암호구).
- 판정 화면의 재료: `GET /api/review/<kind>/<id>?decisions=a,b&proposal=`는 화면의 선택지마다의 다이제스트를 한 읽기 스냅숏에서 준다(선택을 바꿔도 화면이 보지 않은 상태로 승인되지 않는다). 응답의 `target_body`는 다이제스트에 해시로 들어간 대상 본문이고, 판정 창은 이것으로 대상을 그린다. 409를 받으면 창을 새 상태로 다시 그린다. AI 요청은 `GET /api/review/job/<job_uid>?decisions=`가 작업에서 제안 본문을 만든다.
- 사람 쓰기(`X-CS-Unlock`): `POST /api/approvals`(판정·채택·후보 처리·정상 예외·철회, `If-Match`. 권한 부여 종류(`evidence_root`, `source_manifest`, `ingest_request`, `reinterpretation`)는 `E_REAUTH_REQUIRED`로 거절한다), `POST /api/hypotheses`, `POST /api/board/pins`·`annotations`·`chains`·`steps`·`links`·`refs`, `PUT /api/board/edit`, `POST /api/saved`, `POST /api/report/section`, `POST /api/export/impact`, `POST /api/export/requests`(추가 수집 요청 목록 CSV). `POST /api/rules/rescan`은 지금 규칙으로 탐지를 다시 계산하는 `rescan_rules` 작업을 넣는다(2026-12-01. 본문 없음. 응답은 `job`과 `already`: 이미 기다리거나 도는 작업이 있으면 그것을 돌려주고 `already: true`). `GET /api/rules`는 규칙 목록(`rules`: 규칙 ID마다 `rule_uid`, `title`, `level`, `state`, `source`, `tags`, `skip_reason`)과 엔진이 마지막으로 돌린 규칙셋의 요약(`summary`: `active`, `skipped`, 사유별 `reasons`, `ruleset`)을 준다.
- 암호구 재입력(`X-CS-Unlock` + 본문의 `passphrase` + `If-Match`): `POST /api/approvals/grant`(권한 부여 종류의 승인. 신원 매핑은 `reinterpretation`의 `authorize`·`revoke`), `POST /api/roots`(내보내기 선언은 본문의 `manifest`로 등록과 함께 한다. 따로 선언하는 `POST /api/roots/<label>/manifest`는 아직 없다), `POST /api/jobs/<uid>/authorize`(`decision`: `authorize`·`reject`), `POST /api/report/seal`.
- 조회 추가: `GET /api/board`(항목마다 `judgment`), `GET /api/reasoning/tree`(가설·기대 증거마다 `judgment`), `GET /api/report`·`/api/report/history`·`/api/report/preview`, `GET /api/report/snapshot/<sha256>?format=json|html|md`, `GET /api/export/stix`(파일로 받는다), `GET /api/mission`(최근 AI 도구 호출과 전체 수, 세션, 작업), `GET /api/findings`, `GET /api/coverage/matrix`, `GET /api/coverage/gaps`, `GET /api/hosts`, `GET /api/rules`, `GET /api/memory`, `GET /api/file/<fs:…>`.
- 봉인한 보고서의 HTML은 스크립트가 없고 자체 CSP(`default-src 'none'`)로 나간다. 반출 파일은 `Content-Disposition: attachment`다.

Phase E에서 더한 것(수사 지도와 협업 흐름, `docs/design/PRODUCT_FLOW_AND_UI.md`):

- 조회: `GET /api/map`(점, 선, 상태 넷, 공격자, 순서 키, 시간대 미정 목록, 공격자별 킬체인 띠, 변경 토큰), `GET /api/changes`(변경 토큰만. 화면이 2초마다 묻는다), `GET /api/actors`(공격자와 판정), `GET /api/review_notes`(AI 교차 검토 의견과 처리), `GET /api/graph/near?kind=&value=`(관계 그래프에서 이어진 것), `GET /api/report/snapshot/<sha256>?format=docx|timeline.csv|ioc.csv|impact.csv`(봉인본의 뼈대와 표. 봉인 번호와 해시가 찍힌다).
- 사람 쓰기(`X-CS-Unlock`): `POST /api/actors`(새 공격자, 구성원 더하기·빼기), `PUT /api/actors/label`(이름·색). 공격자 채택(`actor`의 `adopt`)과 의견 처리(`review_note`의 `apply`·`dismiss`, 여러 건이면 대상 ID가 `rvn_set_<해시>`이고 `proposal.notes`에 목록)는 `POST /api/approvals`다.
- 암호구 재입력: `POST /api/host_tz`(호스트 시간대 지정. `reinterpretation`의 `authorize`, 대상 `tz:<호스트>`). AI가 제안한 증거 폴더는 `POST /api/jobs/<uid>/authorize` 한 번으로 등록과 적재가 함께 시작된다(제안의 `ingest: true`).
- 뷰어는 시작할 때 사건 폴더에 `viewer.json`(포트, PID)을 쓰고 끝날 때 지운다. MCP 서버가 이것으로 실행 중인 뷰어를 찾는다.

### 4.3 MCP

- 뷰어와 다른 프로세스다. `--http`면 별도 포트와 실행마다 바뀌는 베어러 토큰을 쓴다.
- 증거에서 온 문자열은 데이터 필드에만 들어가고 `untrusted_evidence: true` 표지를 단다. 도구 설명이나 안내 문장에 섞지 않는다.

| 묶음 | 할 수 있는 일 | 할 수 없는 일 |
|---|---|---|
| 적재와 작업 | 등록된 루트의 적재 시작, 작업 상태 조회 | 루트 등록, 새 경로 적재, 재파싱·재해석의 직접 실행 |
| 오리엔테이션 | 통계, 브리프, 사건 메모리, 스트림 원장과 커버리지 조회 | 정상 예외 등록 |
| 공유 시야 | 사람 슬롯 읽기, 제안 칩 | 화면 강제 전환 |
| 탐색과 교차 | 필드 질의, 전문 검색, 파일시스템 검색, 원문 한 건, 시간 구간, 그래프 이웃, 교차 조회, 탐지, 이상치, 모순 | 원문 일괄 반출 |
| 추론 기록 | 가설, 기대 증거, 분기 판단, 인용, 공백, 검사 실행 | 판정. 자유 술어의 `absent` |
| 남은 후보와 보드 | 후보 조회, 연결 제안, 핀·체인·단계·연결의 초안 | 후보 처리, 채택, 사람이 쓰거나 채택한 항목의 수정 |
| 커버리지와 보고서 | 커버리지와 해석 범위 조회(`coverage_units`, `artifact_scope`), 추가 수집 요청 목록과 영향 범위 조회(`collection_requests`, `impact_list`), 보고서 절 조회와 초안(`report_sections`, `draft_report_section`. 본문의 인용 키가 가리키는 증거가 없으면 `E_CITE_NOT_FOUND`, 인용 옆의 호스트·주소·시각이 증거와 어긋나면 응답의 `citation_checks`) | 잠금 절 쓰기, 봉인, 반출 파일 쓰기 |
| 수사 지도와 협업(Phase E) | 모든 도구 호출에 `from`(출발 단서)과 `because`(이유)를 달아 탐색 단계로 남기기, 공격자 구분 제안(`propose_actor`, `assign_actor`, `actors`), 교차 검토 의견(`review_note`, `review_notes`), 증거 폴더 제안(`propose_evidence_root`), 분석가가 고른 점 읽기와 근거 점 강조(`focus_read`, `focus_suggest`의 `highlight`) | 공격자 채택, 의견 처리, 증거 폴더 등록(제안만) |

MCP에 없는 도구: 판정, 채택, 후보 처리, 봉인, 증거 루트 등록(제안만 한다), 내보내기 조건 선언, 정책과 자원 한도 변경, 잠금 해제.

### 4.4 CLI

| 명령 | 용도 |
|---|---|
| `casestrata engine`, `viewer`, `mcp` | 세 프로세스의 기동 |
| `casestrata init` | 사건 폴더 생성, 승인 암호구 설정(`getpass`) |
| `casestrata root add`, `ingest`, `tool`, `jobs` | 루트 등록(암호구), 적재 요청, 외부 도구 요청, 작업 조회 |
| `casestrata verify-seals` | 승인 체인 검증. 행마다 `valid`, `stale`, `forged`, `unverifiable_key` |
| `casestrata seal-head` | 승인 체인의 머리 출력 |
| `casestrata export`, `verify-export` | 사건 패키지 반출과 검증 |
| `casestrata migrate` | 이전 판이 만든 사건을 이 판의 스키마로 올린다 |

구현된 명령(`core/cli.py`)은 열세 개다. 다섯 개는 Phase A, `viewer`와 `mcp`는 Phase C, `verify-seals`·`seal-head`·`export`·`verify-export`는 Phase D, `migrate`는 스키마 버전 2를 낼 때, `tool`은 2026-12-01에 더했다. 설계에 있던 세 명령은 아직 없는 명령이다: `verify-originals`(원본을 다시 해시해 스트림 해시와 대조), `doctor`(고아 인용, 제어 DB와 사건 DB의 불일치 점검), `rules fetch`(규칙셋 받기). 규칙은 지금 사람이 받아 둔 폴더를 `engine --rules`로 가리켜 읽는다.

| 명령 | 하는 일 | 표준 출력 |
|---|---|---|
| `casestrata init CASE [--case-uid UID] [--passphrase-later]` | 사건 폴더와 세 DB를 만들고 승인 암호구를 정한다. `--passphrase-later`면 뷰어 첫 화면에서 정한다 | `case_uid` |
| `casestrata root add CASE PATH --label L [--query-export]` | 암호구를 받아 서명한 승인(`evidence_root`, `authorize`)을 남기고, 폴더나 파일을 증거 루트로 등록하는 작업을 큐에 넣는다. `--query-export`는 EDR·SIEM에서 내보낸 질의 결과라는 표시다 | 작업 ID |
| `casestrata verify-seals CASE [--head MAC]` | 암호구를 받아 승인 체인의 행마다 `valid`·`stale`·`forged`·`unverifiable_key`, 승인 체인에 없는 루트·선언(`unapproved`, 이유와 함께), 열지 못한 키의 승인에 기대는 것(`unverifiable`), 체인 머리. 위조, 머리 불일치, `unapproved`가 하나라도 있으면 종료 코드 3 | 탭 구분 목록 |
| `casestrata seal-head CASE` | 체인 머리(`seq`, `mac`) | 한 줄 |
| `casestrata export CASE OUT.zip` | 세 DB의 일관된 사본과 `manifest.json`(해시, `generation`, 체인 머리). 사건 폴더 안에는 쓰지 않는다 | 한 줄 |
| `casestrata verify-export ZIP [--head MAC] [--passphrase]` | 패키지의 해시, 남는 멤버, DB마다 무결성 검사, 승인 체인 전 행의 번호·`prev_mac`·`sealed_digest`(`--passphrase`를 주면 행마다 `mac`), 체인 머리. 맞지 않으면 종료 코드 3 | 문제 목록, 머리, 체인 요약 |
| `casestrata migrate CASE` | 이전 판이 만든 사건을 이 판의 스키마로 올린다. 분석 DB를 먼저 `backups/`에 복사하고, 이미 최신이면 `current`를 출력한다. 엔진·뷰어·MCP는 내려 두고 돌린다 | 바꾼 DB마다 한 줄 |
| `casestrata ingest CASE ROOT` | 등록된 루트(라벨이나 번호)의 적재 작업을 큐에 넣는다. 모르는 루트면 `E_ROOT_NOT_REGISTERED` | 작업 ID |
| `casestrata tool CASE TOOL STREAM` | 외부 도구(`hayabusa`, `evtxecmd`, `mftecmd`, `plaso`)를 원본 스트림 하나(인용 키 `st:...`나 계보)의 사본에 돌려 달라는 작업을 큐에 넣는다. 엔진은 환경 변수 `CASESTRATA_TOOL_<프로그램>`에 전체 경로가 적힌 프로그램만 돌리고, 없으면 작업이 `E_NOT_FOUND`로 끝난다. 출력은 `tool_output` 스트림이 된다(결정 기록 006) | 작업 ID |
| `casestrata engine CASE [--once] [--workers N] [--rules FOLDER]...` | 엔진을 띄운다. `--once`는 큐가 비면 끝낸다. `--rules`는 내장 규칙과 함께 읽을 Sigma 규칙 폴더다(하위 폴더 포함, 여러 번 줄 수 있다. 없으면 `CASESTRATA_RULES`). 그 사건의 엔진이 이미 있으면 표준 오류에 한 줄을 쓰고 0으로 끝낸다 | 없음 |
| `casestrata jobs CASE [JOB] [--limit N] [--cancel]` | 작업 목록(작업 ID, 종류, 상태, 단계, 에러 코드를 탭으로 구분, 오래된 것부터). 작업 ID를 주면 그 작업의 JSON과 진행 로그. `--cancel`은 작업 ID와 함께 쓴다: 기다리는 작업은 바로 `cancelled`가 되고, 도는 작업에는 취소 요청을 남겨 엔진이 워커·외부 도구·규칙 프로세스를 끝낸다. 이미 끝난 작업은 그대로다 | 목록이나 JSON |
| `casestrata viewer CASE [--port N]` | 뷰어(12개 화면, 읽기 경로와 사람 쓰기 경로)를 127.0.0.1에 띄운다(`--port` 0이면 빈 포트) | 주소 한 줄 |
| `casestrata mcp CASE [--http [--port N]] [--no-viewer] [--no-browser]` | 사건을 MCP로 AI에게 연다. `mcp` 역할 연결만 쓴다. `--http`면 127.0.0.1의 `POST /mcp`, 실행마다 만드는 베어러 토큰, `Origin`이 있는 요청 거부. 시작할 때 같이 보는 화면(뷰어)을 별도 프로세스로 띄우고 브라우저를 연다(Phase E). 이미 떠 있으면 다시 띄우지 않는다 | JSON-RPC, 또는 주소와 `Authorization` 줄 |

- `root add`, `ingest`, `tool`은 요청만 넣고 바로 끝난다. 일은 엔진 프로세스가 한다.
- 파일이나 파이프로 돌린 출력은 로캘의 인코딩(한국어 Windows는 cp949)을 따른다. 그 인코딩으로 쓸 수 없는 문자는 `\uXXXX`로 쓴다. JSON 안에서는 같은 문자다.
- `--workers`는 1 이상이다.
- 오류는 표준 오류에 `<에러 코드>: <설명> <detail JSON>` 한 줄이다. 엔진이 디스크 부족이나 DB 오류로 멈춘 경우도 `E_STORAGE` 한 줄로 나온다.
- 암호구는 명령 인자·환경 변수·파일로 받지 않는다. 터미널이면 `getpass`, 파이프면 표준 입력의 첫 줄이다(테스트와 자동화). Phase D 전에 `root add`가 넣던 `unsigned-<12자>` 승인 ID는 이제 서명된 `apr_` ID다. 그 전에 만든 루트는 `verify-seals`의 `unapproved` 줄에 나오고, 2026-12-01부터 그런 루트가 있는 사건은 종료 코드 3이다(승인 없는 루트는 체인 밖에서 들어온 증거다). 그 루트를 뒤늦게 승인하는 길은 아직 없다.

종료 코드: 0 성공, 1 오류, 2 사용법(`E_INVALID_PARAMS` 포함), 3 무결성 검증 실패(`E_SEAL_CHAIN`).

---

## 5. 확장 규격

코어를 늘리지 않고 붙이는 경계는 넷이다.

### 5.1 새 로그 형식

1. 기존 파서로 읽히는 형식이면 매핑 YAML만 더한다. 아니면 `core/parsers/`에 파서 1개를 더한다. 파서는 정규화, 시각 해석, DB를 모른다.
2. `normalize/mappings/`에 매핑 YAML을 더한다. 필드 사전에 있는 이름만 쓸 수 있고 `source`(공개 문서 출처)가 필수다.
3. 골든 테스트 1건을 더한다(정상 1건, 손상 1건).
4. 부재 판정에 쓰려면 `policy/expectations/`에 템플릿을 더한다. 이벤트가 기본으로 기록되는지(`logged_by_default`)를 적는다.

### 5.2 새 EDR·SIEM 제품

1. 파일로 내보낸 질의 결과만 받는다. API 커넥터는 만들지 않는다.
2. 내보내기 프로필(YAML) 1개를 더한다. 레코드에서 호스트, 논리 아티팩트, 채널, 이벤트 코드, 이벤트 시각 필드, 원 이벤트 필드의 위치를 지정한다. 그 뒤에는 5.1의 매핑이 그대로 적용된다.
3. 골든 테스트 1건을 더한다.
4. 프로필이 없어도 범용 텍스트·CSV 파서로 들어가 전문 검색은 된다.

### 5.3 새 보고서 양식

1. 템플릿 파일 1개를 더한다.
2. `확인 불가 · 미처리 후보` 잠금 절을 반드시 포함한다.
3. 렌더러 코드는 바꾸지 않는다.

### 5.4 팀 모드 (범위 밖, 경계만 유지)

1. 사건 격리의 단위는 사건 폴더와 `case_uid`다. 사건마다 파일이 다르므로 사건 단위 접근 제어를 폴더에 걸 수 있다.
2. 승인 체인의 `approver` 열과 키 식별자(`key_id`)가 있어 승인자마다 다른 키를 쓰는 구조로 넓힐 수 있다.
3. 공유 시야는 슬롯(`human`, `ai`) 키를 사용자 키로 넓힌다.
4. 증거 루트는 등록제라서 읽기 전용 공유 볼륨의 허용 목록으로 제한할 수 있다.
