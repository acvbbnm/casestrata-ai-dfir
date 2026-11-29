# Phase F 구현 계획: 호스트 아티팩트 해석

상태: 2026-11-29 사용자 지시로 개발 시작("결정은 최대한 많은 환경에 대응하도록 설계하고 F도 개발 시작"). 같은 날 기준 적합성 대조로 F0과 F9~F18을 더했다(아래 "기준 적합성 대조로 더한 단계"). 증거별 기준은 [EVIDENCE_HANDLING.md](EVIDENCE_HANDLING.md)다. 결정 항목은 `docs/spec/05_DESIGN_SPEC.md` 19장 16~21번이다. MS-CFB, ESE, LZ4는 순수 Python으로 직접 구현하고 새 의존성을 넣지 않는다. 기준 수집 목록은 KAPE, UAC(Linux·macOS·BSD), Velociraptor, CyLR로 넓게 잡는다.

## 하자

KAPE, UAC, Velociraptor 수집본은 끝까지 적재되지만, 그 안의 호스트 아티팩트 대부분은 해석되지 않는다.

- 요구사항 FR-01.1은 세 수집 도구의 수집본을 받는다고 적었다. FR-01.2의 합격 기준 "혼합 수집본이 끝까지 적재된다"는 도구가 죽지 않는지만 잰다. 증거가 해석되는지는 재지 않는다.
- 레지스트리 파서는 키 하나를 레코드 하나로 낸다(설계 명세 6.1). 매핑은 `registry/key.yaml`과 `time_zone.yaml` 두 개다. 그래서 ShimCache, BAM, ShellBags는 hex 값으로, UserAssist는 ROT13 이름으로, Amcache는 키 목록으로만 남는다. 실행 흔적을 묻는 질의에 답이 없다.
- Evidence Atlas(지원 형식 기록, 2026-11-25)는 EZ 도구를 실행해 Amcache, ShimCache, BAM, UserAssist, SRUM, Chromium History, Firefox `places.sqlite`, Velociraptor VQL 결과, UAC `live_response`, Volatility3 JSON, M365 UAL, Entra, Azure, Nginx를 읽었다. CaseStrata는 외부 도구를 실행하지 않기로 하면서 그 경로를 지웠고 대신할 파서를 넣지 않았다.
- Evidence Atlas 모듈 처리표는 `adapters_f.py`(journald, M365, 브라우저 기록)를 `core/parsers`로 대체한다고 적었다. journald만 대체됐다. `test_gate1_parity.py`의 YARA, Volatility, tshark 산출물도 `tool_output` 파서로 받는다고 적었지만, 그 파서는 Hayabusa, Plaso, EZ 도구 6종(EvtxECmd, PECmd, LECmd, JLECmd, SrumECmd, MFTECmd)만 읽는다.
- 해석하지 못한 아티팩트가 커버리지에 드러나지 않는다. 그 아티팩트로 확인해야 할 기대 증거가 있으면 "증거가 없다"와 "읽지 못했다"가 구분되지 않는다.

## 설계 결정 (권고)

- **해석 범위를 데이터로 둔다.** `core/normalize/artifacts.yaml`에 기준 아티팩트 표를 둔다. 항목마다 id, 알아보는 방법(경로 패턴과 앞머리 바이트), 기준 수집 도구, 상태(`interpreted`, `raw_only`, `unsupported`), 읽는 파서와 이벤트 종류, 미지원 이유를 적는다. 화면, MCP, 문서의 지원 목록이 이 표 하나에서 나온다.
- **해석 상태는 저장하지 않고 계산한다.** 스트림의 계보를 표의 경로 패턴에 맞추고, 그 스트림이 표가 약속한 종류의 이벤트를 냈는지 본다. 새 표를 만들지 않으므로 마이그레이션이 없다. 표를 고치면 지난 사건에도 바로 반영된다. 기대 증거 결과의 `policy_hash`에 표의 해시를 넣어, 표가 바뀐 뒤의 판정과 앞의 판정을 구분한다.
- **해석되지 않은 종류는 부재 판정에서 `unverifiable`이다.** 9.3의 조건 c에 사유 `not_interpreted`를 더한다. 조치 구분은 `tool`이다. 원본은 수집됐으니 파서를 넣거나 도구 산출물을 더하면 풀린다.
- **레지스트리는 키 레코드를 그대로 두고 해석 레코드를 더한다.** 같은 하이브 스트림에서 키 레코드 옆에 `kind`가 다른 레코드를 낸다(`shimcache`, `bam`, `userassist`, `amcache_file` 등). `record_ref`는 `key:<경로>#<n>`이다. 키 레코드의 인용은 바뀌지 않는다.
- **실행 증거와 존재 증거를 나눈다.** BAM, UserAssist, Prefetch는 `executed`다. ShimCache는 파일 수정 시각이라 `modified`이고, Amcache는 키 마지막 기록 시각이라 `first_seen`이다. 둘을 실행으로 매핑하지 않는다. 분석이 "실행됐다"를 ShimCache 하나로 말하지 않게 한다.
- **증거 SQLite는 워커 안의 전용 모듈 하나로만 연다.** 지금은 import 경계가 파서와 워커의 `sqlite3`를 막는다. 브라우저 기록과 Windows Timeline은 SQLite 파일이다. 스풀 사본과 동반 파일(`-wal`, `-journal`)을 워커 임시 폴더에 복사하고, 읽기 전용으로 열고, SELECT 말고는 모두 거부하는 authorizer를 건다. 원본은 열지 않는다. 경계 규칙의 예외는 ADR 003으로 남긴다(결정 항목 18).
- **포맷은 공개 문서로 구현한다.** 13.3 클린룸 규칙대로 GPL, AGPL 코드를 읽지 않는다. 매핑 YAML의 `source`에 공개 출처를 적는다. 구조의 오프셋과 버전 차이는 구현 전에 공개 문서와 실제 샘플로 다시 확인한다. 이 계획에 적은 구조는 출발점이다.

## 작업 순서

진행 방식은 레포 `CLAUDE.md`의 개발 방식을 따른다. F0~F17을 끝까지 만들고, 단계 끝에 전체 테스트, diff 검수, 목적 검수(F0)를 한 번씩 하고 로컬 커밋한다. 묶음 사이에서 멈추지 않는다. F18은 결정 뒤에 한다. 2026-11-29 기준 F1~F5는 만들었고 커밋하지 않았다.

### F1. 기준 표, 커버리지, `not_interpreted` (먼저)

**내용:** 하자를 먼저 드러낸다. `artifacts.yaml`에 KAPE `!SANS_Triage` 대상, UAC 기본 프로필(`ir_triage`), Velociraptor 오프라인 수집기 기본 산출물의 항목을 적는다. 발견한 스트림마다 표의 항목을 붙여 계산하는 모듈을 둔다. 커버리지 화면, 개요, MCP `coverage`가 호스트별로 해석 / 원문만 / 미지원 목록을 낸다. 수집 도구의 폴더 모양을 알아보면, 그 도구가 보통 모으는데 없는 항목을 추가 수집 요청 목록(9.6)에 넣는다. 부재 판정에 `not_interpreted`를 더한다.
**완료 기준:**
- KAPE 모양의 합성 수집본을 넣으면 표에 없는 파일이 0개이고, 원문만인 항목과 미지원 항목이 이유와 함께 나온다.
- 레지스트리 하이브만 있고 해석 레코드가 없는 사건에서, 그 종류를 보는 기대 증거가 `absent`가 아니라 `unverifiable`(`not_interpreted`)이다.
- `policy_hash`가 표의 해시를 포함한다.
**검증:** `tests/test_core_artifacts.py`(새로), `test_core_coverage.py`, `test_core_expect.py`, `test_core_mcp_server.py`
**의존:** 없음
**파일:** `core/normalize/artifacts.yaml`, `core/coverage.py`, `core/expect.py`, `core/policy/policy.yaml`, `core/mcp_server.py`, `core/viewer.py`, `static/js/screens/coverage.js`
**크기:** M

### F2. 실행 흔적: ShimCache, BAM·DAM, UserAssist, Amcache

**내용:** `windows_registry.py`가 키 레코드 옆에 해석 레코드를 낸다.
- ShimCache: SYSTEM `ControlSet00N\Control\Session Manager\AppCompatCache`. Windows 10·11의 `10ts` 항목과 Windows 7 형식. 경로, 파일 수정 FILETIME, 목록 순서. 시스템이 종료할 때만 써진다는 것을 요약에 적는다.
- BAM·DAM: `Services\bam\State\UserSettings\<SID>`(이전 빌드는 `bam\UserSettings`). 값 데이터 앞 8바이트가 마지막 실행 FILETIME이다. 사용자 SID를 행위자로 둔다. `\Device\HarddiskVolumeN` 경로는 그대로 둔다.
- UserAssist: NTUSER `Explorer\UserAssist\{GUID}\Count`. 값 이름의 ROT13을 풀고, 72바이트 데이터에서 실행 횟수와 마지막 실행 FILETIME을 읽고, KnownFolder GUID를 경로로 바꾼다.
- Amcache.hve: `InventoryApplicationFile`(경로, `FileId`의 SHA-1, 크기, 게시자, 링크 날짜), `InventoryApplication`, `InventoryDriverBinary`, 옛 `Root\File` 형식.
**완료 기준:** 공개 샘플 하이브나 직접 만든 하이브의 골든 테스트에서 종류별 이벤트가 나오고, 시각의 `time_kind`가 위 결정대로다. 손상된 값은 그 항목만 잃고 `degraded` 문제로 남는다.
**검증:** `test_core_registry.py`, 골든 매핑 테스트
**의존:** F1
**파일:** `core/parsers/windows_registry.py`(또는 `core/parsers/registry_artifacts/`), `core/normalize/mappings/registry/*.yaml`, `core/normalize/fields.yaml`
**크기:** L (종류마다 나눠 커밋해도 된다)

### F3. 지속성: 레지스트리 지속성 키, 예약 작업 XML, WMI

**내용:** Run·RunOnce(Wow6432Node 포함), Services(`ImagePath`, `Start`, `ServiceDll`), Winlogon(`Shell`, `Userinit`), IFEO `Debugger`, AppInit, TaskCache(`Tree`, `Tasks`의 동적 정보 FILETIME). `System32\Tasks`의 작업 XML은 DTD를 거부하는 파서로 읽는다(`RegistrationInfo/Date`는 현지 시각, 명령과 인자, Principal, Hidden). WMI `OBJECTS.DATA`는 EventConsumer, EventFilter, FilterToConsumerBinding을 문자열 카빙으로 찾고 부분 해석으로 표시한다. EVTX 매핑에 4698~4702, TaskScheduler 106·140·141·200·201, WMI-Activity 5861을 더한다.
**완료 기준:** 지속성 항목이 "수집 시점의 상태" 레코드로 나오고, 키 마지막 기록 시각이 붙는다. 작업 XML의 시각은 `ts_naive_us`로 들어가 호스트 시간대가 정해지면 풀린다.
**의존:** F1
**크기:** M

### F4. 사용자 활동: ShellBags, MRU, Jump List, 휴지통, 텍스트 흔적

**내용:**
- ShellBags: UsrClass `BagMRU` 트리와 셸 아이템. 모르는 아이템 종류는 `info` 문제로 남긴다.
- MRU: RecentDocs, RunMRU, TypedPaths, WordWheelQuery, OpenSavePidlMRU, LastVisitedPidlMRU. 키 마지막 기록 시각은 MRU 순서 0번 항목에만 준다.
- Jump List: AutomaticDestinations는 MS-CFB 파일 안의 DestList와 LNK 스트림이다. CustomDestinations는 LNK를 이어 붙인 파일이다. LNK 해석은 `windows_lnk.py`를 다시 쓴다. CFB 리더는 MS-CFB 공개 명세로 직접 만든다(결정 항목 16).
- 휴지통 `$I`: 버전 1·2 헤더, 원래 크기, 삭제 FILETIME, 원래 경로. 같은 이름의 `$R`과 짝짓는다.
- 텍스트: PowerShell `ConsoleHost_history.txt`(경로에서 사용자를 얻는다. 시각이 없다), `setupapi.dev.log`(장치 첫 설치, 현지 시각), WER `.wer`, IIS W3C(`#Fields` 머리), Defender `MPLog`.
- 장치: USBSTOR, `Enum\USB`, MountedDevices, 장치 속성의 첫 설치·마지막 연결·마지막 제거 시각. NetworkList 프로필(SYSTEMTIME은 현지 시각), SAM 사용자 `F` 값, ShutdownTime.
**의존:** F1, 결정 16
**크기:** L

### F5. 브라우저와 증거 SQLite 경로

**내용:** ADR 003의 전용 모듈로 SQLite 증거를 연다. Chromium `History`(urls, visits, downloads. 시각은 1601년부터의 마이크로초), Firefox `places.sqlite`(시각은 1970년부터의 마이크로초, 다운로드는 `moz_annos`), Windows Timeline `ActivitiesCache.db`.
**완료 기준:** 원본 폴더와 스풀에 새 파일이 0개다(`-wal`, `-shm` 포함). authorizer가 SELECT 밖의 문장을 거부하는 테스트가 있다. import 경계 테스트가 예외를 그 모듈 하나로 묶는다.
**의존:** F1, 결정 18
**크기:** M

### F6. Linux (UAC)

**상태(2026-11-29):** 만들었고 커밋하지 않았다. 파서 12개(`journal_file.py`, `lz4.py`, `linux_more.py`), 매핑 31개, 골든, `tests/test_core_linux_more.py` 37건. 계획과 달라진 것: bodyfile은 `fs_rows`가 아니라 이벤트(`file_times`, `presence`)로 넣었다. at 작업(`/var/spool/cron/atjobs`)도 `linux_config`가 읽는다. 남은 한계: 아카이브 멤버에는 동반 파일과 연도 힌트가 없어 tar 안의 `/etc/localtime`은 호스트 이름 없이, `yum.log`는 시각 없이 들어간다(F17). lastlog는 사용자 id만 있다. apt 명령 기록에는 요청자 계정이 붙지 않는다(파일에서 명령 줄이 먼저 나온다).

**내용:** wtmp·btmp·utmp(glibc x86-64의 384바이트 구조), `lastlog`(`/etc/passwd`를 동반 파일로), systemd 바이너리 journal(XZ는 `lzma`, ZSTD는 `zstandard`. LZ4는 순수 Python 블록 해제), UAC `bodyfile`(mactime 형식을 `fs_rows`로), bash `#<epoch>` 줄과 zsh `: <epoch>:0;` 형식의 셸 기록, cron·systemd 유닛·`rc.local`·`ld.so.preload`·`authorized_keys`·`sudoers`·`passwd`·`group`의 상태 레코드, `dpkg.log`와 apt `history.log`(현지 시각), Docker `*-json.log`, 웹 서버 combined 로그, UAC `live_response`(ps, ss, netstat, lsof, who, last. 수집 시각은 `uac.log`).
**의존:** F1, 결정 19
**크기:** L

### F7. Velociraptor, 도구 산출물 보강, M365·Entra·Azure

**상태(2026-11-29):** 만들었고 커밋하지 않았다. `parsers/cloud_more.py`(M365 JSON·CSV, Entra, Azure), `parsers/memory_tools.py`(Volatility 3·2, MemProcFS: 아티팩트 `memory`), `parsers/velociraptor.py`, `tool_output.py`의 EZ Tools 8종(SQLECmd는 이름으로). 매핑 41개, 골든, `tests/test_core_cloud_memory.py` 24건. 결정 23·24의 추가 수집 요청: `memory_not_analyzed`, `memory_plugin_missing`, `locked_archive`(정책 사유와 조치를 더했다). 남은 한계: 클라우드 내보내기와 메모리 결과는 파일을 통째로 읽는다(512MB·256MB까지, CloudTrail처럼 나눠 읽지 않는다). Velociraptor의 `uploads/` 경로 풀기와 수집 기록은 F13·F17이다.

**내용:**
- Velociraptor 오프라인 수집 ZIP: `results/<Artifact>.json`(JSONL)을 아티팩트 이름별 프로필로 읽는다. 모르는 아티팩트는 구조화된 일반 레코드로 받는다. `uploads/` 아래의 파일은 URL 인코딩된 경로를 풀어 원래 호스트 경로로 일반 파서에 넘긴다. 수집 시각은 `collection_context.json`에서 얻는다. 폴더 이름과 파일 형식은 구현 전에 실제 수집본으로 확인한다.
- `tool_output.py`: AppCompatCacheParser, AmcacheParser(여러 CSV), RECmd 배치 CSV, SBECmd, RBCmd, WxTCmd, SQLECmd.
- 메모리(결정 24): Volatility3의 모든 출력(JSON, JSONL, CSV, 표 텍스트), Volatility 2 텍스트, MemProcFS CSV·타임라인을 플러그인별 매핑(프로세스, 명령줄, 네트워크 연결, 서비스, 주입 의심, DLL)으로 읽는다. 시각 종류는 `collected`(메모리를 뜬 순간의 상태)이고 프로세스 생성 시각처럼 구조 안에 적힌 시각은 `event`다. 메모리 원본(`.mem`, `.vmem`, `.raw`, `.dmp`, LiME, hiberfil, pagefile, swapfile)은 기준 표에 `unsupported`(조치: "Volatility를 돌려 결과를 넣는다")로 두고, 원본은 있는데 결과가 없거나 기본 플러그인 결과가 빠지면 추가 수집 요청에 그 플러그인 이름으로 오른다
- M365 통합 감사 로그(CSV와 Management API JSON), Entra 로그인·감사 로그, Azure 활동 로그(JSON).
**의존:** F1
**크기:** L

### F8. SRUM과 ESE (결정 뒤)

**상태(2026-11-29):** 만들었고 커밋하지 않았다. `parsers/ese.py`(페이지 4~32KiB와 확장 머리, B-트리, 카탈로그, 고정·가변·태그 열, long value 트리, 7비트·Xpress 압축), `parsers/xpress.py`의 일반 LZ77(`decompress_plain`, [MS-XCA] 2.3·2.4), `parsers/ese_artifacts.py`(SRUM, UAL, Windows Search). 매핑 7개, 골든, `tests/test_core_ese.py` 11건과 테스트용 작성기 `tests/ese_build.py`. **실제 SRUDB.dat·Current.mdb·Windows.edb로 확인하지 않았다.** 리더와 작성기가 같은 공개 설명을 따르므로, 설명이 틀린 곳은 실제 파일에서만 드러난다. 공개 표본(예: 공개된 침해사고 실습 이미지의 SRUDB.dat)을 받으면 골든을 다시 만든다. XPRESS9·XPRESS10 압축과 옛 Exchange 레코드 형식은 읽지 않는다(`EseError`).

**내용:** SRUM `SRUDB.dat`, 서버의 UAL(SUM), `Windows.edb`는 ESE 데이터베이스다. 순수 Python ESE 리더를 공개 문서로 만든다(결정 항목 17). SrumECmd CSV 경로도 그대로 둔다.
**의존:** F1, 결정 17
**크기:** L

## 기준 적합성 대조로 더한 단계 (F0, F9~F18)

2026-11-29 사용자 지시: "지금 저 기준에 부합하지 않는 형식들 다 찾아보고 F단계에 다 추가해". 기준은 [EVIDENCE_HANDLING.md](EVIDENCE_HANDLING.md) 0장의 다섯 칸이다: 넣는 것, 적재, 가공, 활용, 해석. 기준 표 101개 항목, 매핑 147개, 부재 판정 템플릿 12개, 내장 규칙 8개, 분석 모듈을 스크립트와 코드 읽기로 대조했다.

| 갈래 | 개수 | 들어간 단계 |
|---|---|---|
| 기준 표에 "해석"이라 적었는데 파서가 없다 | 25 | 이미 F6(Linux·macOS 16), F7(Velociraptor, Volatility, M365, Entra, Azure 5), F8(ESE 3)에 있다 |
| 원문만(`raw_only`) 8개, 안 읽음(`unsupported`) 16개 | 24 | 읽을 수 있는 것은 F11·F12·F13. SRS 범위 밖이거나 새 의존성이 필요한 것은 F18(결정 뒤) |
| 수집 도구가 가져오는데 기준 표에 아예 없다 | 60여 | F10~F13, F15 |
| 파서는 있는데 이벤트 종류가 빈약하다(종류 없는 이벤트로 들어감) | 9개 출처 | F9, F14 |
| 해석해도 검색·타임라인 말고 쓰는 곳이 없다 | 호스트 아티팩트 전부 | F16 |
| 해석이 틀리게 쓰인다 | 1(이상 탐지가 ShimCache를 실행으로 셈) | F0 |
| 적재 경로의 빈틈 | 3 | F17 |

순서: F0을 먼저 한다. F0의 검사가 있어야 나머지 단계가 기준을 지켰는지 기계로 확인할 수 있다. 그다음 남은 F6~F8, F9~F17을 하고, F18은 사용자 결정(05 19장 22~25) 뒤에 한다.

### F0. 기준 적합성 검사와 증거 등급 (먼저)

**상태(2026-11-29):** 만들었고 커밋하지 않았다. 매핑 149개(`taskscheduler_run.yaml`, `setupapi/device_install.yaml`을 새로 나눴다)에 증거 등급이 붙었고, 이벤트 종류 88개가 등급 13개에 나뉜다(`change`를 더했다: 파일·레지스트리 변경). 기준 표는 104개 항목이다(`ntfs_meta`, `scheduled_tasks_job`, `locked_archives`를 나눴다). 레인으로 실행을 고르던 곳이 넷 있었다. 이상 탐지, 교차 확인, 클라우드 반출 준비 순서(`lateral.hybrid_pivot`), 관계 그래프의 `exec` 선(`ingest/graph.py`)이다. 모두 실행 등급만 보게 고쳤다. `test_core_evidence_standard.py`는 일부러 실패하는 검사 4개로 남은 빈틈을 보인다: 파서 없음 30건(F6~F8), KAPE 경로 13개와 UAC 경로 11개가 기준 표에 없음(F10~F13), 부재 판정 템플릿이 없는 등급 `access`·`device`·`deletion`(F16).

**내용:**
- 매핑 YAML에 `evidence`(증거 등급)를 필수 항목으로 넣는다. 값은 `execution`(실행했다), `presence`(파일이나 프로그램이 있었다), `configuration`(설정이 있다: 자동 실행, 서비스, 작업), `access`(사용자가 열거나 봤다), `logon`, `account`, `network`, `device`, `deletion`, `detection`(다른 도구의 탐지), `collection_state`(수집 순간의 상태), `log_integrity`(로그 삭제·중단), `other`다. ShimCache, Amcache, RecentFileCache는 `presence`고 Prefetch, BAM, UserAssist, 4688, Sysmon 1은 `execution`이다. 요약 문장에만 "실행 증거 아님"을 적던 것을 기계가 읽는 값으로 바꾼다.
- 결함 수정: `analysis/anomaly.py`의 "드문 프로그램"과 명령줄 점수는 `evidence: execution`인 이벤트만 센다. 레인으로 고르지 않는다. 같은 기준을 `corroborate`(독립 출처 셈), `triage_brief`, `candidates`에도 적용한다.
- 매핑 하나가 여러 아티팩트를 받는 범용 매핑(`_artifact.yaml`)으로 종류 없는 이벤트를 내면 `catch_all: true`로 표시한다. 그런 이벤트의 건수를 커버리지에 "종류 없음"으로 보인다.
- 기준 표의 해석하지 않는 항목(`raw_only`, `unsupported`)마다 `plan`(이 계획의 단계 번호)이나 `decision`(19장 결정 번호)을 적는다. 둘 다 없이 남는 항목은 이유가 SRS 1.3(범위 밖)에 있어야 한다.
- 새 테스트 `tests/test_core_evidence_standard.py`:
  1. 해석 항목마다 파서가 그 판 이상으로 있다(이미 `test_core_scope.py`에 있는 검사를 옮긴다).
  2. 매핑마다 `event_type`, 레인, `evidence`가 있고, 시각이 없으면 `time: none`과 이유가 있다. `catch_all`이 아닌 매핑에서 종류 없는 이벤트가 나오면 실패다.
  3. 증거 등급 `execution`, `configuration`, `access`, `logon`, `network`, `device`, `deletion`마다 부재 판정 템플릿이 하나 이상 있고, 템플릿의 `needs`가 기준 표의 실제 항목을 가리킨다.
  4. 기준 표의 항목 id가 모두 `EVIDENCE_HANDLING.md`에 나온다. 문서와 표가 어긋나면 실패다.
  5. KAPE(`!SANS_Triage` 경로 목록), UAC(`ir_triage`), Velociraptor(`Windows.KapeFiles.Targets` 업로드), CyLR 모양의 합성 수집본을 넣으면 기준 표에 없는 파일(`unclassified`)이 0개다. 합성 수집본의 경로 목록은 공개 문서에서 옮긴 목록 파일로 둔다.
- Phase 끝 검수를 두 번으로 나눈다. diff 검수(`reviewer`)와 따로, 목적 검수를 한다. `reviewer`에게 02 SRS FR-01, `EVIDENCE_HANDLING.md`, 기준 표를 넘기고 "기준 다섯 칸에 맞지 않는 형식"만 묻는다.
**완료 기준:** 위 테스트가 통과한다. ShimCache 항목 수백 개가 든 합성 사건에서 "드문 프로그램"에 ShimCache 행이 0건이다.
**파일:** `core/normalize/__init__.py`(매핑 로더 검증), `mappings/**/*.yaml`, `normalize/artifacts.yaml`, `analysis/anomaly.py`, `analysis/corroboration.py`, `analysis/triage.py`, `analysis/candidates.py`, `tests/test_core_evidence_standard.py`, `tests/collections/*.txt`
**크기:** M

### F9. EVTX 매핑 확장

**상태(2026-11-29):** 만들었고 커밋하지 않았다. 매핑 41개(전체 269), 골든. 계획에서 뺀 것: Application 1000·1001, System 1(Kernel-General)·41(Kernel-Power). 매핑이 채널과 ID로만 고르고 공급자를 보지 않아, 같은 채널의 다른 공급자 이벤트에 잘못된 종류가 붙는다. 매핑 `match`에 공급자를 더하는 일(정규화기의 문맥에 `provider`)과 함께 F14에서 다시 본다.

**내용:** 매핑이 없어 종류 없이 들어가는 이벤트 ID 가운데 수사에 쓰는 것을 매핑한다. 출처는 Microsoft Learn의 이벤트 설명이다.
- Security: 4616(시스템 시각 변경), 4657(레지스트리 값 변경), 4663(객체 접근), 4697(서비스 설치), 4740(계정 잠김), 4767(잠금 해제), 4771(Kerberos 사전 인증 실패), 4781(계정 이름 변경), 4794(DSRM 암호 설정), 4825(RDP 거부), 4964, 5140·5145(공유 접근, 횡이동), 5136·5137·5141(디렉터리 객체 변경), 5156·5157(WFP 연결 허용·차단), 4946~4950(방화벽 규칙 변경), 6416(외부 장치 인식)
- System: 7034·7036·7040(서비스 비정상 종료, 상태, 시작 유형 변경), 1(시각 변경, Kernel-General), 41(비정상 재시작), 20001·20003(장치 드라이버 설치)
- RDP 클라이언트: TerminalServices-RDPClient/Operational 1024·1102(이 호스트에서 나간 RDP, 횡이동 출발지), RemoteDesktopServices-RdpCoreTS 131·140(원본 IP)
- WinRM 6·91·168, SMBServer·SMBClient Security 계열, NTLM/Operational 8001~8004, DNS-Client 3008, Windows Firewall With Advanced Security 2004·2005·2006·2033, AppLocker 8002~8007, CodeIntegrity 3033·3077, Shell-Core 9707·9708(Run 키 실행), Kernel-PnP 400·410, DriverFrameworks-UserMode 2003·2100·2101(USB), Partition/Diagnostic 1006(USB 볼륨), PowerShell 4100, Application 1000·1001(충돌), Microsoft-Windows-Bits-Client 3·4
- Sysmon: 4(서비스 상태), 9(raw 읽기), 14(레지스트리 이름 바꿈), 16(설정 변경), 24(클립보드), 27·28·29(실행 파일 차단, 파일 삭제 차단, 실행 파일 생성)
**완료 기준:** 이벤트 ID마다 골든 샘플 하나. 위 ID가 종류 없이 들어가는 일이 0건이다.
**크기:** L

### F10. 레지스트리 종류와 Windows 실행 흔적 추가

**상태(2026-11-29):** 만들었고 커밋하지 않았다. `registry_artifacts.py`에 SYSTEM·SOFTWARE·NTUSER·UsrClass 종류 21개와 `autorun` 출처 5개(LSA, AppCertDlls, 인쇄 모니터, Active Setup, netsh)를 더했고 레지스트리 파서 판을 3으로 올렸다. `windows_more.PcaParser`(`pca`). 매핑 23개, 기준 표 항목 7개(`host_identity`, `remote_access_config`, `defender_config`, `autoruns_more`, `execution_more`, `user_activity_more`, `pca`), `tests/test_core_registry_more.py` 5건, `reg_build`에 `qword`·`multi_sz`. 계획에서 미룬 것: TypedURLs(이미 MRU에 있다), Office MRU의 Place MRU 분리, 시작 프로그램 폴더 파일 표시(LNK 파서가 이미 읽는다; 경로로 `configuration` 표시는 F16 규칙에서 한다).

**내용:** 하이브의 키 레코드 옆에 해석 레코드를 더 낸다(F2와 같은 방식).
- 호스트 정체: `ComputerName`, `Tcpip\Parameters\Interfaces`(IP, DHCP 서버, 임대 시각), Windows 판(`CurrentVersion`의 ProductName, InstallDate, 빌드), 마지막 로그온 사용자(`LogonUI`), 공유 폴더(`LanmanServer\Shares`)
- 실행: MUICache, `AppCompatFlags\Compatibility Assistant\Store`, Sysinternals `EulaAccepted`, RecentApps, PCA(Windows 11 22H2의 `Windows\appcompat\pca\PcaAppLaunchDic.txt`·`PcaGeneralDb0.txt`, 실행 시각이 있다)
- 지속성: LSA(`Security Packages`, `Notification Packages`, `Authentication Packages`), AppCertDlls, Active Setup, 사용자 COM 가로채기(HKCU `CLSID\*\InprocServer32`), 인쇄 모니터, netsh 도우미, `StartupApproved`(켜짐·꺼짐), 시작 프로그램 폴더의 파일(경로로 `configuration` 표시)
- 방어 회피·자격 증명: Defender 예외(`Windows Defender\Exclusions`), Defender 정책 끔(`DisableAntiSpyware`, `DisableRealtimeMonitoring`), WDigest `UseLogonCredential`, RDP 켜짐(`fDenyTSConnections`), 방화벽 규칙(`FirewallPolicy`), PowerShell 실행 정책
- 사용자 활동: `Terminal Server Client\Servers`·`Default`(나간 RDP 대상과 사용자 이름), MountPoints2(사용자가 연 드라이브·네트워크 공유), Network(연결한 네트워크 드라이브), TypedURLs, Office MRU와 Trusted Documents(매크로 허용), ComDlg32 `CIDSizeMRU`
**완료 기준:** 종류마다 골든 샘플. 호스트 정체 레코드가 호스트 이름·IP 교차 조회에 쓰인다.
**크기:** L

### F11. Windows 추가 형식

**상태(2026-11-29):** 만들었고 커밋하지 않았다. `windows_binary.py`(`job`, `evt`, `ntfs_boot`, `defender_history`), `windows_logs.py`(`windows_firewall`, `dhcp_server`, `dns_server`, `mssql_errorlog`, `dotnet_usage`, `exchange_tracking`, `anydesk`, `teamviewer`, `hosts_file`), `browsers_more.py`(Chromium `Cookies`·`Login Data`·`Web Data`, Firefox `cookies.sqlite`·`formhistory.sqlite`·`logins.json`, Safari `History.db`, `wpndatabase.db`). 매핑 31개(EVT Security 6개 포함), `tests/test_core_windows_f11.py` 18건. 암호화된 값은 16진수 그대로 둔다(결정 25). Defender DetectionHistory는 구조가 공개되지 않아 문자열에서 찾는 부분 해석이다. F19로 미룬 것: `$Volume`·`$Secure`·`$ObjId`·`$Reparse`, `$LogFile`, WMI 저장소 색인, thumbcache, Defender 격리, 브라우저 캐시, ScreenConnect·Splashtop·RustDesk·Atera, Teams·OneDrive 로그(공개 형식을 확인하지 못했다).

**내용:**
- `.job`(Windows XP·2003 예약 작업, [MS-TSCH] 공개 명세): 명령, 마지막 실행 시각, 작성자
- EVT(Windows XP·2003 이벤트 로그, `EVENTLOGRECORD` 공개 구조)
- NTFS 메타 파일: `$Boot`(볼륨 일련번호: LNK·Jump List의 볼륨과 잇는다), `$Volume`(볼륨 이름), `$Secure`(보안 설명자: 파일 소유자 SID를 `fs_rows`에 붙인다), `$Extend\$ObjId`(분산 링크 추적 ID: LNK의 Droid와 잇는다), `$Extend\$Reparse`(심볼릭 링크·junction). `$Bitmap`, `$UpCase`, `$AttrDef`, `$MftMirr`, `$Quota`는 수사에 쓰는 이름·시각이 없어 `unsupported`와 이유로 둔다
- `$LogFile`: 레코드 헤더와 재실행·취소 연산 종류, 대상 MFT 번호를 읽는 부분 해석(`degraded` 표시). 파일 이름 변경·삭제 시각을 $J가 회전한 구간에서 보완한다
- Defender: `DetectionHistory` 파일(공개된 구조 분석 기준, 위협 이름·경로·시각), `Quarantine\Entries`·`ResourceData`(공개된 RC4 키로 메타데이터를 푼다. 격리된 파일 본문은 꺼내지 않는다)
- 로그 파일: Windows 방화벽 `pfirewall.log`, DHCP 서버 `DhcpSrvLog-*.log`, DNS 서버 디버그 로그, .NET `UsageLogs\*.log`(실행된 .NET 프로그램), SQL Server `ERRORLOG`, Exchange 메시지 추적 로그
- 원격 제어 도구: AnyDesk(`ad.trace`, `connection_trace.txt`), TeamViewer(`Connections_incoming.txt`, `TeamViewer*_Logfile.log`), ScreenConnect, Splashtop, RustDesk, Atera의 로그. KAPE에 대상이 있고 랜섬웨어 사건에서 진입 경로다
- SQLite: 알림 `wpndatabase.db`, Teams·OneDrive 동기화 로그 중 공개 형식인 것, Safari `History.db`(macOS, 브라우저 표에 넣는다)
- 브라우저 그 밖의 데이터(결정 25): `Login Data`(사이트, 사용자 이름, 만든·마지막 사용 시각, 암호화된 암호 값 그대로), Cookies(호스트, 이름, 값, 만든·마지막 접근·만료 시각. 암호화된 값은 그대로), `Web Data`(자동 완성, 카드·주소), 캐시 색인의 URL과 시각, Firefox `logins.json`·`cookies.sqlite`·`formhistory.sqlite`. 다른 증거와 같이 원문과 해시를 보존한다. 복호화는 하지 않는다
- WMI 저장소 전체 해석: `INDEX.BTR`, `MAPPING*.MAP`, `OBJECTS.DATA`로 CIM 객체를 풀어 문자열 카빙(F3)을 대체한다
- `hosts` 파일: 줄마다 IP와 이름(설정 변조, `configuration`)
- thumbcache: F8의 `Windows.edb`와 썸네일 ID로 이어 원래 경로를 붙인다. 그림 본문은 화면에서 사람이 본다
**크기:** L

### F12. Linux·macOS 추가 형식

**상태(2026-11-29):** 만들었고 커밋하지 않았다.
- `linux_config` 판 2: known_hosts, ssh·sshd 설정, PAM, init.d·rc*.d, XDG autostart, update-motd.d, modules-load.d, profile.d, hostname, os-release. `shell_history` 판 2: python·mysql·psql·sqlite 기록. `uac_live` 판 2: system·packages·network·containers·crontab 결과. `syslog` 판 3: Sysmon for Linux.
- 새 파서: `linux_more.FaillogParser`·`EditorHistoryParser`(viminfo, lesshst), `linux_logs.py`(`db_server_log`, `web_error`, `cri_log`, `k8s_audit`), `macos.py`(`macos_knowledgec`, `macos_quarantine`, `macos_tcc`, `macos_install_history`, `macos_plist`, `macos_install_log`, `macos_fsevents`, `macos_unified_log_json`).
- 매핑 57개, 기준 표 항목 15개를 더하거나 해석으로 바꿨다. `tests/test_core_linux_macos_f12.py` 32건.
- 하던 중 찾아 고친 앞 단계 결함: `uac_live`의 ps·ss 행을 다시 읽으면(renormalize) 머리줄이 없어 `line`으로 바뀌었다. 머리줄에 기대는 행은 이제 다시 읽을 때 원래 필드를 둔다.
- 계획과 달리 한 것: 통합 로그 원본(tracev3)은 읽지 않고 F19로 옮겼다. 문장의 서식 문자열이 uuidtext·dsc라는 다른 파일에 있어 한 스트림으로는 문장을 만들 수 없고, 표본 없이 구조만으로 만든 해석기는 검증할 수 없다. 대신 `log show --style ndjson`·`json`과 unifiedlog_iterator 결과를 읽고, 원본만 있으면 추가 수집 요청 `unified_log_not_exported`를 낸다(결정 24의 메모리와 같은 방식). 사용자 확인이 필요하다.
- FSEvents, KnowledgeC, TCC, BTM은 공개된 구조 분석 기준이고 실제 표본으로 확인하지 않았다.

**내용:**
- Linux 설정·흔적: `~/.ssh/known_hosts`(나간 SSH 대상, 횡이동), `~/.ssh/config`, `/etc/ssh/sshd_config`, `/etc/pam.d/*`(백도어 모듈), at 작업(`/var/spool/at`, `/var/spool/cron/atjobs`), `/etc/init.d`·`/etc/rc*.d`, XDG 자동 시작(`/etc/xdg/autostart`, `~/.config/autostart`), `/etc/update-motd.d`, `/etc/modules-load.d`, `/etc/hosts`(Linux 경로도 `hosts_file`에), `~/.viminfo`·`~/.lesshst`·`~/.python_history`·`~/.mysql_history`·`~/.psql_history`(연 파일과 친 명령), `/var/log/faillog`, `/var/log/ufw.log`, MySQL·PostgreSQL 로그, 웹 서버 오류 로그(`web_error`를 해석으로), Sysmon for Linux(syslog 안의 XML), containerd·Kubernetes 노드 로그
- 호스트 정체: `/etc/hostname`, `os-release`(`linux_identity`를 해석으로: 호스트 이름과 OS 판)
- UAC 라이브 응답 전체: F6의 ps·ss·netstat·lsof·who·last에 더해 `system/`(uname, uptime, mount, lsmod: 커널 모듈은 루트킷 확인), `user/`(사용자별 crontab -l), `packages/`(dpkg -l, rpm -qa), `software/`, `network/`(ip addr, ip route, iptables-save, arp), `containers/`(docker ps). 모르는 명령 결과는 명령 이름과 수집 시각이 붙은 줄 레코드로 둔다. 모두 `collection_state`다
- macOS: KnowledgeC.db(앱 사용, SQLite), `QuarantineEventsV2`(내려받은 파일의 출처 URL, SQLite), TCC.db(개인정보 권한 부여, SQLite), `InstallHistory.plist`, 로그인 항목(`backgrounditems.btm`, `LoginItems`), `/var/log/install.log`, FSEvents(공개된 구조 분석 기준, 경로·이벤트 ID·플래그), 통합 로그 tracev3(공개된 구조 분석 기준. 13.3 클린룸 규칙대로 GPL·AGPL 구현은 읽지 않는다. 가장 크므로 마지막)
**크기:** L

### F13. 수집 도구 기록

**상태(2026-11-29):** 만들었고 커밋하지 않았다.
- `parsers/collector_logs.py`: `kape_log`(CopyLog, SkipLog, ConsoleLog), `velociraptor_meta`(client_info, collection_context, uploads, log, requests), `uac_log`, `hash_list`(hash_executables).
- 매핑 `collector_log` 7개, 기준 표 항목 3개를 해석으로 바꾸고 1개(`hash_executables`)를 더했다. `tests/test_core_collector_logs_f13.py` 5건.
- 쓰는 곳: 수집 도구가 적은 호스트 이름은 그 이벤트의 호스트다. 호스트가 없는 같은 루트의 스트림이 이를 따른다(scope).
- 추가 수집 요청 3개를 더했다: `collection_failed`(SkipLog·오류 줄), `collected_file_changed`(CopyLog 크기와 넣은 파일 크기가 다름), `collected_file_missing`(기록에는 있는데 없음, KAPE 폴더 배치일 때만).
- 계획과 다른 것: CopyLog의 SHA-1 대조는 스풀이 SHA-256만 계산해서 크기 대조로 대신했다. 스풀 때 SHA-1도 계산하는 일은 F17로 넘긴다. 컬럼 이름과 uac.log 형식은 공개 문서와 출력 예를 기준으로 했고 실제 표본으로 확인하지 않았다.

**내용:** 수집 도구가 남긴 기록을 원문만이 아니라 해석해서 세 군데에 쓴다.
- KAPE `*_CopyLog.csv`: 복사한 파일마다 원래 경로, 원래 시각, SHA-1이 있다. 스풀 해시와 대조해 수집 뒤 바뀐 파일을 찾고, 원래 시각을 `fs_rows`가 없을 때의 파일 시각으로 쓴다. `*_SkipLog.csv`(잠겨서 못 가져온 파일)는 커버리지에 "수집 실패"로 보이고 추가 수집 요청에 넣는다. `*_ConsoleLog.txt`에서 KAPE 판, 대상 목록, 수집 시각을 얻는다
- Velociraptor `collection_context.json`(수집 시각, 클라이언트 호스트 이름, 아티팩트 목록), `uploads.json`(업로드 경로 대응), `log.json`(수집 중 오류)
- UAC `uac.log`(수집 시각, 호스트 이름, 프로필, 실패한 명령), `hash_executables/*.md5`·`*.sha1`(수집 시점 실행 파일의 해시 목록, `presence`)
- 쓰는 곳: 호스트 귀속(수집 도구가 적은 호스트 이름), `collected` 시각의 근거, 커버리지의 "수집 실패"
**크기:** M

### F14. 기존 파서의 이벤트 종류 확장

**상태(2026-11-29):** 만들었고 커밋하지 않았다.
- 파서 판: `auditd` 2(소켓·모듈 시스템 콜 구분, SOCKADDR 해독), `syslog` 4·`journald` 2·`journal_file` 2(같은 `classify` 확장, Sysmon XML을 `classify`로 옮김), `pcap` 2(NTLM·SMB2·SSH·RDP), `mplog` 2(줄 나누기). 기준 표의 `since`도 올렸다.
- 매핑 103개(auditd 16, syslog 12, journald 19, CloudTrail 18, Zeek 14, Suricata 7, MDE 12, MPLog 4, pcap 1). 내보내기 프로필 6개(`mde_file`, `mde_registry`, `mde_imageload`, `mde_events`, `mde_alert_info`, `mde_alert_evidence`)를 더했고, DeviceEvents와 겹치지 않게 `mde_network`·`mde_process`에 `without`을 더했다.
- `tests/test_core_f14_kinds.py` 62건. 종류가 새로 붙어 바뀐 기존 테스트 3건과 `_artifact` 골든 4건(예를 아직 매핑이 없는 코드로 바꿈)을 고쳤다.
- `setupapi`의 `event_type`은 F0에서 이미 고쳤다(`device_install.yaml`).
- 계획과 다른 것: CloudTrail 정찰은 접두어(List·Describe)로 묶을 수 없어(매핑은 코드 목록으로만 맞춘다) 흔한 호출 25개를 적었다. Zeek smtp 수신자는 배열이라 넣지 않았다. XDR 열 구성과 MPLog 문구, pcap의 NTLM·SMB2 구조는 공개 문서 기준이고 실제 표본으로 확인하지 않았다.

**내용:**
- auditd: USER_START·USER_END(세션), CRED_ACQ·CRED_DISP, USER_ACCT, ADD_GROUP·DEL_GROUP, USER_CHAUTHTOK(암호 변경), SERVICE_START·SERVICE_STOP, KERN_MODULE(모듈 적재), ANOM_*, AVC(SELinux 거부), TTY·USER_TTY, connect·accept 시스템 콜의 SOCKADDR(네트워크)
- syslog·journald: su, usermod·groupadd·passwd, pam_unix 세션 열림·닫힘, sshd 연결 끊김, CRON 명령 실행, systemd 서비스 시작·실패, 커널 USB 장치, UFW·iptables 로그. journald는 `SYSLOG_IDENTIFIER`별로 syslog와 같은 분류를 쓴다
- CloudTrail: AssumeRole·GetSessionToken·GetFederationToken·GetCallerIdentity, IAM CreateRole·AttachRolePolicy·PutRolePolicy·UpdateAssumeRolePolicy·CreatePolicyVersion, EC2 RunInstances·ModifyInstanceAttribute·CreateKeyPair·ImportKeyPair·GetPasswordData·AuthorizeSecurityGroupIngress, S3 PutBucketPolicy·PutBucketAcl·DeleteBucketPolicy·PutBucketPublicAccessBlock·GetObject(데이터 이벤트), KMS, Secrets Manager GetSecretValue, SSM SendCommand·StartSession, Lambda CreateFunction·UpdateFunctionCode, GuardDuty DeleteDetector, VPC DeleteFlowLogs, Organizations LeaveOrganization, 정찰 List*·Describe* 묶음
- Zeek: files, x509, notice, weird, smb_files, smb_mapping, dce_rpc, kerberos, ntlm, rdp, ssh, ftp, smtp, dhcp
- Suricata: flow, fileinfo, smb, ssh, anomaly, dhcp, krb5
- Defender XDR 내보내기: DeviceFileEvents, DeviceRegistryEvents, DeviceImageLoadEvents, DeviceEvents, AlertInfo·AlertEvidence
- pcap: SMB2 트리 연결과 NTLM 인증 사용자 이름, RDP·SSH 연결 식별
- 고칠 것: `setupapi/_artifact.yaml`에 `event_type`이 없다(장치 설치를 `device_installed`로). MPLog는 탐지, 검사, 예외 변경을 나눠 종류를 붙인다
**크기:** L

### F15. 기준 표에 없는 출처

**상태(2026-11-29):** 만들었고 커밋하지 않았다.
- 원본 파서 16개: `cloud_f15.py`(`gcp_audit`, `gworkspace`, `okta`, `guardduty`, `azure_nsg_flow`, `vpc_flow`, `s3_access`, `elb_access`), `perimeter_logs.py`(`fortigate`, `panos`, `cisco_asa`, `checkpoint`, `squid`, `nfdump_csv`), `mail.py`(`mail_eml`, `mail_mbox`).
- EDR 내보내기 프로필 5개: `crowdstrike_fdr`, `sentinelone_dv`(JSON)·`sentinelone_dv_csv`, `carbonblack_edr`, `elastic_endpoint`. F14에서 빠졌던 XDR 프로필 6개와 함께 기준 표 `edr_exports`에 넣었다.
- 매핑 98개, 기준 표 항목 19개(해석 16, F19 3), `tests/test_core_f15_sources.py` 18건. CloudFront는 기존 `w3c` 파서로 읽힌다.
- Kubernetes 감사 로그는 F12에서 만들었다.
- F19로 미룬 것: PST·OST([MS-PST] 층 전체), Zscaler NSS(피드 열을 고객이 정함), nfcapd 이진.
- 모두 공개 문서의 예시로 만들었고 실제 표본으로 확인하지 않았다. 특히 PAN-OS GlobalProtect 필드 순서, Carbon Black 이벤트 이름, SentinelOne 필드 이름은 표본으로 다시 봐야 한다.

**내용:** 내보내기 프로필이나 파서를 더한다. 실제 내보내기 샘플이 없으면 공개 문서의 예시로 골든을 만들고, 샘플을 받으면 다시 확인한다고 표시한다.
- 클라우드: GCP Cloud Audit Logs, Okta System Log, Google Workspace 감사, AWS VPC Flow Logs, GuardDuty 결과, S3 서버 접근 로그, ELB·ALB 접근 로그, CloudFront 로그, Azure NSG 흐름 로그, Kubernetes 감사 로그
- 경계 장비: FortiGate, Palo Alto(GlobalProtect 포함), Cisco ASA, Check Point, Squid, Zscaler 로그(syslog·CSV). NetFlow·IPFIX
- EDR 내보내기: CrowdStrike(Falcon Data Replicator의 ProcessRollup2·NetworkConnectIP4·DnsRequest 등), SentinelOne Deep Visibility, Carbon Black, Elastic Defend
- 메일: EML, MBOX, PST·OST([MS-PST] 공개 명세: 보낸 사람, 받는 사람, 제목, 시각, 첨부 이름. 본문 전문 색인은 크기를 재고 정한다), Exchange 메시지 추적(F11)
**크기:** L

### F16. 해석한 증거를 도구 안에서 쓰기

**상태(2026-11-29):** 만들었고 커밋하지 않았다.
- 부재 판정 템플릿 19개(`policy/expectations/host_artifacts.yaml`): Prefetch·BAM·UserAssist·PCA(실행), Run 키·서비스·작업 XML(설정), LNK·ShellBags·브라우저 방문(접근), USB 레지스트리·setupapi·Linux 커널 USB(장치), 휴지통·Sysmon 23/26(삭제), 브라우저·Quarantine 다운로드, wtmp 로그인, SRUM 네트워크. 모두 `needs`로 기준 표 항목을 적었다. 시각이 없는 설정 파일(cron, systemd, launchd, FSEvents)에는 템플릿이 없다(구간을 물을 수 없다). F0 기준 테스트 14개가 모두 통과한다.
- 내장 규칙 15개(`rules/builtin/host.yml`, `cs-0101`~`cs-0115`)와 logsource 범주 10개(`autorun`, `service_config`, `antivirus_config`, `credential_config`, `scheduled_task`, `wmi_event`, `software_install`, `remote_tool`, linux `configuration`·`cron`).
- 하던 중 찾아 고친 앞 단계 결함: 규칙 엔진의 `contains`·`startswith`·`endswith`가 값 끝의 백슬래시를 뒤에 붙인 `*`의 이스케이프로 읽어, `'\AppData\'`처럼 백슬래시로 끝나는 값(Sigma 공식 규칙에 흔하다)이 맞지 않았다.
- ATT&CK 힌트: 매핑의 `attack` 키(로더 검증), `Normalizer.attack_of`, 매핑 129개에 붙였다. `draft_step` 응답에 인용 이벤트의 `technique_hints`가 나온다(단계의 기법은 AI와 사람이 정한다).
- 분석: 횡이동에 RDP 클라이언트 흔적(레지스트리 서버 목록·RDPClient 1024), known_hosts, 5140·5145, wtmp 원격 로그인. 교차 조회에 `hash` 키(file_hash, sha1, md5), 계정 등급 이벤트와 호스트 정체·수집 도구 호스트·클라이언트 흔적. triage brief에 호스트별 실행·설정·장치·있었음 등급 요약(`summary:<등급>`, informational).
- `tests/test_core_f16_use.py` 20건. 기존 규칙 수 테스트(8 → 23)를 고쳤다.
- 완료 기준과 다른 것: 3장에서 활용이 "검색만"인 해석 항목 10줄이 남았다(최근 사용 목록, Jump List, Windows Timeline, 알림, 쿠키, 양식 입력값, 결제 카드, Docker·Kubernetes 컨테이너 출력, KAPE ConsoleLog). 판정에 쓸 근거가 아니거나(사람이 읽을 맥락) 같은 행위를 다른 템플릿이 맡는다. 문서에 이유를 적었다. 이 판단은 사용자 확인이 필요하다.
- 후보(candidates) 종류는 늘리지 않았다. 호스트 규칙이 잡은 지속성 항목은 기존 `detection` 후보로 올라온다.

**내용:** 3장 "활용" 칸이 검색·타임라인뿐인 항목을 없앤다.
- 부재 판정 템플릿: 증거 등급마다 하나 이상(F0 테스트 3). 실행(Prefetch, BAM, UserAssist, PCA, 4688, Sysmon 1. ShimCache·Amcache는 `presence`라 "실행 없음"의 근거가 되지 않고 "있었다"만 말한다), 지속성(Run 키, 서비스, TaskCache·작업 XML, WMI 구독, cron, systemd, launchd, authorized_keys), 파일 접근(LNK, Jump List, ShellBags, MRU), 장치(USB), 다운로드(브라우저, QuarantineEventsV2), 로그온(wtmp, SAM, 4624), 네트워크(SRUM, 방화벽 로그). 템플릿마다 `needs`로 기준 표 항목을 적어, 그 항목이 해석되지 않은 사건에서는 `not_interpreted`가 된다
- 내장 규칙: 호스트 아티팩트를 보는 규칙을 더한다. 자동 실행 값이나 서비스 ImagePath가 임시 폴더·`ProgramData`·`AppData`나 `powershell -enc`를 가리킴, IFEO Debugger 설정, Winlogon Shell·Userinit 변경, Defender 예외 추가, WDigest 켬, 예약 작업 명령의 인코딩·다운로드, WMI 소비자 명령줄, authorized_keys 추가, `ld.so.preload`에 내용 있음, cron의 `curl|wget|base64`, sudoers `NOPASSWD`, 원격 제어 도구 설치. Sigma 공식 규칙의 `registry_set`처럼 표준 필드에 맞는 것은 그대로 쓴다
- 분석 모듈: 횡이동이 RDP 클라이언트 흔적(F9 1024, F10 `Terminal Server Client`), `known_hosts`, 4648, 5140·5145를 쓴다. 교차 조회가 SAM 계정, `passwd`, 호스트 정체 레코드를 쓴다. `triage_brief`와 `candidates`가 실행·지속성·장치 등급을 요약한다
- ATT&CK 힌트: 매핑에 `attack`(기법 ID 후보)을 둔다. `draft_step`이 인용한 이벤트의 힌트를 기법 후보로 보인다. 정하는 것은 AI와 사람이다
**완료 기준:** 3장에서 "활용"이 검색·타임라인뿐인 해석 항목이 0개다(F0 테스트 3이 통과).
**크기:** L

### F17. 적재 경로 보강

**상태(2026-11-29):** 만들었고 커밋하지 않았다.
- 스키마 6판: `streams.sha1`(마이그레이션 `0006_streams_sha1.sql`, 정체 동결 트리거에 넣음). 스풀이 SHA-256과 함께 계산한다. KAPE CopyLog 대조가 SHA-1이 있으면 SHA-1로, 없으면(6판 전에 읽은 스트림) 크기로 한다. 명세 부록·ERD·PDF를 다시 만들었다.
- ZIP 멤버의 동반 파일: 목록을 읽을 때 동반 파일 이름(`.LOG1`·`.LOG2`·`-wal`·`-journal`·`hostname`)의 멤버만 기억해 두었다가 연다. tar는 앞에서부터 읽어 뒤의 파일을 볼 수 없어 그대로 `companions_not_looked_up`이다.
- 연도 힌트: tar 멤버의 mtime, ZIP 멤버의 확장 시각(0x5455, UTC)이나 DOS 시각으로 준다. 엔진 독스트링의 "아카이브 멤버는 연도 힌트 없음"을 바꿨다.
- 휴지통: `$I` 레코드에 짝 `$R`의 계보 `content_lineage`(파서 판 2).
- 커버리지: 항목의 `copies`(RegBack, 섀도 사본 폴더 아래의 같은 파일 수).
- Velociraptor `uploads/`의 URL 인코딩 경로는 `path_of`가 이미 풀어 기준 표가 맞춘다(F0 기준 테스트의 Velociraptor 수집본 목록으로 확인).
- `tests/test_core_f17_loading.py` 6건(엔진으로 ZIP·tar를 실제로 적재).
- 남은 것: tar 멤버의 동반 파일, 사본을 화면에서 시점으로 나눠 보이기(지금은 개수만).

**내용:**
- 스풀 때 SHA-1도 계산해 `streams`에 두고 KAPE CopyLog의 `SourceFileSha1`과 대조한다(F13에서 크기 대조로 대신한 것)
- 아카이브 멤버의 동반 파일: ZIP·tar 안에서도 같은 폴더의 하이브 LOG1·LOG2와 SQLite `-wal`·`-journal`을 찾아 함께 넘긴다(지금은 `companions_not_looked_up`)
- 휴지통 `$R`: 짝인 `$I`의 원래 경로와 삭제 시각을 `$R` 스트림의 계보 옆에 붙인다
- Velociraptor `uploads/`의 URL 인코딩 경로를 원래 호스트 경로로 푼다(F7의 일부를 여기서 확인)
- 같은 하이브의 여러 사본(`config`와 `RegBack`, 볼륨 섀도 사본 폴더)을 같은 논리 아티팩트의 다른 시점으로 표시한다
**크기:** M

### F19. 앞 단계에서 미룬 것

F11을 만들며 지금 가진 공개 자료나 표본으로는 바로 만들 수 없던 것이다. 기준 표에 `plan: F19`와 이유로 남아 커버리지에 보인다.
- `$Volume`·`$Secure:$SDS`·`$Extend\$ObjId`·`$Extend\$Reparse`: NTFS 색인(INDX)과 보안 설명자 스트림을 풀어 파일 소유자 SID와 링크 추적 ID를 `fs_rows`와 LNK에 잇는다
- `$LogFile`: 레코드 머리와 재실행·취소 연산의 부분 해석
- WMI 저장소 전체(`INDEX.BTR`, `MAPPING*.MAP`)로 CIM 객체 풀기
- thumbcache와 `Windows.edb`의 썸네일 ID 잇기
- Defender 격리(`Quarantine\Entries`, `ResourceData`): 공개된 RC4 키를 공개 자료에서 확인한 뒤 메타데이터를 푼다
- 브라우저 캐시 색인(Chromium `index`·`data_*`, Firefox `cache2`)
- ScreenConnect, Splashtop, RustDesk, Atera 로그: 표본으로 형식을 확인한 뒤
- Teams·OneDrive 동기화 로그: 공개 형식을 확인한 것만(OneDrive `.odl`은 난독화된 이진 형식이다)
- macOS 통합 로그 원본(tracev3, uuidtext, dsc): 여러 파일을 함께 읽어 서식 문자열을 푸는 해석기. 그 전까지는 `log show` 결과를 읽는다(F12)
- macOS SharedFileList(`*.sfl2`, `*.sfl3`: 최근 문서·앱·서버, NSKeyedArchiver)
- Outlook PST·OST([MS-PST] NDB·LTP·메시지 층), Zscaler NSS(피드 형식을 받아 프로필로), NetFlow nfcapd 이진(F15)
- 매핑 `match`에 이벤트 공급자(provider)를 더해 Application 1000·1001, System 1·41을 매핑한다(F9에서 뺀 것)
**크기:** L

**상태(2026-11-29):** 공급자 매칭만 만들었고 커밋하지 않았다. 나머지는 이유와 함께 F19에 남는다(기준 표 `plan: F19` 12개).
- 만든 것: `match.provider`(정규화기가 공통 규칙을 먼저 적용해 `provider` 속성을 얻은 뒤 매핑을 고른다, 겹침 판정 포함, `attack_of`도 공급자를 받는다), EVTX 공통 속성 `provider`, 매핑 5개(Application 1000·1001, System 1 두 공급자, System 41, 전체 591개), 필드 8개, `tests/test_core_f19_provider.py` 8건.
- 남긴 것과 이유: NTFS 메타 파일과 `$LogFile`(INDX·보안 설명자·로그 레코드를 따로 풀어야 하고, F18로 이미지에서는 파일로 꺼내져 해시가 남는다), WMI 저장소 전체(CIM 페이지·색인 형식이 공개 문서로 완결되지 않는다), thumbcache와 `Windows.edb` 잇기(ESE 검색 색인 표 구조를 표본으로 확인해야 한다), Defender 격리(RC4 키를 공개 자료에서 확인해야 하고 그 자료를 아직 찾지 않았다. 인터넷 확인이 필요하다), 브라우저 캐시 색인(Chromium blockfile·simple cache와 Firefox cache2 형식 작업이 크다), ScreenConnect·Splashtop·RustDesk·Atera·Teams·OneDrive 로그(표본 없이 형식을 정할 수 없다), tracev3(서식 문자열을 uuidtext·dsc에서 풀어야 한다), SharedFileList `.sfl2`·`.sfl3`(항목 경로가 macOS 북마크 `book` 데이터 안에 있어 그 형식을 따로 풀어야 한다), PST·OST([MS-PST] 세 층), Zscaler NSS(고객이 피드 열을 정한다), nfcapd 이진(nfdump CSV로 내보내 넣는다).

### F18. 결정 뒤에 할 것 (05 19장 22~25)

**상태(2026-11-29):** 결정 22를 만들었고 커밋하지 않았다.
- `casestrata/core/accessor/disk.py`(새 파일, 순수 Python): raw(분할 `.001` 잇기, `-flat.vmdk`), VHD 고정·동적, VHDX 고정·동적·차등(부모를 옆에서, 부분 존재 블록의 섹터 비트맵, 부모 DataWriteGuid 대조), VMDK monolithic sparse·streamOptimized, E01(조각 `.E02`…`.EAA`…, zlib·Adler-32, 해시 절 MD5 대조). MBR(확장)·GPT(512·4096). NTFS(런, 상주, 속성 목록, sparse, 초기화 크기, LZNT1, ADS, EFS는 막음), ext2·3·4(익스텐트, 블록 맵, 인라인).
- `archive.py`: 종류 `IMAGE`, `Member.opener`, `hash_member`(제자리 해시), `member_head`, `image_parts`, `image_parent`. 엔진: 이미지를 ZIP처럼 나열하고(나열 중 생존 신호), 파서가 없는 이미지 안 파일은 스풀하지 않고 해시만 해서 `unsupported`로 닫는다. 옆의 조각·부모를 스풀해 함께 넘긴다. 이미지 안 동반 파일을 같은 폴더에서 찾는다. `fsrows.volume`이 이미지 분할(`p<n>`)과 ZIP 멤버의 드라이브 문자를 읽는다(ZIP 멤버가 `None`이던 것을 고쳤다).
- 수집 컨테이너(KAPE `--vhdx`): 볼륨 자체의 메타 파일을 읽지 않는다. 그것을 읽으면 KAPE가 복사한 시각의 `$MFT`가 증거처럼 들어간다. 계획에 없던 것으로, 완료 기준(폴더와 이벤트가 같다)을 테스트하다 찾았다.
- 기준 표: `disk_images`(열리지 않은 이미지와 분할 조각), `disk_image_partitions`(읽지 않은 분할) 두 항목, 모두 결정 22.
- `tests/test_core_f18_images.py` 28건, `tests/disk_build.py`(합성 NTFS·ext4·MBR·GPT·VHD·VHDX·VMDK·E01). 완료 기준 중 "KAPE VHDX 모양의 합성 이미지에서 폴더와 이벤트가 계보 말고 같다"와 "원본 이미지 파일의 바이트 변화 0"은 테스트로 확인했다. "공개 샘플 E01"은 내려받기 허락이 필요해 하지 않았다.
- 계획과 다른 것: 차등 VHD는 읽지 않는다(계획은 VHDX 차등만 요구). VMDK 설명 파일·분할 VMDK는 `separate_extents`로 남긴다.

SRS 1.3(범위 밖)을 바꾸거나 Phase F의 원칙과 부딪히는 것이다.
- 결정 22(2026-11-29 결정, ADR 004): 디스크 이미지를 읽는다. 구현:
  - 컨테이너: VHDX(동적·차등 포함, [MS-VHDX]), VHD(고정·동적), VMDK(monolithic sparse·flat), E01(EWF, zlib 청크와 해시 확인), dd·img(분할 파일 `.001` 포함)
  - 분할: MBR(확장 분할 포함), GPT
  - 파일 시스템: NTFS(데이터 런, 속성 목록, 상주 데이터, 희소, LZNT1 압축, ADS를 별도 스트림으로), 다음 ext4(익스텐트, 인라인 데이터)
  - 이미지 안의 할당된 파일이 스트림이 된다(계보 `<이미지>!p<번호>/<경로>`). 기준 표와 커버리지가 폴더 수집본과 같게 동작한다. 수집 도구를 알아보는 표시(KAPE `*_CopyLog.csv` 등)도 이미지 안에서 찾는다
  - `unsupported`와 이유로 보이는 것: 암호화 볼륨(BitLocker, LUKS, FileVault), APFS·XFS·Btrfs, 비할당 영역
  - 완료 기준: KAPE VHDX 모양의 합성 이미지와 공개 샘플 E01에서, 같은 파일을 폴더로 넣었을 때와 이벤트 ID가 계보 말고 같다. 원본 이미지 파일의 바이트 변화 0
- 결정 23(2026-11-29 결정, ADR 004): 암호 아카이브와 7z·RAR은 풀지 않는다. 사람이 풀어서 다시 넣는다. 할 일: 7z·RAR·암호 ZIP을 알아보고 기준 표에 `unsupported`(이유: "사람이 풀어서 다시 적재")로 두며, 커버리지와 추가 수집 요청에 그 조치로 보인다
- 결정 24(2026-11-29 결정): 메모리 원본은 직접 풀지 않는다. 사람이 Volatility·MemProcFS를 돌려 결과를 넣는다. 할 일은 F7로 옮겼다
- 결정 25(2026-11-29 결정): 브라우저 자격 증명 저장소도 다른 증거와 똑같이 읽는다(F11로 옮겼다). AI가 민감 정보를 못 읽게 막는 것은 불가능하므로, 막는 척하지 않고 원문 보존과 해시로 무결성을 지킨다
- 결정 없이 `unsupported`로 남길 것과 이유: ESE 트랜잭션 로그 재생(데이터베이스에 반영되지 않은 변경, F8 리더가 생긴 뒤 다시 본다), RDP 비트맵 캐시(그림 조각 재구성은 사람이 보는 화면 기능이 필요하다), ETL(이벤트 정의 매니페스트 없이는 필드를 풀 수 없다. 매니페스트가 공개된 공급자만 따로 본다)

### 체크포인트

- F1 뒤: 커버리지 화면과 MCP가 해석되지 않은 항목을 사실대로 보이는지 사용자와 확인한다.
- F0 뒤: 기준 적합성 테스트가 지금의 빈틈을 실패로 드러내는지 본다. 실패 목록이 이 계획의 F6~F17과 맞아야 한다.
- F2 뒤: APT29 Day1처럼 공개된 사건 수집본이나 직접 만든 Windows VM 수집본으로 실행 흔적이 지도와 공격 흐름에 나오는지 본다.
- F7 뒤: Evidence Atlas 지원 목록과 기준 표를 줄마다 대조해 빠진 것이 없는지 본다.
- F16 뒤: 목적 검수(F0)에서 "기준 다섯 칸에 맞지 않는 형식"이 F18 결정 항목 말고 0개다.

## 위험

| 위험 | 영향 | 대응 |
|---|---|---|
| 포맷 세부가 Windows 빌드마다 다르다 | 높음 | 공개 문서와 실제 샘플 둘 다로 골든 테스트를 만들고, 모르는 버전은 `info` 문제로 남긴다 |
| 해석 레코드가 많아 저장 크기가 는다 | 중간 | 해석 레코드의 원문은 키 레코드를 가리키게 하고 같은 바이트를 두 번 넣지 않는다 |
| 증거 SQLite가 경계 규칙을 무너뜨린다 | 높음 | 모듈 하나, 임시 사본, authorizer, 정적 검사로 묶는다(ADR 003) |
| 기준 표가 실제 수집본과 다르다 | 중간 | 표에 없는 파일을 커버리지에 "분류 안 됨"으로 보이고, 실제 수집본을 받을 때마다 표를 고친다 |
