# CaseStrata

수집이 끝난 침해사고 증거를 적재하고, AI 에이전트가 MCP로 수사 초안을 쓰면 분석가가 원본 로그를 확인해 서명으로 확정하는 로컬 DFIR 도구. 버전 1.0.0, Apache-2.0.

![CaseStrata 구조: 분석가가 AI에게 맡기면 AI는 MCP로 CaseStrata를 부르고 둘은 같은 화면을 본다. 분석가와 AI가 하는 일, 화면에 보이는 것, CaseStrata 안의 기록과 저장, 결과물](development/docs/deliverables/diagrams/overview.svg)

---

## 수사 지도

![수사 지도: APT29 Day1 재현 데이터에서 AI가 수사한 길. 왼쪽에서 오른쪽으로 시간 순서, 굵은 선이 공격 경로](development/docs/deliverables/captures/scr_map.png)

AI가 어떤 단서에서 어떤 도구로 어디로 갔는지를 한 장에 보인다. APT29 Day1 재현 데이터를 AI가 MCP만으로 수사한 결과다.

- 가로는 시간 순서다. 간격은 실제 시간에 비례하지 않고, 날짜가 바뀌는 자리에 세로 점선을 둔다.
- 선은 AI가 실제로 간 수사 경로다. 앞선 기록으로 거슬러 간 길(IP·계정 전체 검색 등)은 점선이다.
- 시각이 없는 가설과 값(IP, 계정)은 그 질문이 출발한 기록 위에 있다.
- 굵은 선은 공격 경로다. 공격자별 킬체인 단계를 시간순으로 잇고, AI 제안은 흐리게, 분석가가 채택하면 진하게 그린다.
- 점을 누르면 AI의 판단, 지나간 길, 근거 원문이 열리고 그 자리에서 채택한다.

---

## 무엇을 하나

- **증거를 읽기 전용으로 적재한다.** 폴더 하나를 지정하면 KAPE·UAC·Velociraptor·CyLR 수집본, 디스크 이미지(E01, VHD/VHDX, VMDK, raw), EVTX, 레지스트리, $MFT·$J, 리눅스 로그, PCAP, CloudTrail 같은 클라우드 감사 로그를 알아보고 읽는다. 원본에는 쓰지 않고, 파일마다 SHA-256을 남긴다.
- **AI 에이전트가 MCP 도구 56개로 수사한다.** 조회, 검색, 교차 확인, 기대 증거 검사, 가설, 킬체인 초안을 만든다. 모든 주장에 원본 로그 한 줄을 가리키는 인용 키(`ev:…`)가 붙는다.
- **분석가가 원본을 확인하고 서명한다.** 채택, 판정, 보고서 봉인은 승인 암호구로 HMAC 서명한 승인 체인에만 남는다. AI에게는 이 도구가 없다.
- **보고서와 반출물을 만든다.** KISA 침해사고 원인분석 양식의 보고서(DOCX), 타임라인·IOC·영향 범위 CSV, 해시로 검증하는 사건 패키지.

---

## 흐름

1. 분석가가 증거 폴더를 지정한다. AI가 폴더를 제안하면 분석가가 확인 창에서 한 번 승인한다.
2. 엔진이 원본을 순서대로 한 번 읽고, 격리된 워커 프로세스에서 형식별로 파싱해 증거 DB에 적재한다.
3. AI가 MCP로 수사한다. 수사 도구(50개 중 44개)를 부를 때마다 출발 단서와 이유를 남기고, 그 길이 수사 지도에 2초마다 그려진다.
4. 분석가는 지도의 점을 눌러 원본 로그를 보고, AI의 결론을 채택하거나 기각한다. 점을 골라 둔 채 질문하면 AI가 그 점을 안다(공유 시야). AI는 교차 검토 의견을 낸다.
5. 분석가가 보고서를 봉인하고 반출한다. 봉인 뒤 근거가 바뀌면 그 봉인은 stale로 표시된다.

![주요 흐름](development/docs/deliverables/diagrams/flow_main.svg)

---

## 화면

| 수사 지도 | 공격 흐름 |
|---|---|
| ![수사 지도에서 점을 고른 화면](development/docs/deliverables/captures/pop_map_panel.png) | ![공격 흐름: 장소 사이 이동과 공격자별 킬체인 단계](development/docs/deliverables/captures/scr_flow.png) |
| AI가 어떤 단서에서 어떤 도구로 어디로 갔는지. 가로는 시간 순서이고, 가설과 값(IP, 계정)은 출발한 기록 위에 있다. 점을 누르면 판단 근거와 원본이 열린다 | 공격자가 한 일만 모은 화면. 장소 사이 이동, 킬체인 단계 카드, MITRE ATT&CK 전술별 표 |
| ![보고서 화면](development/docs/deliverables/captures/scr_report.png) | ![추론 검증 화면](development/docs/deliverables/captures/scr_reasoning.png) |
| KISA 양식 보고서 뼈대, AI 교차 검토 의견 처리, 봉인 | 가설마다 기대 증거 검사 결과, 인용, 판정 |

전체 10개 화면(이전 경로 2개는 이동 별칭)은 [화면 설계서](development/docs/deliverables/06_SCREEN_DESIGN.md)에 있다.

---

## 실데이터로 확인한 것

| 데이터 | 규모 | 결과 |
|---|---|---|
| APT29 Day1 재현 데이터(OTRF Security-Datasets) | 호스트 4대, 이벤트 196,546건, PCAP | 적재 21~27초. AI가 MCP만으로 수사해 확장자 위장 실행, UAC 우회, 지속성, WebDAV 유출, nashua로의 횡이동을 인용 키와 함께 그렸다. 가설 11개 중 4개를 근거와 함께 기각했다 |
| alpha-ctf(여러 환경이 섞인 CTF 사건) | 원본 13MB, 이벤트 6,052건 | 적재 38초. AWS 자격 증명 탈취와 로그 삭제, Windows WMI 원격 실행, PCAP 외부 반복 접속, Linux 인증 실패 반복(`pam_unix` 490건)의 네 흐름. 채택, 봉인, 반출, 변조 검출까지 분석가 쪽 흐름이 모두 동작했다 |
| flaws.cloud CloudTrail | 이벤트 1,939,207건, 풀면 2.39GB | 원문 압축(zstd)을 넣은 뒤 221초(초당 약 8,770건). 메모리는 압축 전 측정(227초)에서 프로세스 합 최대 837MB |

시험 절차와 결과 전체는 [테스트 케이스](development/docs/deliverables/11_TEST_CASES.md)에 있다.

---

## 설계 판단

1. **사람이 서명한다.** 증거 폴더 지정과 최종 확정은 분석가의 승인 체인 행으로만 성립한다. 화면이 본 내용과 서명 대상의 다이제스트가 다르면 409로 거절한다.
2. **모든 주장이 원본에 닿는다.** 인용 키는 증거 안의 위치로만 만든다. 시각, 파서 이름, 절대 경로는 재료가 아니어서 시간대를 고쳐도 인용이 끊기지 않는다.
3. **"없다"는 조건을 지킬 때만 말한다.** 로그가 그 시간에 켜져 있고, 수집됐고, 적재가 끝났고, 해석된 범위에서 여섯 조건을 모두 만족해야 `absent`다. 아니면 이유가 붙은 `unverifiable`이다. EDR·SIEM에서 내보낸 결과는 파생 출처로 적재하고 부재의 근거로 쓰지 않는다.
4. **원본을 바꾸지 않는다.** 원본은 순차로 한 번 읽는다. 사건 폴더가 원본 폴더 안에 있으면 등록을 거부한다.
5. **DB를 셋으로 나눈다.** 증거 DB는 엔진만 쓰고, 분석 DB는 사람과 AI가 쓰고, 제어 DB는 작업 큐다. 뷰어와 MCP 서버는 증거 DB를 읽기만 한다.

---

## 문서

| 문서 | Markdown | PDF |
|---|---|---|
| 서비스 기획서 | [01](development/docs/deliverables/01_PROPOSAL.md) | [PDF](docs/CaseStrata_01_서비스기획서.pdf) |
| 요구사항 정의서 | [02](development/docs/deliverables/02_REQUIREMENTS.md) | [PDF](docs/CaseStrata_02_요구사항정의서.pdf) |
| 정보 구조도 | [03](development/docs/deliverables/03_IA.md) | [PDF](docs/CaseStrata_03_정보구조도.pdf) |
| 유저 플로우 | [04](development/docs/deliverables/04_USER_FLOW.md) | [PDF](docs/CaseStrata_04_유저플로우.pdf) |
| 기능 명세서 | [05](development/docs/deliverables/05_FUNCTION_SPEC.md) | [PDF](docs/CaseStrata_05_기능명세서.pdf) |
| 화면 설계서 | [06](development/docs/deliverables/06_SCREEN_DESIGN.md) | [PDF](docs/CaseStrata_06_화면설계서.pdf) |
| ERD | [07](development/docs/deliverables/07_ERD.md) | [PDF](docs/CaseStrata_07_ERD.pdf) |
| 테이블 정의서 | [08](development/docs/deliverables/08_TABLE_DEFINITION.md) | [PDF](docs/CaseStrata_08_테이블정의서.pdf) |
| API 명세서 | [09](development/docs/deliverables/09_API_SPEC.md) | [PDF](docs/CaseStrata_09_API명세서.pdf) |
| 시스템 아키텍처 | [10](development/docs/deliverables/10_ARCHITECTURE.md) | [PDF](docs/CaseStrata_10_시스템아키텍처.pdf) |
| 테스트 케이스·QA | [11](development/docs/deliverables/11_TEST_CASES.md) | [PDF](docs/CaseStrata_11_테스트케이스_QA.pdf) |
| 운영 매뉴얼 | [12](development/docs/deliverables/12_OPERATIONS_MANUAL.md) | [PDF](docs/CaseStrata_12_운영매뉴얼.pdf) |

설계 명세(개발 기준 문서):

| 문서 | Markdown | PDF |
|---|---|---|
| 요구사항(FR·NFR) | [02_SRS](development/docs/spec/02_SRS_FR_NFR.md) | [PDF](docs/spec/CaseStrata_명세_요구사항정의서.pdf) |
| 데이터 모델·ERD | [03_ERD](development/docs/spec/03_ERD_DATA_MODEL.md) | [PDF](docs/spec/CaseStrata_명세_데이터모델_ERD.pdf) |
| 아키텍처·인터페이스 | [04_ARCH](development/docs/spec/04_ARCHITECTURE_API_FUNCTIONS.md) | [PDF](docs/spec/CaseStrata_명세_아키텍처_API.pdf) |
| 설계 명세 | [05_DESIGN](development/docs/spec/05_DESIGN_SPEC.md) | [PDF](docs/spec/CaseStrata_명세_설계명세서.pdf) |

증거별 처리 기준은 [EVIDENCE_HANDLING.md](development/docs/design/EVIDENCE_HANDLING.md)에 있다.

---

## 저장소 구성과 코드 구조

| 폴더 | 내용 |
|---|---|
| `release/` | 배포판: wheel, 해시 고정 잠금 파일, SHA-256 |
| `docs/` | PDF 문서: 산출물 12종, `docs/spec/` 아래 설계 명세 4종 |
| `development/` | 전체 코드와 테스트, 문서 원본(Markdown·그림·캡처) |

```
development/
├─ casestrata/core/         엔진, MCP 서버, 뷰어가 함께 쓰는 코어
│  ├─ accessor/             증거 루트 등록, 폴더 발견, 스풀, ZIP·tar·디스크 이미지 (원본은 읽기만)
│  ├─ parsers/              형식별 파서 (EVTX, 레지스트리, $MFT·$J, PCAP, 클라우드 로그 등), 워커 프로세스에서 실행
│  ├─ normalize/            정규화 매핑(YAML)과 수집 기준 표
│  ├─ ingest/               엔진: 적재 작업, 증거 DB의 유일한 writer, 관계 그래프 파생, 외부 도구 실행(사람이 요청할 때만)
│  ├─ store/                세 DB의 스키마, 마이그레이션, 조회
│  ├─ query/                조회 결과 형식 (QueryPage, AnalysisResult)
│  ├─ analysis/             횡이동, 교차 조회, 모순, 연관 기록, 이상치, 트리아지, 타임라인
│  ├─ policy/               부재 판정 정책과 기대 증거 템플릿
│  ├─ rules/                Sigma 규칙 엔진과 내장 규칙 33개 (사람이 준 규칙 폴더도 읽는다)
│  ├─ static/               사람 화면 (JS·CSS)
│  ├─ mcp_server.py         AI 도구 56개
│  ├─ viewer.py             사람 화면의 HTTP API
│  ├─ map.py, flow.py       수사 지도, 공격 흐름
│  ├─ seal.py, decide.py    승인 체인과 사람 판정
│  └─ report.py, docx.py    보고서 스냅숏, DOCX·HTML
├─ tests/                   pytest (실제 사건 DB는 열지 않는다)
├─ scripts/                 문서·그림·PDF 생성, 벤치, 릴리스
├─ desktop/                 데스크톱 창 (Electron)
└─ docs/                    문서 원본, 그림, 캡처
```

---

## 개발 중인 것

- 해석 상태를 "증거로 인용·채택할 종류가 있는 레코드가 나왔는가"로 계산하도록 바꾸고 있다.
- 종류가 없어 증거로 쓰기 어려운 레코드에 종류를 붙인다. Velociraptor 파일 메타데이터·탐지·Prefetch, UAC의 systemctl·환경 변수·last, macOS의 Wi-Fi 기억 네트워크·loginwindow·Finder 최근 폴더·볼륨·블루투스·방화벽이 대상이다.
- 아직 읽지 않는 형식(macOS 통합 로그 원본 tracev3, NTFS $LogFile, thumbcache, Defender 격리 파일, PST 등)은 이유와 함께 남겨 두었다.

---

## 설치와 실행

Windows 11 x64, Python 3.13 기준이다. 설치와 운영의 자세한 절차는 [운영 매뉴얼](development/docs/deliverables/12_OPERATIONS_MANUAL.md)에 있다.

```powershell
# 1-가. 배포판으로 설치 (release 폴더의 잠금 파일과 wheel)
uv venv .venv --python 3.13
uv pip install --python .venv\Scripts\python.exe --require-hashes -r release\requirements.lock
uv pip install --python .venv\Scripts\python.exe --no-deps release\casestrata-1.0.0-py3-none-any.whl

# 1-나. 소스에서 설치 (development 폴더에서)
uv venv .venv --python 3.13
uv pip install --python .venv\Scripts\python.exe --require-hashes -r requirements.lock
uv pip install --python .venv\Scripts\python.exe --no-deps -e .

# 2. 사건 폴더 만들기 (승인 암호구 12자 이상을 묻는다. 인자·환경 변수·파일로는 받지 않는다)
.\.venv\Scripts\casestrata.exe init C:\cases\INC-001\case

# 3. 증거 루트 등록(암호구로 서명), 적재 요청, 엔진 실행
.\.venv\Scripts\casestrata.exe root add C:\cases\INC-001\case C:\cases\INC-001\original\kape --label kape
.\.venv\Scripts\casestrata.exe engine C:\cases\INC-001\case --once
.\.venv\Scripts\casestrata.exe ingest C:\cases\INC-001\case kape
.\.venv\Scripts\casestrata.exe engine C:\cases\INC-001\case --once

# 3-가. (선택) Sigma 규칙 폴더를 내장 규칙과 함께 읽는다. 규칙은 들어 있지 않고 내려받지도 않는다
.\.venv\Scripts\casestrata.exe engine C:\cases\INC-001\case --once --rules C:\tools\sigma\rules

# 3-나. (선택) 외부 도구를 원본 스트림의 사본에 돌린다. 실행 파일 경로는 사람이 환경 변수로 정한다
$env:CASESTRATA_TOOL_HAYABUSA = "C:\tools\hayabusa\hayabusa.exe"
.\.venv\Scripts\casestrata.exe tool C:\cases\INC-001\case hayabusa "root:kape/C/Windows/System32/winevt/Logs/Security.evtx"
.\.venv\Scripts\casestrata.exe engine C:\cases\INC-001\case --once

# 4. 사람: 뷰어 (127.0.0.1, 주소를 한 줄 출력)
.\.venv\Scripts\casestrata.exe viewer C:\cases\INC-001\case

# 5. AI: MCP 서버 (stdio, 또는 --http로 실행마다 바뀌는 베어러 토큰)
.\.venv\Scripts\casestrata.exe mcp C:\cases\INC-001\case

# 6. 승인 체인 검증, 머리 출력, 사건 패키지 반출과 검증
.\.venv\Scripts\casestrata.exe verify-seals C:\cases\INC-001\case
.\.venv\Scripts\casestrata.exe seal-head C:\cases\INC-001\case
.\.venv\Scripts\casestrata.exe export C:\cases\INC-001\case C:\cases\INC-001\out\case.zip
.\.venv\Scripts\casestrata.exe verify-export C:\cases\INC-001\out\case.zip
```

승인 암호구는 사건 폴더에 저장되지 않는다(검증값만 저장). 잃으면 새 키로 다시 시작하고, 이전 승인은 `unverifiable_key`로 남는다. 체인 머리(`seal-head`)를 사건 폴더 밖에 적어 두면 끝 행을 잘라 낸 것도 알 수 있다. 검증값이 DB에 있으므로 같은 계정의 프로그램이 오프라인 대입을 시도할 수 있고, 방어선은 scrypt 비용과 길이 하한이다.

AI 클라이언트는 MCP 응답(증거 일부)을 모델 API로 보낸다. 외부 반출이 금지된 사건은 AI 없이 쓰거나 사내 모델을 쓴다.

---

## 테스트와 릴리스

`development` 폴더에서 실행한다.

```powershell
# 테스트 도구 설치(잠금 파일에는 없다) 후 전체 테스트
uv pip install --python .venv\Scripts\python.exe pytest
.\.venv\Scripts\python.exe -m pytest -q -p no:cacheprovider tests

# 정확도 벤치(엔진 층 게이트, AI 층 지표)
.\.venv\Scripts\python.exe scripts\bench_accuracy.py

# 잠금 파일·라이선스 보고 갱신과 확인, wheel
.\.venv\Scripts\python.exe scripts\release.py lock
.\.venv\Scripts\python.exe scripts\release.py licenses
.\.venv\Scripts\python.exe scripts\release.py check
.\.venv\Scripts\python.exe scripts\release.py wheelhouse dist\wheelhouse   # 네트워크가 필요하다
.\.venv\Scripts\python.exe scripts\release.py offline dist\wheelhouse      # 네트워크 없이 설치되는지
```

---

## 한계

- 공개 재현 데이터와 CTF 사건으로 검증했다. 실제 사고 데이터로는 아직 쓰지 않았다.
- 증거끼리의 시계 차이(예: PCAP과 호스트 로그)를 자동으로 찾지 못한다.
- 디스크 이미지의 비할당 영역 카빙과 암호화 볼륨 해제는 범위 밖이다([결정 기록 004](development/docs/decisions/004-disk-images-and-locked-archives.md)).
- 현장 수집 에이전트, 실시간 SIEM 수집, 다중 사용자 로그인 서버는 만들지 않았다.
- 외부 도구 어댑터(Hayabusa, EvtxECmd, MFTECmd, Plaso, Volatility 3, YARA, tshark, 7-Zip, readpst, capa)와 IDA Pro 연동, TI 브리지 실행기(`casestrata-ti-bridge`)는 실제 도구와 서비스로 돌려 보지 않았다. 도구를 싣지 않으며, 대역 프로그램으로 엔진 쪽 동작(사본만 넘김, 셸 없음, 실행 기록, 출력은 파생 출처)만 확인했다([결정 기록 006](development/docs/decisions/006-external-tools-on-request.md)).
- Sigma 규칙의 집계와 상관 규칙은 건너뛴다. SigmaHQ 형식으로 직접 쓴 규칙 25개로 확인했고, SigmaHQ 규칙 전체를 넣어 본 적은 없다.
- SRUM 같은 ESE 데이터베이스는 Windows의 ESE 엔진이 만든 데이터베이스로 확인했고, 실제 장비에서 떠 온 파일로는 아직 확인하지 않았다([결정 기록 005](development/docs/decisions/005-ese-reader-dissect-esedb.md)).
- 설계 문서(PDF)는 2026-12-01 상태로 고정했다. 그 뒤에 달라진 것은 [패치 기록](development/docs/PATCHES.md)에 있다([결정 기록 008](development/docs/decisions/008-design-documents-frozen-and-patches.md)). 문서가 미구현으로 적은 것 가운데 원본 대조 명령, 킬체인 점검, 공격 영역 커버리지는 패치 1에서 만들었다.
- 요구사항 가운데 하지 않기로 한 것이 둘 있다: Isolation Forest 이상 탐지(FR-03.2)와 Skeptic 반증 감사(FR-06.4·FR-07.3의 일부). 설명할 수 있는 점수 네 가지와 AI 교차 검토 의견이 그 자리에 있다. 고아 인용을 찾는 명령(`doctor`)과 재파싱 작업은 아직 없다.

제3자 라이선스는 [THIRD_PARTY_LICENSES.md](development/THIRD_PARTY_LICENSES.md)에 있다.
