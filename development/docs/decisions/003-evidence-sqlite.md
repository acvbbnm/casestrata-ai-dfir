# 003. 증거 SQLite는 워커 안의 전용 모듈 하나로 복사본만 연다

- 날짜: 2026-11-29
- 상태: 채택

## 맥락
import 경계(05 3.4)는 파서와 워커가 `sqlite3`를 쓰지 못하게 막는다. 파서는 공격자가 고른 바이트를 읽는 코드라, 사건 DB에 닿는 길(`core.connect`, `core.store`)을 갖지 않게 하려는 규칙이다.

그런데 증거 중에 SQLite 파일 자체가 많다. Chromium `History`·`Cookies`·`Login Data`·`Web Data`, Firefox `places.sqlite`, Windows Timeline `ActivitiesCache.db`, macOS KnowledgeC·QuarantineEventsV2·TCC가 그렇다. 열지 않으면 이것들은 SQLECmd·WxTCmd 같은 외부 도구의 CSV로만 들어온다(결정 항목 18). SQLite 파일을 그냥 열면 두 가지가 위험하다.

- 원본이나 스풀 사본 옆에 `-shm`, `-wal` 체크포인트가 생긴다. 증거 폴더를 바꾸는 일이다.
- 공격자가 만든 데이터베이스는 스키마 안에 트리거, 뷰, 함수 호출을 넣을 수 있다. 질의가 행을 읽는 것 말고 다른 일을 하게 만들 수 있다.

## 결정
- `sqlite3`는 `casestrata/core/parsers/sqlite_evidence.py` 한 모듈에서만 import한다. import 경계 테스트(`tests/test_import_boundaries.py`의 `EVIDENCE_SQLITE`)가 이 이름만 예외로 두고, 이 모듈이 `core.connect`·`core.store`를 import하지 않는지 함께 확인한다.
- 원본과 스풀 사본은 열지 않는다. 워커가 받은 바이트와 같은 폴더의 `-wal`·`-journal`(동반 파일)을 워커 전용 임시 폴더에 복사하고 그 복사본을 연다. WAL은 SQLite가 읽는 방식 그대로 반영되고, SQLite가 남기는 `-shm`과 체크포인트는 그 임시 폴더에만 생긴다. 끝나면 폴더를 지운다.
- 복사본에 `PRAGMA query_only = 1`과 `PRAGMA trusted_schema = 0`을 걸고, 읽기(SELECT, READ, FUNCTION, RECURSIVE) 말고는 모두 거부하는 authorizer를 건다. 쓰기, `ATTACH`, `PRAGMA`, 확장 로드가 막힌다. `mode=ro`로 열지 않는 것은 WAL이 있는 복사본을 읽으려면 SQLite가 `-shm`을 만들어야 하기 때문이다. 쓰기는 `query_only`와 authorizer가 막는다.
- 파서는 이 모듈의 `opened`, `columns`, `rows`만 쓴다. 손상된 데이터베이스가 내는 오류는 `DatabaseError` 이름으로 잡아 파싱 문제(`partial`)로 남긴다.

## 버린 대안
- 순수 Python SQLite 리더를 만들기: B-트리, 오버플로 페이지, WAL 프레임, 자유 목록을 다 구현해야 하고, SQLite 자체보다 정확할 수 없다.
- 원본을 `immutable=1`로 직접 열기: `-wal`에만 있는 최근 행을 읽지 못한다(immutable은 WAL을 보지 않는다). 브라우저 기록의 마지막 방문이 WAL에 있는 일이 흔하다.
- 외부 도구 CSV만 받기: R2에서 외부 도구 실행을 뺐으므로(FR-01.2) 사람이 따로 돌려야 하고, 돌리지 않으면 증거가 통째로 빠진다.

## 남는 위험
- SQLite 라이브러리 자체의 취약점은 이 방식으로 막지 못한다. 워커가 서브프로세스로 격리돼 있고(05 3장), 워커는 사건 DB에 닿지 않으므로 피해가 그 워커에 머문다.
