-- db: evidence
-- 조회 필터의 색인(2026-12-01, 고도화 Phase 2-1). 계정과 프로그램 이름은 대소문자를 가리지 않고 찾는데
-- (store/query.py: COLLATE NOCASE) 색인은 BINARY여서 쓰이지 않았다. 같은 비교 규칙으로 다시 만든다.
-- 이벤트 종류와 레인으로 거르는 조회는 색인이 없어 events를 끝까지 읽었다.

DROP INDEX ev_actor;
DROP INDEX ev_target;
DROP INDEX ev_proc;
CREATE INDEX ev_actor   ON events(actor_account COLLATE NOCASE, ts_us) WHERE actor_account IS NOT NULL;
CREATE INDEX ev_target  ON events(target_account COLLATE NOCASE, ts_us) WHERE target_account IS NOT NULL;
CREATE INDEX ev_proc    ON events(process_name COLLATE NOCASE, ts_us) WHERE process_name IS NOT NULL;
CREATE INDEX ev_type    ON events(event_type, ts_us) WHERE event_type IS NOT NULL;
CREATE INDEX ev_lane    ON events(lane, ts_us);
