-- db: evidence
-- 조회가 읽는 길의 색인 넷(2026-12-02, 패치 4). 표와 행은 그대로이고 색인만 더한다.
-- ev_artifact_ts: 아티팩트 하나만 고른 목록은 그 아티팩트의 행을 시간순으로 주는 색인이 없어, 사건 전체를
--   시간순으로 훑으며 골랐다(ev_code는 이벤트 코드가 사이에 있어 시간순이 아니다).
-- ev_session_ts: 한 장비의 한 세션을 시간순으로 읽는다. ev_session은 시각이 없어 찾은 행을 다시 정렬했다.
-- ev_untimed: UTC 시각이 없는 행을 번호순으로 준다. 목록의 둘째 구간과 "그런 행이 있는가"가 이것만 읽는다.
-- unit_gaps_cover: 한 단위의 공백을 종류와 구간까지 색인만으로 답한다(승인 요약, 요청 목록).
-- 이미 있는 사건에서는 이벤트 수에 비례해 시간이 걸린다(백만 건에 수 초).

CREATE INDEX IF NOT EXISTS ev_artifact_ts ON events(artifact, ts_us);
CREATE INDEX IF NOT EXISTS ev_session_ts ON events(session_id, host_id, ts_us) WHERE session_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS ev_untimed ON events(event_id) WHERE ts_us IS NULL;
CREATE INDEX IF NOT EXISTS unit_gaps_cover ON unit_gaps(unit_id, kind, start_us, end_us);
