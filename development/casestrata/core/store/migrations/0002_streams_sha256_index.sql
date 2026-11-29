-- db: evidence
-- 내용 해시로 스트림을 찾는 색인. 같은 내용을 이미 파싱한 스트림을 찾아 한 번만 파싱하고
-- (streams.duplicate_of, 설계 명세 4.1), 해시로 묻는 조회에 쓴다. 색인이 없으면 스트림마다 원장 전체를 훑는다.
CREATE INDEX streams_sha256 ON streams(sha256) WHERE sha256 IS NOT NULL;
