# 005. ESE 데이터베이스는 `dissect.esedb`로 읽는다

- 날짜: 2026-12-01
- 상태: 채택 (설계 명세 결정 항목 17을 고친다)

## 맥락
결정 항목 17(2026-11-29)은 SRUM, UAL, Windows Search의 ESE 데이터베이스를 공개 문서로 직접 만든 순수 Python 리더로 읽기로 했다. 그 리더의 테스트 데이터도 같은 세션이 만든 생성기(`tests/ese_build.py`)가 썼다. 리더와 생성기가 같은 이해에서 나왔으므로, 둘이 같이 틀리면 테스트가 잡지 못한다.

독립 코드 리뷰(72/100)가 이 점을 "취약한 자체 구현 파서"로 짚었고, 고도화 지시서 Phase 3-1이 검증된 백엔드로 바꾸라고 했다. 확인해 보니 실제로 틀려 있었다. Windows의 `esent.dll`로 만든 데이터베이스(형식 개정 0x12c, Windows 11)를 자체 리더는 읽지 못했다.

지시서는 Fox-IT `dissect` 전체를 Apache-2.0으로 적었다. PyPI 메타데이터로 확인한 것은 다르다(2026-12-01). `dissect`, `dissect.target`, `dissect.ntfs`, `dissect.extfs`, `dissect.xfs`, `dissect.fat`, `dissect.volume`, `dissect.hypervisor`, `dissect.evidence`, `dissect.regf`는 AGPL-3.0-or-later다. Apache-2.0은 `dissect.cstruct`, `dissect.util`, `dissect.esedb` 셋이다.

사용자 결정(2026-12-01): "esedb는 사용".

## 결정
- ESE는 `dissect.esedb`로 읽는다. 따라오는 것은 `dissect.cstruct`와 `dissect.util`이고 셋 다 Apache-2.0이다. `scripts/release.py licenses`가 설치된 배포판의 표기를 `THIRD_PARTY_LICENSES.md`에 적고, 금지 라이선스가 나오면 실패한다.
- 다른 `dissect` 모듈은 쓰지 않는다. AGPL이라 설계 명세 13.2와 지시서 원칙 2에 걸린다. 디스크 이미지, 파일시스템, 레지스트리, Prefetch는 지금의 구현을 둔다.
- 자체 리더(`core/parsers/ese.py`의 페이지 읽기, `xpress.decompress_plain`)와 자체 생성기(`tests/ese_build.py`)는 지웠다. `ese.Database`의 겉모양(`tables`, `rows(name)`, `damage`)은 그대로라 SRUM·UAL·Search 파서는 판 번호만 올렸다.
- 테스트 데이터는 Windows의 ESE 엔진이 만든다(`tests/esent_build.py`, `esent.dll`을 ctypes로 부른다). 리더를 만든 쪽과 데이터를 만든 쪽이 다르다. Windows가 아닌 곳에서는 이 테스트를 건너뛴다.
- `dissect.esedb` 3.18에서 실제 엔진이 만든 데이터로 세 가지가 틀리는 것을 확인했고, `ese._mend()`가 바로잡는다.
  1. LZ4로 압축한 값(압축 방식 7, Windows 10 1803 이후)을 풀지 않고 깨진 값을 그대로 돌려준다.
  2. 긴 값을 조각마다 읽을 때 조각 위치를 누적해 세 번째 조각부터 압축된 것으로 잘못 본다.
  3. 7비트로 압축한 값을 첫 바이트가 말하는 길이보다 한 글자 길게 푼다(길이가 8의 배수보다 7 큰 값). 글자 열은 끝의 NUL을 떼어 내 가려지고, 이진 열은 한 바이트 길어진다. 검수가 찾았다.
  바로잡는 코드는 이 판의 내부 함수 두 개를 바꾸므로 의존성을 `>=3.18,<3.19`로 묶었다. 판을 올릴 때는 테스트(`tests/test_core_ese.py`의 긴 값, LZ4, 7비트 길이)가 그대로 통과하는지 보고 `_mend()`를 지우거나 다시 맞춘다.
- 알 수 없는 압축 방식(7보다 큰 값)은 값을 지어내지 않고 그 값만 읽지 못한 것으로 남긴다(`value_unreadable`).
- DateTime 열은 값으로 가려 읽는다(`ese.date_time`). 열 형식은 OLE 날짜이고 SRUM은 그렇게 쓴다. UAL(`LogFiles/Sum/*.mdb`)은 같은 8바이트에 FILETIME을 넣는다(`dissect.esedb`의 UAL 도구가 그렇게 읽는다). OLE 날짜로만 읽으면 UAL의 접속 시각이 모두 1899-12-30이 된다. 자체 리더 때부터 있던 결함이고 검수가 찾았다. 1900~2200년 범위에서 두 표기는 겹치지 않는다. 실제 Windows Server의 UAL 파일로는 확인하지 못했다.

## 버린 대안
- 자체 리더를 고쳐 쓰기: 형식 개정마다 같은 일이 반복되고, 검증할 데이터를 같은 손이 만든다는 문제가 그대로다.
- `libesedb`(LGPL) 바인딩: 13.2에서 LGPL은 건별 판단이고 플랫폼별 빌드가 필요해 오프라인 설치가 깨진다.
- `dissect` 전체로 디스크·파일시스템·레지스트리까지 바꾸기: AGPL이다.
- 바로잡는 코드 없이 쓰기: 실제 SRUM의 압축된 값이 깨진 채 이벤트가 된다.

## 남는 것
- 오프라인 설치에 wheel 세 개가 더 든다(`requirements.lock`에 해시와 함께 있다).
- 읽기 속도는 5만 행 1.46초였다(이 PC, 실제 엔진이 만든 8KiB 페이지 데이터베이스).
- 데이터베이스 파일에 적힌 것만 읽는다. 옆의 트랜잭션 로그(`*.log`)는 읽지 않으므로, 켜진 장비에서 떠 온 데이터베이스는 아직 파일에 쓰이지 않은 마지막 기록이 빠질 수 있다. 전과 같다.
