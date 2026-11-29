# 배포판

| 파일 | 내용 |
|---|---|
| `casestrata-1.0.0-py3-none-any.whl` | CaseStrata 배포 wheel |
| `requirements.lock` | 실행 의존성, 해시 고정 |
| `THIRD_PARTY_LICENSES.md` | 의존성 라이선스 |
| `SHA256SUMS.txt` | 위 파일들의 SHA-256 |

```powershell
uv venv .venv --python 3.13
uv pip install --python .venv\Scripts\python.exe --require-hashes -r requirements.lock
uv pip install --python .venv\Scripts\python.exe --no-deps casestrata-1.0.0-py3-none-any.whl
.\.venv\Scripts\casestrata.exe --help
```

사용법은 저장소 첫 화면의 README와 `docs/CaseStrata_12_운영매뉴얼.pdf`에 있다.
