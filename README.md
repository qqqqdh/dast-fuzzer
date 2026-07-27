# 🕸️ DAST Lite Fuzzer

**DAST Lite Fuzzer**는 Go의 동시성(Concurrency)을 활용해 웹 애플리케이션의 SQL 인젝션 취약점을 자동 진단하는 병렬 웹 취약점 스캐너입니다.

단순히 페이로드를 전송하는 데 그치지 않고 **동적 Baseline 측정**, **응답 길이 이상(Length Anomaly) 분석**, **DB 에러 시그니처 매칭** 및 **시간 지연(Time-based) 분석**을 통해 Error-based / Boolean-based / Time-based SQL 인젝션을 탐지합니다.

## 🚀 핵심 기능 (Features)

- **고성능 병렬 스캐닝 (Goroutine Worker Pool):** 워커 풀 패턴으로 다수의 페이로드를 블로킹 없이 동시에 전송합니다.
- **정밀한 부하 제어 (Rate Limiting):** `golang.org/x/time/rate`로 초당 최대 요청 수(TPS)를 제어해 타겟 과부하를 방지합니다.
- **스마트 분석 엔진 (Smart Analyzer):**
  - **동적 Baseline 측정:** 스캔 전 정상 응답 길이를 측정해 기준점으로 삼습니다.
  - **Error-based 탐지:** 응답 내 다양한 DBMS의 에러 시그니처(`ORA-01756`, `SQL syntax`, `unclosed quotation mark` 등)를 식별합니다.
  - **Boolean-based 탐지:** 정상 응답 상태코드(2xx) 하에서 Baseline 대비 응답 길이 편차(기본 30%, `-threshold`로 조정)를 감지하여 4xx/5xx 에러 페이지 유발로 인한 오탐을 방지합니다.
  - **Time-based 탐지:** Sleep 페이로드 등으로 인해 응답 소요 시간이 4초 이상 지연되거나 타임아웃이 발생하는 경우를 판별합니다.
- **GET / POST 인젝션 지원:**
  - GET 쿼리 파라미터 주입(`-param`).
  - `-X POST`와 `-d` 바디 내 **`FUZZ` 키워드 치환** 방식 주입.
  - JSON 바디 템플릿인 경우 페이로드 내 특수문자(큰따옴표 등)로 인해 JSON 문법이 파괴되지 않도록 **자동 JSON 이스케이프 주입**을 지원합니다.
  - 커스텀 HTTP 헤더 주입(`-H`, 여러 번 지정 가능)으로 **인증(JWT, Session Cookie) 우회 테스트** 지원.
- **안전장치:** 
  - http/https 스킴 검증.
  - **네트워크 레이어 SSRF & DNS Rebinding 원천 차단:** 커스텀 다이얼러(Custom Dialer)를 통해 DNS 해석 단계 및 실시간 연결 단계에서 루프백(127.0.0.1) 및 사설 IP 대역(RFC 1918)으로의 우회 접근을 원천 차단합니다.
  - `-allow-host` 지정 스코프 제한 및 내부망 점검용 `-allow-private` 안전장치 우회 허용 제어.
  - 리다이렉트 차단, 응답 본문 크기 상한(8MB), 리포트 파일 `0600` 권한, 기본 TLS 인증서 검증.
- **스마트 페이로드 로더:** 페이로드 파일 내의 주석 라인(`#`, `//`) 및 빈 줄은 스캔 시 자동으로 걸러내어 탐지 리소스 낭비를 방지합니다.
- **안전한 자동 폴더 생성:** 리포트 출력 경로 생성 시 상위 디렉토리가 존재하지 않는 경우 자동으로 폴더를 안전하게 사전 생성합니다.
- **견고한 실행:** 요청 실패(연결오류/리다이렉트)를 집계해 보고하고, `Ctrl+C`(SIGINT/SIGTERM)로 안전하게 중단(Graceful Shutdown)합니다.
- **자동화된 JSON 리포팅:** 탐지된 취약점 유형·페이로드·증거(Evidence)를 구조화된 JSON으로 출력합니다.

## 🛠️ 기술 스택 (Tech Stack)

- **Language:** Go 1.25.0
- **Key Libraries:** `net/http`, `sync`, `golang.org/x/time/rate`
- **Architecture:** Worker Pool Pattern, Context API (Graceful control)

## 📦 설치 (Installation)

```bash
git clone https://github.com/qqqqdh/dast-fuzzer.git
cd dast-fuzzer
go mod tidy
```

## 🧪 로컬 실습 서버 (Sandbox)

내장된 취약 서버로 안전하게 실습할 수 있습니다. (실습 전용 — 절대 외부에 노출하지 마세요.)

```bash
# 터미널 1: 취약 서버 실행 (http://localhost:8081)
go run ./cmd/vuln_server

# 터미널 2: 스캔 실행 (-allow-host로 루프백 스캔을 허용하거나 -allow-private 적용 필요)
go run ./cmd/fuzzer -url "http://localhost:8081/api/v1/user" -param "id" -allow-host "localhost"
```

## 🎯 사용 방법 (Usage)

**1. 기본 GET 파라미터 스캔**

```bash
go run ./cmd/fuzzer -url "http://example.com/api/users" -param "id"
```

**2. 인증이 필요한 API 스캔 (커스텀 헤더, 여러 번 지정 가능)**

```bash
go run ./cmd/fuzzer -url "http://example.com/api/private" \
  -H "Authorization: Bearer <your_token>" \
  -H "X-Api-Key: <key>"
```

**3. POST + JSON 바디 주입 스캔**

바디에서 페이로드를 주입할 위치에 `FUZZ` 키워드를 넣으면 엔진이 자동으로 치환합니다.

```bash
go run ./cmd/fuzzer -url "http://example.com/api/board" \
  -X POST \
  -d '{"title": "hello", "content": "FUZZ"}' \
  -H "Content-Type: application/json"
```

## ⚙️ CLI 옵션 (Flags)

| Flag | Default | Description |
|------|---------|-------------|
| `-url` | (필수) | 타겟 URL |
| `-param` | `id` | 주입할 GET 쿼리 파라미터 이름 |
| `-X` | `GET` | HTTP 메서드 (GET, POST, PUT ...) |
| `-d` | `""` | POST/PUT 바디 데이터 (주입 위치에 `FUZZ` 사용) |
| `-H` | `""` | 커스텀 HTTP 헤더 (여러 번 사용 가능) |
| `-payloads` | `payloads/sqli.txt` | 페이로드 텍스트 파일 경로 |
| `-workers` | `10` | 동시 실행 워커(고루틴) 수 |
| `-tps` | `30` | 초당 최대 요청 수 (Rate Limit) |
| `-timeout` | `5s` | 요청당 타임아웃 (예: `5s`, `10s`) |
| `-threshold` | `0.3` | Boolean-based 길이 편차 비율 (0.3 = 30%) |
| `-allow-host` | `""` | 허용할 호스트명. 미지정 시 모든 호스트 허용 (사설 IP도 allow-host 시 허용됨) |
| `-allow-private`| `false` | 사설망 대역(RFC 1918) 및 루프백 IP로의 요청을 전면 허용 (보안 주의) |
| `-insecure` | `false` | TLS 인증서 검증 건너뜀 (자체 서명 인증서 테스트용) |
| `-out` | `scan_report.json` | 취약점 리포트 저장 경로 (폴더 미존재 시 자동 생성) |

## 🧷 테스트 (Tests)

```bash
go test -v ./...
```