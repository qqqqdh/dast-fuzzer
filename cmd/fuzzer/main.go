package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"dast-fuzzer/internal/client"
	"dast-fuzzer/internal/engine"
	"dast-fuzzer/internal/payload"
	"dast-fuzzer/internal/report"
)

// headerFlags는 -H 플래그를 여러 번 지정할 수 있게 해주는 커스텀 flag.Value입니다.
type headerFlags []string

func (h *headerFlags) String() string { return strings.Join(*h, ", ") }
func (h *headerFlags) Set(v string) error {
	*h = append(*h, v)
	return nil
}

// parseHeaders는 "Key: Value" 형식의 문자열 목록을 맵으로 변환합니다.
func parseHeaders(raw []string) (map[string]string, error) {
	headers := make(map[string]string, len(raw))
	for _, h := range raw {
		parts := strings.SplitN(h, ":", 2)
		if len(parts) != 2 {
			return nil, fmt.Errorf("잘못된 헤더 형식: %q ('Key: Value' 형식이어야 함)", h)
		}
		key := strings.TrimSpace(parts[0])
		if key == "" {
			return nil, fmt.Errorf("헤더 이름이 비어 있습니다: %q", h)
		}
		headers[key] = strings.TrimSpace(parts[1])
	}
	return headers, nil
}

// validateTargetURL checks that the target URL uses http/https and is not a blocked host.
func validateTargetURL(rawURL, allowedHost string, allowPrivate bool) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("URL 파싱 실패: %w", err)
	}

	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("허용되지 않는 스킴: %q (http 또는 https만 허용)", u.Scheme)
	}

	host := u.Hostname()

	if !allowPrivate {
		// allow-host 예외 검사
		var isAllowed bool
		if allowedHost != "" {
			cleanedAllowedHost := strings.Split(allowedHost, ":")[0]
			if strings.EqualFold(host, cleanedAllowedHost) {
				isAllowed = true
			}
		}

		if !isAllowed {
			// 메타데이터 서버 및 루프백 차단
			blockedHosts := []string{
				"169.254.169.254",
				"metadata.google.internal",
				"localhost",
				"127.0.0.1",
				"0.0.0.0",
				"[::1]",
				"::1",
			}
			for _, blocked := range blockedHosts {
				if strings.EqualFold(host, blocked) {
					return fmt.Errorf("차단된 내부망/루프백 호스트: %q (-allow-private 플래그나 적절한 -allow-host 설정을 사용하세요)", host)
				}
			}
		}
	}

	return nil
}

// sanitizePath prevents path traversal in input/output paths.
func sanitizePath(path string) (string, error) {
	cwd, err := os.Getwd()
	if err != nil {
		return "", fmt.Errorf("현재 작업 디렉토리 조회 실패: %w", err)
	}
	cwdAbs, err := filepath.Abs(cwd)
	if err != nil {
		return "", fmt.Errorf("현재 작업 디렉토리 절대경로 변환 실패: %w", err)
	}

	targetAbs, err := filepath.Abs(path)
	if err != nil {
		return "", fmt.Errorf("경로 절대경로 변환 실패: %w", err)
	}

	// 상대 경로 해석을 통해 작업 디렉토리 하위로 가둬둡니다.
	rel, err := filepath.Rel(cwdAbs, targetAbs)
	if err != nil {
		return "", fmt.Errorf("상대 경로 분석 실패: %w", err)
	}

	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("경로 트래버설 감지: %q (작업 디렉토리 외부 접근 제한)", path)
	}

	return targetAbs, nil
}

func sanitizeOutPath(outPath string) (string, error) {
	return sanitizePath(outPath)
}

func measureBaseline(ctx context.Context, targetURL, method, body string, fc *client.FuzzClient, headers map[string]string) (int, error) {
	var reader io.Reader
	if method != http.MethodGet && body != "" {
		reader = strings.NewReader(body)
	}

	req, err := http.NewRequestWithContext(ctx, method, targetURL, reader)
	if err != nil {
		return 0, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	resp, err := fc.DoRequest(ctx, req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()

	b, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return 0, err
	}

	return len(b), nil
}

func main() {
	// 1. CLI flags
	targetURL := flag.String("url", "", "타겟 URL (필수) (예: http://example.com/api)")
	targetParam := flag.String("param", "id", "페이로드를 주입할 GET 파라미터 이름")
	method := flag.String("X", "GET", "HTTP 메서드 (GET, POST, PUT ...)")
	bodyData := flag.String("d", "", "POST/PUT 바디 데이터 (페이로드 주입 위치에 FUZZ 키워드 사용)")
	payloadFile := flag.String("payloads", "payloads/sqli.txt", "페이로드 텍스트 파일 경로")
	numWorkers := flag.Int("workers", 10, "동시 실행할 워커(고루틴) 수")
	tps := flag.Int("tps", 30, "초당 최대 요청 수 (Rate Limit)")
	timeout := flag.Duration("timeout", 5*time.Second, "요청당 타임아웃 (예: 5s, 10s)")
	threshold := flag.Float64("threshold", engine.DefaultLengthThreshold, "Boolean-based 길이 편차 비율 (0.3 = 30%)")
	outFile := flag.String("out", "scan_report.json", "결과를 저장할 JSON 파일 경로")
	allowedHost := flag.String("allow-host", "", "허용할 호스트명 (예: example.com). 미지정 시 모든 호스트 허용")
	insecure := flag.Bool("insecure", false, "TLS 인증서 검증 건너뜀 (자체 서명 인증서 테스트용, 주의 필요)")
	allowPrivate := flag.Bool("allow-private", false, "루프백/사설망 대역 IP로의 요청을 허용 (보안 위험)")

	var headerList headerFlags
	flag.Var(&headerList, "H", "커스텀 HTTP 헤더 (여러 번 사용 가능, 예: 'Authorization: Bearer <token>')")

	// 2. Parse
	flag.Parse()

	// 3. Required args
	if *targetURL == "" {
		fmt.Println("[ERROR] 타겟 URL(-url)은 필수 입력값입니다.")
		fmt.Println("사용법:")
		flag.PrintDefaults()
		os.Exit(1)
	}

	// 4. URL scope validation
	if err := validateTargetURL(*targetURL, *allowedHost, *allowPrivate); err != nil {
		log.Fatalf("[ERROR] URL 검증 실패: %v", err)
	}

	// 5. Report path sanitization
	safeOutFile, err := sanitizeOutPath(*outFile)
	if err != nil {
		log.Fatalf("[ERROR] 리포트 경로 오류: %v", err)
	}

	// 6. Header parsing
	headers, err := parseHeaders(headerList)
	if err != nil {
		log.Fatalf("[ERROR] 헤더 파싱 실패: %v", err)
	}

	httpMethod := strings.ToUpper(*method)
	if httpMethod != http.MethodGet && *bodyData != "" && !payload.HasFuzzKeyword(*bodyData) {
		fmt.Println("[!] 경고: 바디(-d)에 FUZZ 키워드가 없어 페이로드가 주입되지 않습니다.")
	}

	fmt.Println("==================================================")
	fmt.Println("[*] 병렬 웹 취약점 스캐너 (DAST Lite) 가동 준비 완료")
	fmt.Println("==================================================")
	fmt.Printf("[*] 타겟 URL    : %s\n", *targetURL)
	fmt.Printf("[*] 메서드      : %s\n", httpMethod)
	if httpMethod == http.MethodGet {
		fmt.Printf("[*] 타겟 파라미터: %s\n", *targetParam)
	} else {
		fmt.Printf("[*] 바디 템플릿 : %s\n", *bodyData)
	}
	fmt.Printf("[*] 워커 수     : %d\n", *numWorkers)
	fmt.Printf("[*] 초당 제한   : %d TPS\n", *tps)
	fmt.Printf("[*] 리포트 파일 : %s\n", safeOutFile)
	if *insecure {
		fmt.Println("[!] 경고: TLS 인증서 검증이 비활성화되어 있습니다.")
	}
	fmt.Println("--------------------------------------------------")

	// 7. Load payloads
	safePayloadFile, err := sanitizePath(*payloadFile)
	if err != nil {
		log.Fatalf("[ERROR] 페이로드 경로 오류: %v", err)
	}
	payloads, err := payload.LoadPayloads(safePayloadFile)
	if err != nil {
		log.Fatalf("[ERROR] 페이로드 로드 실패 (%s): %v", *payloadFile, err)
	}
	if len(payloads) == 0 {
		log.Fatalf("[ERROR] 페이로드 파일이 비어 있습니다: %s", *payloadFile)
	}
	fmt.Printf("[OK] 총 %d개의 페이로드 장전 완료.\n\n", len(payloads))

	// 8. Init client + graceful shutdown context (Ctrl+C, SIGTERM)
	fc := client.NewFuzzClient(*tps, *timeout, *insecure, *allowPrivate, *allowedHost)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// 9. Baseline
	fmt.Println("[*] 타겟 서버 BASELINE(정상 응답 길이) 측정 중...")
	baselineBody := ""
	if httpMethod != http.MethodGet {
		baselineBody = payload.InjectBody(*bodyData, "") // FUZZ 제거된 정상 바디
	}
	baselineLength, err := measureBaseline(ctx, *targetURL, httpMethod, baselineBody, fc, headers)
	if err != nil {
		log.Fatalf("[ERROR] BASELINE 측정 실패: %v", err)
	}
	fmt.Printf("[OK] BASELINE 측정 완료: %d 바이트\n", baselineLength)

	// 10. Scan
	startTime := time.Now()
	fmt.Println("[*] 스캔을 시작합니다... (중단하려면 Ctrl+C)")
	target := engine.Target{
		URL:          *targetURL,
		Param:        *targetParam,
		Method:       httpMethod,
		BodyTemplate: *bodyData,
		ContentType:  "application/json",
		Headers:      headers,
	}
	results := engine.RunFuzzer(ctx, target, payloads, *numWorkers, fc)

	// 11. Analyze
	fmt.Println("[*] 응답 결과 분석 중...")
	var vulns []engine.Vulnerability
	errorCount := 0
	for _, res := range results {
		if res.IsError() {
			errorCount++
			continue
		}
		if vuln := engine.AnalyzeResult(res, baselineLength, *threshold); vuln != nil {
			vulns = append(vulns, *vuln)
		}
	}

	if errorCount > 0 {
		fmt.Printf("[!] 요청 %d건이 실패했습니다 (타임아웃/연결오류/리다이렉트 차단 등). 결과가 누락됐을 수 있습니다.\n", errorCount)
	}
	if ctx.Err() != nil {
		fmt.Println("[!] 스캔이 사용자 요청으로 중단되었습니다. 부분 결과만 표시됩니다.")
	}

	// 12. Report
	fmt.Printf("\n[!] %d 개의 취약점(에러 시그니처)이 발견되었습니다!\n", len(vulns))
	if len(vulns) > 0 {
		if err := report.GenerateJSONReport(vulns, safeOutFile); err != nil {
			log.Fatalf("[ERROR] 리포트 생성 실패: %v", err)
		}
		fmt.Printf("[OK] 상세 스캔 리포트가 저장되었습니다: %s\n", safeOutFile)
	}
	fmt.Printf("[*] 총 소요 시간: %.2f 초\n", time.Since(startTime).Seconds())
}
