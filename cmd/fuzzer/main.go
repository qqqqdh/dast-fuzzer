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
	"path/filepath"
	"strings"
	"time"

	"dast-fuzzer/internal/client"
	"dast-fuzzer/internal/engine"
	"dast-fuzzer/internal/payload"
	"dast-fuzzer/internal/report"
)

// validateTargetURL checks that the target URL uses http/https and is not a blocked host.
// If allowedHost is non-empty, only that host is permitted.
func validateTargetURL(rawURL, allowedHost string) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("URL 파싱 실패: %w", err)
	}

	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("허용되지 않는 스킴: %q (http 또는 https만 허용)", u.Scheme)
	}

	host := u.Hostname()

	// 내부망 / 메타데이터 서버 차단
	blockedHosts := []string{"169.254.169.254", "metadata.google.internal"}
	for _, blocked := range blockedHosts {
		if host == blocked {
			return fmt.Errorf("차단된 호스트: %q", host)
		}
	}

	if allowedHost != "" && host != allowedHost {
		return fmt.Errorf("허용되지 않은 호스트: %q (허용된 호스트: %q)", host, allowedHost)
	}

	return nil
}

// sanitizeOutPath prevents path traversal in the report output path.
func sanitizeOutPath(outPath string) (string, error) {
	clean := filepath.Clean(outPath)

	if filepath.IsAbs(clean) {
		return clean, nil
	}

	if strings.HasPrefix(clean, "..") {
		return "", fmt.Errorf("경로 트래버설 감지: %q", outPath)
	}

	return clean, nil
}

func measureBaseline(ctx context.Context, targetURL string, fc *client.FuzzClient, header string) (int, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", targetURL, nil)
	if err != nil {
		return 0, err
	}

	if header != "" {
		parts := strings.SplitN(header, ":", 2)
		if len(parts) == 2 {
			req.Header.Set(strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1]))
		}
	}

	resp, err := fc.DoRequest(ctx, req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return 0, err
	}

	return len(body), nil
}

func main() {
	// 1. CLI flags
	targetURL := flag.String("url", "", "타겟 URL (필수) (예: http://example.com/api)")
	targetParam := flag.String("param", "id", "페이로드를 주입할 파라미터 이름")
	payloadFile := flag.String("payloads", "payloads/sqli.txt", "페이로드 텍스트 파일 경로")
	numWorkers := flag.Int("workers", 10, "동시 실행할 워커(고루틴) 수")
	tps := flag.Int("tps", 30, "초당 최대 요청 수 (Rate Limit)")
	outFile := flag.String("out", "scan_report.json", "결과를 저장할 JSON 파일 경로")
	headerFlag := flag.String("H", "", "커스텀 HTTP 헤더 (예: 'Authorization: Bearer <token>')")
	allowedHost := flag.String("allow-host", "", "허용할 호스트명 (예: example.com). 미지정 시 모든 호스트 허용")
	insecure := flag.Bool("insecure", false, "TLS 인증서 검증 건너뜀 (자체 서명 인증서 테스트용, 주의 필요)")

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
	if err := validateTargetURL(*targetURL, *allowedHost); err != nil {
		log.Fatalf("[ERROR] URL 검증 실패: %v", err)
	}

	// 5. Report path sanitization
	safeOutFile, err := sanitizeOutPath(*outFile)
	if err != nil {
		log.Fatalf("[ERROR] 리포트 경로 오류: %v", err)
	}

	fmt.Println("==================================================")
	fmt.Println("[*] 병렬 웹 취약점 스캐너 (DAST Lite) 가동 준비 완료")
	fmt.Println("==================================================")
	fmt.Printf("[*] 타겟 URL    : %s\n", *targetURL)
	fmt.Printf("[*] 타겟 파라미터: %s\n", *targetParam)
	fmt.Printf("[*] 워커 수     : %d\n", *numWorkers)
	fmt.Printf("[*] 초당 제한   : %d TPS\n", *tps)
	fmt.Printf("[*] 리포트 파일 : %s\n", safeOutFile)
	if *insecure {
		fmt.Println("[!] 경고: TLS 인증서 검증이 비활성화되어 있습니다.")
	}
	fmt.Println("--------------------------------------------------")

	// 6. Load payloads
	payloads, err := payload.LoadPayloads(*payloadFile)
	if err != nil {
		log.Fatalf("[ERROR] 페이로드 로드 실패 (%s): %v", *payloadFile, err)
	}
	fmt.Printf("[OK] 총 %d개의 페이로드 장전 완료.\n\n", len(payloads))

	// 7. Init engine and measure baseline
	fc := client.NewFuzzClient(*tps, 5*time.Second, *insecure)
	ctx := context.Background()

	fmt.Println("[*] 타겟 서버 BASELINE(정상 응답 길이) 측정 중...")
	baselineLength, err := measureBaseline(ctx, *targetURL, fc, *headerFlag)
	if err != nil {
		log.Fatalf("[ERROR] BASELINE 측정 실패: %v", err)
	}
	fmt.Printf("[OK] BASELINE 측정 완료: %d 바이트\n", baselineLength)

	startTime := time.Now()
	fmt.Println("[*] 스캔을 시작합니다...")
	results := engine.RunFuzzer(ctx, *targetURL, *targetParam, payloads, *numWorkers, fc, *headerFlag)

	// 8. Analyze
	fmt.Println("[*] 응답 결과 분석 중...")
	var vulns []engine.Vulnerability
	for _, res := range results {
		if vuln := engine.AnalyzeResult(res, baselineLength); vuln != nil {
			vulns = append(vulns, *vuln)
		}
	}

	// 9. Report
	fmt.Printf("\n[!] %d 개의 취약점(에러 시그니처)이 발견되었습니다!\n", len(vulns))
	if len(vulns) > 0 {
		err = report.GenerateJSONReport(vulns, safeOutFile)
		if err != nil {
			log.Fatalf("[ERROR] 리포트 생성 실패: %v\n", err)
		}
		fmt.Printf("[OK] 상세 스캔 리포트가 저장되었습니다: %s\n", safeOutFile)
	}
	fmt.Printf("[*] 총 소요 시간: %.2f 초\n", time.Since(startTime).Seconds())
}
