package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"time"

	"dast-fuzzer/internal/client"
	"dast-fuzzer/internal/engine"
	"dast-fuzzer/internal/payload"
)

func main() {
	payloads, err := payload.LoadPayloads("payloads/sqli.txt")
	if err != nil {
		log.Fatalf("페이로드 로드 실패: %v", err)
	}

	// [테스트용] 가짜 타겟 서버 (특정 페이로드에 취약하게 만듦)
	targetServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")

		// 취약점 시뮬레이션: 정상값(123)이 아니면서 길이가 길면 서버 에러 발생
		if id != "123" && len(id) > 3 {
			w.WriteHeader(http.StatusInternalServerError)
			w.Write([]byte("Database syntax error near 'OR'"))
			return
		}

		// 정상 응답
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("Normal User Data (Length Baseline)"))
	}))
	defer targetServer.Close()

	fc := client.NewFuzzClient(30, 5*time.Second, false, true, "")

	fmt.Printf("🚀 공격 대상: %s\n", targetServer.URL)
	fmt.Println("공격 시작...")

	target := engine.Target{URL: targetServer.URL, Param: "id", Method: "GET"}
	results := engine.RunFuzzer(context.Background(), target, payloads, 10, fc)

	fmt.Println("\n🔍 응답 결과 분석 중...")

	// 정상 응답 길이("Normal User Data (Length Baseline)")를 baseline으로 사용
	baselineLength := len("Normal User Data (Length Baseline)")
	var vulns []engine.Vulnerability

	for _, res := range results {
		if res.IsError() {
			fmt.Printf("⚠️  요청 실패: %s\n", res.Err)
			continue
		}
		if vuln := engine.AnalyzeResult(res, baselineLength, engine.DefaultLengthThreshold); vuln != nil {
			vulns = append(vulns, *vuln)
		}
	}

	// 최종 취약점 리포팅
	fmt.Printf("\n🚨 %d 개의 취약점이 발견되었습니다!\n", len(vulns))
	fmt.Println("==================================================")
	for i, v := range vulns {
		fmt.Printf("[%d] %s\n", i+1, v.Type)
		fmt.Printf(" - 주입된 페이로드: %s\n", v.Payload)
		fmt.Printf(" - 탐지 증거: %s\n", v.Evidence)
		fmt.Println("--------------------------------------------------")
	}
}
