package engine

import (
	"strings"
	"time"
)

// DefaultLengthThreshold는 Boolean-based 탐지 시 정상 대비 허용 길이 편차 비율입니다.
const DefaultLengthThreshold = 0.3

type Vulnerability struct {
	Type        string
	Payload     string
	InjectedURL string
	Evidence    string
}

// errorSignatures는 다양한 DBMS의 에러 노출 시그니처입니다(소문자).
var errorSignatures = []string{
	"sql syntax",
	"syntax error",
	"mysql_fetch_array()",
	"you have an error in your sql",
	"ora-01756",
	"ora-00933",
	"postgresql query failed",
	"pg_query()",
	"sqlite3::",
	"unclosed quotation mark",
	"quoted string not properly terminated",
}

// AnalyzeResult는 단일 응답을 분석해 취약점 의심 여부를 반환합니다.
// threshold는 Boolean-based 길이 편차 비율이며, 0 이하이면 기본값을 사용합니다.
func AnalyzeResult(res FuzzResult, baselineLength int, threshold float64) *Vulnerability {
	// 1. Time-based 탐지: 타임아웃 오류가 나거나 실제 응답 속도가 4초 이상인 경우 탐지
	isTimeoutErr := res.IsError() && (strings.Contains(strings.ToLower(res.Err), "timeout") || strings.Contains(strings.ToLower(res.Err), "deadline exceeded"))
	if res.ResponseTime >= 4*time.Second || isTimeoutErr {
		evidence := "요청 지연 또는 타임아웃 발생 (소요 시간: " + res.ResponseTime.String()
		if res.Err != "" {
			evidence += ", 에러: " + res.Err
		}
		evidence += ")"
		return &Vulnerability{
			Type:        "Time-based (Sleep Delay)",
			Payload:     res.Payload,
			InjectedURL: res.InjectedURL,
			Evidence:    evidence,
		}
	}

	// 2. 일반적인 요청 실패는 취약점으로 간주하지 않음
	if res.IsError() {
		return nil
	}

	if threshold <= 0 {
		threshold = DefaultLengthThreshold
	}

	// 3. DB 에러 시그니처가 가장 신뢰도 높은 근거이므로 검사
	lowerBody := strings.ToLower(res.Body)
	for _, sig := range errorSignatures {
		if strings.Contains(lowerBody, sig) {
			return &Vulnerability{
				Type:        "Error-based (DB Leak)",
				Payload:     res.Payload,
				InjectedURL: res.InjectedURL,
				Evidence:    "응답 본문에 DB 에러 시그니처가 포함되어 있습니다: " + sig,
			}
		}
	}

	// 4. Status 500 에러 검사
	if res.StatusCode == 500 {
		return &Vulnerability{
			Type:        "Error-based (Status 500)",
			Payload:     res.Payload,
			InjectedURL: res.InjectedURL,
			Evidence:    "서버가 500 Internal Server Error를 반환했습니다.",
		}
	}

	// 5. Boolean-based 길이 검사 (정상 응답 상태코드 2xx 범위에서만 검사하여 오탐 최소화)
	if baselineLength > 0 && res.StatusCode >= 200 && res.StatusCode < 300 {
		diff := res.BodyLength - baselineLength
		if diff < 0 {
			diff = -diff
		}

		if float64(diff) > float64(baselineLength)*threshold {
			return &Vulnerability{
				Type:        "Boolean-based (Length Anomaly)",
				Payload:     res.Payload,
				InjectedURL: res.InjectedURL,
				Evidence:    "정상 응답 대비 데이터 길이 변화가 큽니다. (데이터 유출 또는 로직 우회 의심)",
			}
		}
	}

	return nil
}
