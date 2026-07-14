package engine

import (
	"strings"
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
	// 요청 자체가 실패한 결과는 취약점으로 판단하지 않습니다.
	if res.IsError() {
		return nil
	}

	if threshold <= 0 {
		threshold = DefaultLengthThreshold
	}

	// DB 에러 시그니처가 가장 신뢰도 높은 근거이므로 먼저 검사합니다.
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

	if res.StatusCode == 500 {
		return &Vulnerability{
			Type:        "Error-based (Status 500)",
			Payload:     res.Payload,
			InjectedURL: res.InjectedURL,
			Evidence:    "서버가 500 Internal Server Error를 반환했습니다.",
		}
	}

	if baselineLength > 0 {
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
