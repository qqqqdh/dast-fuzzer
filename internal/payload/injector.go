package payload

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// FuzzKeyword는 POST/PUT 바디에서 페이로드로 치환될 자리표시자입니다.
const FuzzKeyword = "FUZZ"

// LoadPayloads는 지정한 경로에서 페이로드 텍스트를 한 줄씩 읽어옵니다.
// 주석(#, //로 시작) 또는 공백 줄은 스킵합니다.
// 경로 트래버설(상위 디렉토리 탈출) 시도를 검증하여 차단합니다.
func LoadPayloads(filepathStr string) ([]string, error) {
	cleanPath := filepath.Clean(filepathStr)
	if cleanPath == ".." || strings.HasPrefix(cleanPath, ".."+string(filepath.Separator)) {
		return nil, fmt.Errorf("경로 트래버설 감지: %q (상위 디렉토리 접근 제한)", filepathStr)
	}

	file, err := os.Open(cleanPath)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	var payloads []string
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		text := scanner.Text()
		trimmed := strings.TrimSpace(text)
		// 주석 라인 및 공백 라인 필터링
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "//") {
			continue
		}
		payloads = append(payloads, text)
	}

	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return payloads, nil
}

func InjectQueryParam(targetURL string, paramName string, payload string) (string, error) {
	u, err := url.Parse(targetURL)
	if err != nil {
		return "", err
	}

	q := u.Query()

	if originalValue := q.Get(paramName); originalValue != "" {
		q.Set(paramName, originalValue+payload)
	} else {
		q.Set(paramName, payload)
	}

	u.RawQuery = q.Encode()

	return u.String(), nil
}

// EscapeJSONString은 문자열을 JSON 데이터 내부에 삽입할 수 있도록 이스케이프 처리합니다.
func EscapeJSONString(s string) string {
	b, err := json.Marshal(s)
	if err != nil {
		return s
	}
	// json.Marshal이 문자열의 양 끝에 붙인 큰따옴표(")를 제거하여 리턴
	return string(b[1 : len(b)-1])
}

// InjectBody는 바디 템플릿의 FUZZ 키워드를 페이로드로 치환합니다.
// 템플릿에 FUZZ가 없으면 원본 바디를 그대로 반환합니다.
// 바디 템플릿이 JSON 구조(예: { ... } 또는 [ ... ])일 경우 페이로드를 자동으로 JSON-safe하게 이스케이프 처리합니다.
func InjectBody(bodyTemplate, payload string) string {
	trimmedTemplate := strings.TrimSpace(bodyTemplate)
	isJSON := (strings.HasPrefix(trimmedTemplate, "{") && strings.HasSuffix(trimmedTemplate, "}")) ||
		(strings.HasPrefix(trimmedTemplate, "[") && strings.HasSuffix(trimmedTemplate, "]"))

	if isJSON {
		return strings.ReplaceAll(bodyTemplate, FuzzKeyword, EscapeJSONString(payload))
	}
	return strings.ReplaceAll(bodyTemplate, FuzzKeyword, payload)
}

// HasFuzzKeyword는 바디 템플릿에 FUZZ 키워드가 있는지 확인합니다.
func HasFuzzKeyword(bodyTemplate string) bool {
	return strings.Contains(bodyTemplate, FuzzKeyword)
}
