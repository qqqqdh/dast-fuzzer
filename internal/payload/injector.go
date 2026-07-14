package payload

import (
	"bufio"
	"net/url"
	"os"
	"strings"
)

// FuzzKeyword는 POST/PUT 바디에서 페이로드로 치환될 자리표시자입니다.
const FuzzKeyword = "FUZZ"

func LoadPayloads(filepath string) ([]string, error) {
	file, err := os.Open(filepath)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	var payloads []string
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		text := scanner.Text()
		if text != "" {
			payloads = append(payloads, text)
		}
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

// InjectBody는 바디 템플릿의 FUZZ 키워드를 페이로드로 치환합니다.
// 템플릿에 FUZZ가 없으면 원본 바디를 그대로 반환합니다.
func InjectBody(bodyTemplate, payload string) string {
	return strings.ReplaceAll(bodyTemplate, FuzzKeyword, payload)
}

// HasFuzzKeyword는 바디 템플릿에 FUZZ 키워드가 있는지 확인합니다.
func HasFuzzKeyword(bodyTemplate string) bool {
	return strings.Contains(bodyTemplate, FuzzKeyword)
}
