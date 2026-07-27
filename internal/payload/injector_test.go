package payload

import (
	"os"
	"path/filepath"
	"testing"
)

func TestInjectQueryParam(t *testing.T) {
	tests := []struct {
		name    string
		url     string
		param   string
		payload string
		want    string
	}{
		{"신규 파라미터", "http://x.test/api", "id", "' OR '1'='1", "http://x.test/api?id=%27+OR+%271%27%3D%271"},
		{"기존 값에 덧붙임", "http://x.test/api?id=1", "id", "'--", "http://x.test/api?id=1%27--"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := InjectQueryParam(tt.url, tt.param, tt.payload)
			if err != nil {
				t.Fatalf("예상치 못한 에러: %v", err)
			}
			if got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestInjectQueryParamBadURL(t *testing.T) {
	if _, err := InjectQueryParam("://bad", "id", "x"); err == nil {
		t.Error("잘못된 URL에 대해 에러를 기대했지만 nil을 받음")
	}
}

func TestInjectBody(t *testing.T) {
	got := InjectBody(`{"content":"FUZZ"}`, "' OR 1=1--")
	want := `{"content":"' OR 1=1--"}`
	if got != want {
		t.Errorf("got %q, want %q", got, want)
	}

	// FUZZ가 여러 개면 모두 치환
	if got := InjectBody("FUZZ-FUZZ", "x"); got != "x-x" {
		t.Errorf("다중 치환 실패: got %q", got)
	}

	// FUZZ가 없으면 원본 유지
	if got := InjectBody("no keyword", "x"); got != "no keyword" {
		t.Errorf("원본 유지 실패: got %q", got)
	}
}

func TestInjectBodyJSONSafe(t *testing.T) {
	// JSON 템플릿에 쌍따옴표가 들어간 페이로드를 주입했을 때 이스케이프 여부 확인
	got := InjectBody(`{"data":"FUZZ"}`, `admin" --`)
	want := `{"data":"admin\" --"}`
	if got != want {
		t.Errorf("JSON-safe 이스케이프 실패: got %q, want %q", got, want)
	}

	// 일반 텍스트 템플릿일 때는 이스케이프 처리가 되지 않아야 함
	gotPlain := InjectBody(`data=FUZZ`, `admin" --`)
	wantPlain := `data=admin" --`
	if gotPlain != wantPlain {
		t.Errorf("일반 템플릿에서 이스케이프 방지 실패: got %q, want %q", gotPlain, wantPlain)
	}
}

func TestHasFuzzKeyword(t *testing.T) {
	if !HasFuzzKeyword(`{"a":"FUZZ"}`) {
		t.Error("FUZZ가 있는데 false 반환")
	}
	if HasFuzzKeyword(`{"a":"b"}`) {
		t.Error("FUZZ가 없는데 true 반환")
	}
}

func TestLoadPayloadsWithComments(t *testing.T) {
	// 임시 주석 포함 페이로드 파일 생성
	dir := t.TempDir()
	tmpFile := filepath.Join(dir, "test_sqli.txt")
	content := `# SQL Injection payloads
' OR 1=1--
   
// Another comment
" OR "a"="a
`
	if err := os.WriteFile(tmpFile, []byte(content), 0644); err != nil {
		t.Fatalf("임시 파일 작성 실패: %v", err)
	}

	payloads, err := LoadPayloads(tmpFile)
	if err != nil {
		t.Fatalf("LoadPayloads 실패: %v", err)
	}

	expected := []string{
		"' OR 1=1--",
		"\" OR \"a\"=\"a",
	}

	if len(payloads) != len(expected) {
		t.Fatalf("로드된 페이로드 개수 다름: got %d, want %d", len(payloads), len(expected))
	}

	for i, v := range expected {
		if payloads[i] != v {
			t.Errorf("페이로드 불일치 [%d]: got %q, want %q", i, payloads[i], v)
		}
	}
}

func TestLoadPayloadsPathTraversal(t *testing.T) {
	badPaths := []string{
		"../secret.txt",
		"../../etc/passwd",
		"payloads/../../etc/passwd",
	}

	for _, path := range badPaths {
		_, err := LoadPayloads(path)
		if err == nil {
			t.Errorf("Path Traversal 경로 %q에 대해 에러가 발생하지 않음", path)
		}
	}
}
