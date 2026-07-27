package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestValidateTargetURL(t *testing.T) {
	tests := []struct {
		url          string
		allowedHost  string
		allowPrivate bool
		expectErr    bool
	}{
		{"http://example.com/api", "", false, false},
		{"https://secure.example.com", "", false, false},
		{"ftp://example.com", "", false, true}, // 스킴 에러
		{"http://127.0.0.1", "", false, true},  // 루프백 차단
		{"http://127.0.0.1", "", true, false},  // allowPrivate=true 시 허용
		{"http://localhost:8081", "localhost", false, false}, // allowedHost 매칭 시 허용
		{"http://localhost:8081", "", false, true},            // allowedHost 미매칭 시 차단
		{"http://169.254.169.254", "", false, true},
		{"http://metadata.google.internal", "", false, true},
	}

	for _, tt := range tests {
		err := validateTargetURL(tt.url, tt.allowedHost, tt.allowPrivate)
		if (err != nil) != tt.expectErr {
			t.Errorf("validateTargetURL(%q, %q, %v) err = %v; expectErr = %v",
				tt.url, tt.allowedHost, tt.allowPrivate, err, tt.expectErr)
		}
	}
}

func TestSanitizeOutPath(t *testing.T) {
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatalf("os.Getwd() 실패: %v", err)
	}

	tests := []struct {
		path      string
		expectErr bool
	}{
		{"scan_report.json", false},
		{"output/report.json", false},
		{"../attack.json", true},
		{"../../etc/passwd", true},
	}

	// 윈도우 환경 등 절대 경로 추가 테스트
	absOutside := filepath.Join(filepath.Dir(cwd), "outside.json")
	tests = append(tests, struct {
		path      string
		expectErr bool
	}{absOutside, true})

	for _, tt := range tests {
		_, err := sanitizeOutPath(tt.path)
		if (err != nil) != tt.expectErr {
			t.Errorf("sanitizeOutPath(%q) err = %v; expectErr = %v", tt.path, err, tt.expectErr)
		}
	}
}
