package payload

import "testing"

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

func TestHasFuzzKeyword(t *testing.T) {
	if !HasFuzzKeyword(`{"a":"FUZZ"}`) {
		t.Error("FUZZ가 있는데 false 반환")
	}
	if HasFuzzKeyword(`{"a":"b"}`) {
		t.Error("FUZZ가 없는데 true 반환")
	}
}
