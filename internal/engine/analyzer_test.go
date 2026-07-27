package engine

import (
	"testing"
	"time"
)

func TestAnalyzeResult(t *testing.T) {
	baseline := 100

	tests := []struct {
		name     string
		res      FuzzResult
		wantVuln bool
		wantType string
	}{
		{
			name:     "DB 에러 시그니처",
			res:      FuzzResult{StatusCode: 200, Body: "You have an error in your SQL syntax", BodyLength: 36},
			wantVuln: true,
			wantType: "Error-based (DB Leak)",
		},
		{
			name:     "ORA 에러",
			res:      FuzzResult{StatusCode: 500, Body: "ORA-01756: quoted string not properly terminated", BodyLength: 48},
			wantVuln: true,
			wantType: "Error-based (DB Leak)",
		},
		{
			name:     "500 상태코드",
			res:      FuzzResult{StatusCode: 500, Body: "internal error", BodyLength: 14},
			wantVuln: true,
			wantType: "Error-based (Status 500)",
		},
		{
			name:     "길이 이상",
			res:      FuzzResult{StatusCode: 200, Body: "big", BodyLength: 500},
			wantVuln: true,
			wantType: "Boolean-based (Length Anomaly)",
		},
		{
			name:     "정상 응답",
			res:      FuzzResult{StatusCode: 200, Body: "ok", BodyLength: 105},
			wantVuln: false,
		},
		{
			name:     "요청 실패는 취약점 아님",
			res:      FuzzResult{Err: "connection refused"},
			wantVuln: false,
		},
		{
			name:     "타임아웃 에러 시 Time-based SQLi 탐지",
			res:      FuzzResult{Err: "context deadline exceeded"},
			wantVuln: true,
			wantType: "Time-based (Sleep Delay)",
		},
		{
			name:     "4초 이상 시간 지연 시 Time-based SQLi 탐지",
			res:      FuzzResult{StatusCode: 200, ResponseTime: 4 * time.Second},
			wantVuln: true,
			wantType: "Time-based (Sleep Delay)",
		},
		{
			name:     "404 에러로 길이 이상 발생 시 Boolean-based 탐지하지 않음",
			res:      FuzzResult{StatusCode: 404, Body: "not found", BodyLength: 500},
			wantVuln: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := AnalyzeResult(tt.res, baseline, DefaultLengthThreshold)
			if tt.wantVuln {
				if got == nil {
					t.Fatal("취약점을 기대했지만 nil을 받음")
				}
				if got.Type != tt.wantType {
					t.Errorf("타입 불일치: got %q, want %q", got.Type, tt.wantType)
				}
			} else if got != nil {
				t.Errorf("취약점이 없어야 하는데 발견됨: %+v", got)
			}
		})
	}
}

func TestAnalyzeResultZeroThreshold(t *testing.T) {
	// threshold 0 이하면 기본값(0.3) 사용
	res := FuzzResult{StatusCode: 200, Body: "x", BodyLength: 140}
	if got := AnalyzeResult(res, 100, 0); got == nil {
		t.Error("기본 임계값으로 길이 이상을 탐지하지 못함")
	}
}
