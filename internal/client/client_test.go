package client

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestIsPrivateOrLoopbackIP(t *testing.T) {
	tests := []struct {
		ip       string
		expected bool
	}{
		{"127.0.0.1", true},
		{"::1", true},
		{"10.0.0.1", true},
		{"172.16.0.2", true},
		{"172.31.255.255", true},
		{"172.32.0.1", false},
		{"192.168.1.100", true},
		{"8.8.8.8", false},
		{"203.247.1.1", false},
		// IPv6 Unique Local Address
		{"fc00::1", true},
		{"fd00:db8::1", true},
		{"fe80::1", true}, // LinkLocal
	}

	for _, tt := range tests {
		ip := net.ParseIP(tt.ip)
		if ip == nil {
			t.Fatalf("IP 파싱 실패: %s", tt.ip)
		}
		actual := isPrivateOrLoopbackIP(ip)
		if actual != tt.expected {
			t.Errorf("isPrivateOrLoopbackIP(%s) = %v; want %v", tt.ip, actual, tt.expected)
		}
	}
}

func TestNewFuzzClientSSRFBlock(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("OK"))
	}))
	defer ts.Close()

	// 1. allowPrivate=false 인 경우 (기본) -> 로컬 서버이므로 차단되어야 함
	fcBlock := NewFuzzClient(30, 2*time.Second, false, false, "")
	req, _ := http.NewRequestWithContext(context.Background(), "GET", ts.URL, nil)
	_, err := fcBlock.DoRequest(context.Background(), req)
	if err == nil {
		t.Error("allowPrivate=false 일 때 루프백 서버 요청이 허용되었습니다 (차단되었어야 함)")
	}

	// 2. allowPrivate=true 인 경우 -> 통과되어야 함
	fcAllow := NewFuzzClient(30, 2*time.Second, false, true, "")
	req2, _ := http.NewRequestWithContext(context.Background(), "GET", ts.URL, nil)
	resp, err := fcAllow.DoRequest(context.Background(), req2)
	if err != nil {
		t.Errorf("allowPrivate=true 일 때 요청이 차단되었습니다: %v", err)
	} else {
		resp.Body.Close()
	}

	// 3. allowPrivate=false 이지만 allowedHost에 로컬 서버 호스트가 등록된 경우 -> 통과되어야 함
	u, _, _ := net.SplitHostPort(ts.Listener.Addr().String())
	fcHostAllow := NewFuzzClient(30, 2*time.Second, false, false, u)
	req3, _ := http.NewRequestWithContext(context.Background(), "GET", ts.URL, nil)
	resp2, err := fcHostAllow.DoRequest(context.Background(), req3)
	if err != nil {
		t.Errorf("allowedHost 매치에도 불구하고 요청이 차단되었습니다: %v", err)
	} else {
		resp2.Body.Close()
	}
}
