package client

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"time"

	"golang.org/x/time/rate"
)

// ErrRedirectBlocked는 리다이렉트가 차단됐을 때 반환되는 오류입니다.
var ErrRedirectBlocked = errors.New("redirect blocked: fuzzer does not follow redirects")

type FuzzClient struct {
	client  *http.Client
	limiter *rate.Limiter
}

// NewFuzzClient는 TPS 제한과 보안 설정이 적용된 HTTP 클라이언트를 생성합니다.
// insecureSkipVerify: true면 TLS 인증서 검증을 건너뜁니다 (자체 서명 인증서 테스트용).
func NewFuzzClient(tps int, timeout time.Duration, insecureSkipVerify bool) *FuzzClient {
	transport := &http.Transport{
		MaxIdleConns:        1000,
		MaxIdleConnsPerHost: 500,
		IdleConnTimeout:     30 * time.Second,
		DisableKeepAlives:   false,
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: insecureSkipVerify}, //nolint:gosec
	}

	client := &http.Client{
		Transport: transport,
		Timeout:   timeout,
		// 리다이렉트를 차단: 퍼저가 의도치 않은 엔드포인트에 페이로드를 보내는 것을 방지
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return ErrRedirectBlocked
		},
	}

	limiter := rate.NewLimiter(rate.Limit(tps), tps)

	return &FuzzClient{
		client:  client,
		limiter: limiter,
	}
}

func (fc *FuzzClient) DoRequest(ctx context.Context, req *http.Request) (*http.Response, error) {
	err := fc.limiter.Wait(ctx)
	if err != nil {
		return nil, err
	}

	return fc.client.Do(req.WithContext(ctx))
}
