package client

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"strings"
	"time"

	"golang.org/x/time/rate"
)

// ErrRedirectBlocked는 리다이렉트가 차단됐을 때 반환되는 오류입니다.
var ErrRedirectBlocked = errors.New("redirect blocked: fuzzer does not follow redirects")

// ErrPrivateIPBlocked는 요청 대상이 루프백이나 사설 IP로 해석되어 차단되었을 때 반환되는 오류입니다.
var ErrPrivateIPBlocked = errors.New("connection blocked: target resolved to a loopback or private IP address")

type FuzzClient struct {
	client  *http.Client
	limiter *rate.Limiter
}

// isPrivateOrLoopbackIP는 제공된 IP가 루프백이나 사설망 대역인지 검사합니다.
func isPrivateOrLoopbackIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return true
	}
	// 사설 IP 대역 (RFC 1918)
	// 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
	if ip4 := ip.To4(); ip4 != nil {
		return ip4[0] == 10 ||
			(ip4[0] == 172 && ip4[1] >= 16 && ip4[1] <= 31) ||
			(ip4[0] == 192 && ip4[1] == 168)
	}
	// IPv6 사설 / 루프백 대역
	if ip6 := ip.To16(); ip6 != nil {
		// fc00::/7 (Unique Local Address)
		return (ip6[0] & 0xfe) == 0xfc
	}
	return false
}

// NewFuzzClient는 TPS 제한과 보안 설정이 적용된 HTTP 클라이언트를 생성합니다.
// allowPrivate: true면 루프백/사설망 대역 IP 접근을 강제 허용합니다.
// allowedHost: 이 호스트와 일치할 경우 allowPrivate가 false라도 접근을 허용합니다 (localhost 등 실습용).
func NewFuzzClient(tps int, timeout time.Duration, insecureSkipVerify bool, allowPrivate bool, allowedHost string) *FuzzClient {
	dialer := &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 30 * time.Second,
	}

	dialContext := func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}

		// DNS lookup
		ips, err := net.DefaultResolver.LookupIP(ctx, "ip", host)
		if err != nil {
			return nil, err
		}

		// DNS Rebinding 및 SSRF 방지 검사
		isAllowed := allowPrivate
		if !isAllowed && allowedHost != "" {
			// allow-host가 도메인 또는 IP일 수 있으므로 비교
			// 포트를 뺀 호스트명끼리 비교
			cleanedAllowedHost := strings.Split(allowedHost, ":")[0]
			if strings.EqualFold(host, cleanedAllowedHost) {
				isAllowed = true
			}
		}

		if !isAllowed {
			for _, ip := range ips {
				if isPrivateOrLoopbackIP(ip) {
					return nil, ErrPrivateIPBlocked
				}
			}
		}

		// 검증 완료된 IP 중 첫 번째 IP로 명시적 접속을 수행하여 DNS Rebinding 방지
		if len(ips) > 0 {
			resolvedAddr := net.JoinHostPort(ips[0].String(), port)
			return dialer.DialContext(ctx, network, resolvedAddr)
		}

		return dialer.DialContext(ctx, network, address)
	}

	transport := &http.Transport{
		DialContext:         dialContext,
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
