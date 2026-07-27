package engine

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"dast-fuzzer/internal/client"
	"dast-fuzzer/internal/payload"
)

// maxResponseBody는 타겟 응답을 읽을 때의 상한(8MB)입니다.
// 악의적/비정상적으로 큰 응답으로 인한 메모리 고갈을 방지합니다.
const maxResponseBody = 8 << 20

// Target은 스캔 대상과 요청 방식을 기술합니다.
type Target struct {
	URL          string            // 타겟 URL
	Param        string            // GET 쿼리 파라미터 이름
	Method       string            // HTTP 메서드 (GET, POST, ...)
	BodyTemplate string            // POST/PUT 바디 템플릿 (FUZZ 키워드 치환)
	ContentType  string            // 바디 전송 시 Content-Type
	Headers      map[string]string // 커스텀 헤더
}

type FuzzJob struct {
	Method  string
	URL     string
	Body    string
	Headers map[string]string
	Payload string
}

type FuzzResult struct {
	Payload      string
	InjectedURL  string
	StatusCode   int
	BodyLength   int
	Body         string
	Err          string        // 요청 실패 시 에러 메시지 (성공 시 빈 문자열)
	ResponseTime time.Duration // 요청 시작부터 완료까지 소요된 시간
}

// IsError는 결과가 요청 실패인지 여부를 반환합니다.
func (r FuzzResult) IsError() bool { return r.Err != "" }

func worker(ctx context.Context, fc *client.FuzzClient, jobs <-chan FuzzJob, results chan<- FuzzResult, wg *sync.WaitGroup) {
	defer wg.Done()

	for job := range jobs {
		var bodyReader io.Reader
		if job.Body != "" {
			bodyReader = strings.NewReader(job.Body)
		}

		req, err := http.NewRequestWithContext(ctx, job.Method, job.URL, bodyReader)
		if err != nil {
			results <- FuzzResult{Payload: job.Payload, InjectedURL: job.URL, Err: "요청 생성 실패: " + err.Error()}
			continue
		}

		for k, v := range job.Headers {
			req.Header.Set(k, v)
		}

		reqStartTime := time.Now()
		resp, err := fc.DoRequest(ctx, req)
		if err != nil {
			// 리다이렉트 차단·타임아웃·연결오류 등을 삼키지 않고 결과로 남깁니다.
			results <- FuzzResult{
				Payload:      job.Payload,
				InjectedURL:  job.URL,
				Err:          err.Error(),
				ResponseTime: time.Since(reqStartTime),
			}
			continue
		}

		body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBody))
		resp.Body.Close()
		reqDuration := time.Since(reqStartTime)

		if err != nil {
			results <- FuzzResult{
				Payload:      job.Payload,
				InjectedURL:  job.URL,
				Err:          "응답 바디 읽기 실패: " + err.Error(),
				ResponseTime: reqDuration,
			}
			continue
		}

		results <- FuzzResult{
			Payload:      job.Payload,
			InjectedURL:  job.URL,
			StatusCode:   resp.StatusCode,
			BodyLength:   len(body),
			Body:         string(body),
			ResponseTime: reqDuration,
		}
	}
}

// RunFuzzer는 각 페이로드를 타겟에 주입해 병렬로 요청하고 결과를 수집합니다.
func RunFuzzer(ctx context.Context, target Target, payloads []string, numWorkers int, fc *client.FuzzClient) []FuzzResult {
	method := strings.ToUpper(target.Method)
	if method == "" {
		method = http.MethodGet
	}

	numJobs := len(payloads)
	jobs := make(chan FuzzJob, numJobs)
	results := make(chan FuzzResult, numJobs)

	var wg sync.WaitGroup
	for w := 0; w < numWorkers; w++ {
		wg.Add(1)
		go worker(ctx, fc, jobs, results, &wg)
	}

	useBody := method != http.MethodGet && target.BodyTemplate != ""

	for _, p := range payloads {
		job := FuzzJob{Method: method, Headers: target.Headers, Payload: p}

		if useBody {
			job.URL = target.URL
			job.Body = payload.InjectBody(target.BodyTemplate, p)
			job.Headers = withContentType(target.Headers, target.ContentType)
		} else {
			injectedURL, err := payload.InjectQueryParam(target.URL, target.Param, p)
			if err != nil {
				job.URL = target.URL
			} else {
				job.URL = injectedURL
			}
		}

		jobs <- job
	}
	close(jobs)

	go func() {
		wg.Wait()
		close(results)
	}()

	var finalResults []FuzzResult
	for res := range results {
		finalResults = append(finalResults, res)
	}

	return finalResults
}

// withContentType은 헤더 맵을 복사하고 Content-Type이 없으면 채워 넣습니다.
func withContentType(headers map[string]string, contentType string) map[string]string {
	out := make(map[string]string, len(headers)+1)
	for k, v := range headers {
		out[k] = v
	}
	if contentType != "" {
		if _, ok := out["Content-Type"]; !ok {
			out["Content-Type"] = contentType
		}
	}
	return out
}
