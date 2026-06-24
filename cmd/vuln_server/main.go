// cmd/vuln_server/main.go
// ⚠️ 경고: 이 서버는 SQLi 취약점 실습 전용입니다. 절대 외부 네트워크에 노출하지 마세요.
package main

import (
	"fmt"
	"io"
	"log"
	"net/http"
	"path/filepath"
	"runtime"
	"strings"
)

const maxBodyBytes = 1 << 20 // 1 MB — 대용량 요청으로 인한 메모리 고갈 방지

func main() {
	// index.html 절대 경로 계산 (실행 위치에 무관하게 동작)
	_, filename, _, _ := runtime.Caller(0)
	htmlPath := filepath.Join(filepath.Dir(filename), "index.html")

	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		http.ServeFile(w, r, htmlPath)
	})

	http.HandleFunc("/api/v1/user", getUserHandler)
	http.HandleFunc("/api/v1/board", postBoardHandler)

	fmt.Println("==================================================")
	fmt.Println("⚠️  [경고] 취약점 실습용 샌드박스 서버 가동")
	fmt.Println("⚠️  [경고] 절대 외부 네트워크에 노출하지 마세요!")
	fmt.Println("👉  웹 UI 접속: http://localhost:8081")
	fmt.Println("==================================================")

	// ListenAndServe 에러를 명시적으로 처리
	if err := http.ListenAndServe(":8081", nil); err != nil {
		log.Fatalf("❌ 서버 시작 실패: %v", err)
	}
}

// [타겟 1] GET 요청 핸들러 (Error-based & Boolean-based SQLi 취약점)
func getUserHandler(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")

	// 취약점 A: Error-based (싱글쿼터가 들어가면 에러 반환)
	if strings.Contains(id, "'") && !strings.Contains(strings.ToUpper(id), "OR") {
		w.WriteHeader(http.StatusInternalServerError)
		w.Write([]byte("Database error: syntax error near 'WHERE id='"))
		return
	}

	// 취약점 B: Boolean-based (참 조건이 성립하면 전체 유저 정보 유출로 인해 길이가 확 길어짐)
	if strings.Contains(strings.ReplaceAll(id, " ", ""), "1=1") || strings.Contains(strings.ToUpper(id), "OR") {
		w.WriteHeader(http.StatusOK)
		// 실습용 더미 데이터 (실제 자격증명 아님)
		w.Write([]byte(`[{"id":1,"name":"admin","pw":"REDACTED"},{"id":2,"name":"user1","pw":"REDACTED"},{"id":3,"name":"user2","pw":"REDACTED"},{"id":4,"name":"user3","pw":"REDACTED"}]`))
		return
	}

	// 정상 응답 (Baseline 기준 길이)
	w.WriteHeader(http.StatusOK)
	w.Write([]byte(`[{"id":1,"name":"admin"}]`))
}

// [타겟 2] POST 요청 핸들러 (JSON Body SQLi 취약점)
func postBoardHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}

	// 바디 크기 제한: 1MB 초과 시 거부
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	defer r.Body.Close()

	bodyBytes, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "Request body too large", http.StatusRequestEntityTooLarge)
		return
	}
	bodyStr := string(bodyBytes)

	// 취약점 C: JSON 바디에 페이로드가 주입되면 오라클 DB 에러 노출
	if strings.Contains(bodyStr, "'") || strings.Contains(bodyStr, "OR") {
		w.WriteHeader(http.StatusInternalServerError)
		w.Write([]byte("ORA-01756: quoted string not properly terminated"))
		return
	}

	w.WriteHeader(http.StatusOK)
	w.Write([]byte(`{"status":"success","message":"정상적으로 등록되었습니다."}`))
}
