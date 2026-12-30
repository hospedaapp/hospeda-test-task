package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestTaskSuiteEndToEndWithMockGateway(t *testing.T) {
	var appSrv *httptest.Server
	secret := "super-secret-hmac"
	token := "tsk_test_token_123456"
	seenNames := map[string]bool{}
	var mu sync.Mutex

	mockGW := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			http.Error(w, `{"error":"invalid token"}`, http.StatusUnauthorized)
			return
		}
		if r.URL.Query().Get("buffer") == "1" {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "mode": "buffer"})
			return
		}
		var body struct {
			Name         string          `json:"name"`
			URL          string          `json:"url"`
			DelaySeconds int             `json:"delaySeconds"`
			Payload      json.RawMessage `json:"payload"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		dup := seenNames[body.Name]
		seenNames[body.Name] = true
		mu.Unlock()
		if dup {
			http.Error(w, `{"error":"duplicate task name"}`, http.StatusConflict)
			return
		}
		if body.DelaySeconds == 0 && body.URL != "" {
			go func(target string, payload []byte, name string) {
				mac := hmac.New(sha256.New, []byte(secret))
				mac.Write(payload)
				req, _ := http.NewRequest(http.MethodPost, target, strings.NewReader(string(payload)))
				req.Header.Set("X-Task-Name", name)
				req.Header.Set("X-Task-QueueName", "queue-test")
				req.Header.Set("X-Task-RetryCount", "0")
				req.Header.Set("X-Task-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
				_, _ = http.DefaultClient.Do(req)
			}(body.URL, body.Payload, body.Name)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "task": map[string]any{"name": body.Name}})
	}))
	defer mockGW.Close()

	mockPublic := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"error":"blocked external"}`, http.StatusForbidden)
	}))
	defer mockPublic.Close()

	app := &App{
		internalURL:    mockGW.URL,
		queueID:        "queue-123",
		webhookToken:   token,
		hmacSecret:     secret,
		publicPanelURL: mockPublic.URL,
		httpClient:     http.DefaultClient,
		waiters:        make(map[string]chan ReceivedWebhook),
	}
	appSrv = httptest.NewServer(app.routes())
	defer appSrv.Close()
	app.selfPublicURL = appSrv.URL

	resp, err := http.Get(appSrv.URL + "/test?format=json")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 PASS on /test?format=json, got %d", resp.StatusCode)
	}
	var report TestReport
	if err := json.NewDecoder(resp.Body).Decode(&report); err != nil {
		t.Fatal(err)
	}
	if report.Status != "PASS" || report.Failed != 0 || report.Passed < 6 {
		t.Fatalf("expected all 6 tests to pass, got %+v", report)
	}
}

func TestAccessKeyProtection(t *testing.T) {
	app := &App{testAccessKey: "chave-secreta-123"}
	h := app.routes()

	reqDenied := httptest.NewRequest(http.MethodGet, "/test?format=json", nil)
	recDenied := httptest.NewRecorder()
	h.ServeHTTP(recDenied, reqDenied)
	if recDenied.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when key is missing, got %d", recDenied.Code)
	}

	reqWrong := httptest.NewRequest(http.MethodGet, "/test?key=errada", nil)
	recWrong := httptest.NewRecorder()
	h.ServeHTTP(recWrong, reqWrong)
	if recWrong.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when key is wrong, got %d", recWrong.Code)
	}

	reqHeader := httptest.NewRequest(http.MethodGet, "/test?format=json", nil)
	reqHeader.Header.Set("X-Test-Key", "chave-secreta-123")
	recHeader := httptest.NewRecorder()
	h.ServeHTTP(recHeader, reqHeader)
	if recHeader.Code == http.StatusUnauthorized {
		t.Fatalf("expected request with valid X-Test-Key not to return 401")
	}
}
