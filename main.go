package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

type TestResult struct {
	Name       string         `json:"name"`
	Status     string         `json:"status"` // PASS, FAIL, SKIP
	DurationMs int64          `json:"durationMs"`
	Summary    string         `json:"summary"`
	Created    map[string]any `json:"created,omitempty"`
	Error      string         `json:"error,omitempty"`
	Hint       string         `json:"hint,omitempty"`
}

type TestReport struct {
	Service    string         `json:"service"`
	RunID      string         `json:"runId"`
	Status     string         `json:"status"` // PASS or FAIL
	Hostname   string         `json:"hostname"`
	ExecutedAt string         `json:"executedAt"`
	DurationMs int64          `json:"durationMs"`
	Passed     int            `json:"passed"`
	Failed     int            `json:"failed"`
	Skipped    int            `json:"skipped"`
	Config     map[string]any `json:"config"`
	Created    map[string]any `json:"created"`
	Tests      []TestResult   `json:"tests"`
}

type ReceivedWebhook struct {
	ReceivedAt     time.Time         `json:"receivedAt"`
	Method         string            `json:"method"`
	TaskName       string            `json:"taskName"`
	QueueName      string            `json:"queueName"`
	RetryCount     string            `json:"retryCount"`
	ExecutionCount string            `json:"executionCount"`
	Signature      string            `json:"signature,omitempty"`
	SignatureValid *bool             `json:"signatureValid,omitempty"`
	Headers        map[string]string `json:"headers"`
	Body           string            `json:"body"`
}

type App struct {
	internalURL    string
	queueID        string
	webhookToken   string
	selfPublicURL  string
	hmacSecret     string
	publicPanelURL string
	testAccessKey  string
	httpClient     *http.Client

	mu       sync.Mutex
	received []ReceivedWebhook
	waiters  map[string]chan ReceivedWebhook
}

func newAppFromEnv() *App {
	internalURL := strings.TrimRight(envOr("TASK_INTERNAL_URL", "http://task-http:4223"), "/")
	publicPanel := strings.TrimRight(envOr("PUBLIC_PANEL_URL", "https://host.hospeda.app"), "/")
	return &App{
		internalURL:    internalURL,
		queueID:        strings.TrimSpace(os.Getenv("TASK_QUEUE_ID")),
		webhookToken:   strings.TrimSpace(os.Getenv("TASK_WEBHOOK_TOKEN")),
		selfPublicURL:  strings.TrimRight(strings.TrimSpace(os.Getenv("SELF_PUBLIC_URL")), "/"),
		hmacSecret:     strings.TrimSpace(os.Getenv("TASK_HMAC_SECRET")),
		publicPanelURL: publicPanel,
		testAccessKey:  strings.TrimSpace(os.Getenv("TEST_ACCESS_KEY")),
		httpClient: &http.Client{
			Timeout: 12 * time.Second,
		},
		waiters: make(map[string]chan ReceivedWebhook),
	}
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func maskSecret(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "(não configurado)"
	}
	if len(s) <= 8 {
		return "********"
	}
	return s[:4] + "…" + s[len(s)-4:]
}

func verifyHMACSHA256(secret string, body []byte, sigHeader string) bool {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	expected := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	return hmac.Equal([]byte(expected), []byte(strings.TrimSpace(sigHeader)))
}

func (a *App) registerWaiter(marker string) chan ReceivedWebhook {
	ch := make(chan ReceivedWebhook, 1)
	a.mu.Lock()
	a.waiters[marker] = ch
	a.mu.Unlock()
	return ch
}

func (a *App) unregisterWaiter(marker string) {
	a.mu.Lock()
	delete(a.waiters, marker)
	a.mu.Unlock()
}

func (a *App) handleWebhookReceiver(w http.ResponseWriter, r *http.Request) {
	rawBody, err := io.ReadAll(io.LimitReader(r.Body, 512<<10))
	if err != nil {
		http.Error(w, "failed to read body", http.StatusBadRequest)
		return
	}
	headers := map[string]string{}
	for _, k := range []string{"X-Task-Name", "X-Task-QueueName", "X-Task-RetryCount", "X-Task-ExecutionCount", "X-Task-ETA", "X-Task-Signature", "Content-Type", "User-Agent"} {
		if v := r.Header.Get(k); v != "" {
			headers[k] = v
		}
	}
	rec := ReceivedWebhook{
		ReceivedAt:     time.Now().UTC(),
		Method:         r.Method,
		TaskName:       r.Header.Get("X-Task-Name"),
		QueueName:      r.Header.Get("X-Task-QueueName"),
		RetryCount:     r.Header.Get("X-Task-RetryCount"),
		ExecutionCount: r.Header.Get("X-Task-ExecutionCount"),
		Signature:      r.Header.Get("X-Task-Signature"),
		Headers:        headers,
		Body:           string(rawBody),
	}
	if a.hmacSecret != "" {
		ok := verifyHMACSHA256(a.hmacSecret, rawBody, rec.Signature)
		rec.SignatureValid = &ok
	}

	a.mu.Lock()
	a.received = append([]ReceivedWebhook{rec}, a.received...)
	if len(a.received) > 25 {
		a.received = a.received[:25]
	}
	for marker, ch := range a.waiters {
		if strings.Contains(rec.Body, marker) || strings.Contains(rec.TaskName, marker) {
			select {
			case ch <- rec:
			default:
			}
		}
	}
	a.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":       true,
		"received": rec.ReceivedAt.Format(time.RFC3339),
		"taskName": rec.TaskName,
	})
}

func (a *App) runSuite(ctx context.Context) TestReport {
	started := time.Now()
	runID := "tsktest-" + randomHex(4)
	hostname, _ := os.Hostname()
	brt := time.FixedZone("BRT", -3*3600)

	report := TestReport{
		Service:    "Task · Filas & Agendamento HTTP (Hospeda App)",
		RunID:      runID,
		Hostname:   hostname,
		ExecutedAt: started.In(brt).Format("02/01/2006 15:04:05 BRT"),
		Config: map[string]any{
			"TASK_INTERNAL_URL":  a.internalURL,
			"TASK_QUEUE_ID":      a.queueID,
			"TASK_WEBHOOK_TOKEN": maskSecret(a.webhookToken),
			"SELF_PUBLIC_URL":    a.selfPublicURL,
			"TASK_HMAC_SECRET":   maskSecret(a.hmacSecret),
			"PUBLIC_PANEL_URL":   a.publicPanelURL,
		},
		Created: map[string]any{},
		Tests:   []TestResult{},
	}

	add := func(res TestResult) {
		switch res.Status {
		case "PASS":
			report.Passed++
		case "FAIL":
			report.Failed++
		default:
			report.Skipped++
		}
		report.Tests = append(report.Tests, res)
	}

	// 1. Configuração & Conectividade TCP no Gateway Interno (task-http:4223)
	t1 := time.Now()
	if a.queueID == "" || a.webhookToken == "" {
		add(TestResult{
			Name:       "1. Configuração de Variáveis & Gateway Interno (task-http:4223)",
			Status:     "FAIL",
			DurationMs: time.Since(t1).Milliseconds(),
			Summary:    "Variáveis obrigatórias ausentes.",
			Error:      "Configure TASK_QUEUE_ID e TASK_WEBHOOK_TOKEN nas variáveis de ambiente (.env) do container.",
			Hint:       "Abra Serviços → Task no painel, copie o ID da fila e o Token Webhook (tsk_...) e adicione na aba Variáveis (.env) deste container.",
		})
		report.Status = "FAIL"
		report.DurationMs = time.Since(started).Milliseconds()
		return report
	}

	parsedGW, parseErr := url.Parse(a.internalURL)
	if parseErr != nil || parsedGW.Host == "" {
		add(TestResult{
			Name:       "1. Configuração de Variáveis & Gateway Interno (task-http:4223)",
			Status:     "FAIL",
			DurationMs: time.Since(t1).Milliseconds(),
			Error:      fmt.Sprintf("TASK_INTERNAL_URL inválida (%q): %v", a.internalURL, parseErr),
			Hint:       "Use o valor padrão http://task-http:4223.",
		})
		report.Status = "FAIL"
		report.DurationMs = time.Since(started).Milliseconds()
		return report
	}
	host := parsedGW.Hostname()
	port := parsedGW.Port()
	if port == "" {
		port = "4223"
	}
	ips, dnsErr := net.DefaultResolver.LookupHost(ctx, host)
	conn, dialErr := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp", net.JoinHostPort(host, port))
	if dialErr != nil {
		add(TestResult{
			Name:       "1. DNS & Conectividade TCP no Gateway Interno (" + parsedGW.Host + ")",
			Status:     "FAIL",
			DurationMs: time.Since(t1).Milliseconds(),
			Created:    map[string]any{"host": host, "port": port, "dnsResolved": ips},
			Error:      fmt.Sprintf("Não foi possível conectar ao gateway interno %s: %v (DNS err: %v)", net.JoinHostPort(host, port), dialErr, dnsErr),
			Hint:       "Confirme que o container está rodando na plataforma Hospeda App com o serviço Task ativo e recrie-o se necessário.",
		})
		report.Status = "FAIL"
		report.DurationMs = time.Since(started).Milliseconds()
		return report
	}
	_ = conn.Close()
	add(TestResult{
		Name:       "1. DNS & Conectividade TCP no Gateway Interno (" + parsedGW.Host + ")",
		Status:     "PASS",
		DurationMs: time.Since(t1).Milliseconds(),
		Summary:    fmt.Sprintf("Gateway interno %s acessível via TCP.", net.JoinHostPort(host, port)),
		Created:    map[string]any{"endpoint": a.internalURL + "/hooks/tasks/" + a.queueID, "resolvedIPs": ips},
	})
	report.Created["internalEndpoint"] = a.internalURL + "/hooks/tasks/" + a.queueID

	// 2. Segurança: Acesso externo em host.hospeda.app/hooks/tasks/<id> deve retornar 403 Forbidden
	t2 := time.Now()
	if a.publicPanelURL != "" {
		extURL := a.publicPanelURL + "/hooks/tasks/" + url.PathEscape(a.queueID)
		reqExt, _ := http.NewRequestWithContext(ctx, http.MethodPost, extURL, strings.NewReader(`{"payload":{"test":"external"}}`))
		reqExt.Header.Set("Authorization", "Bearer "+a.webhookToken)
		reqExt.Header.Set("Content-Type", "application/json")
		respExt, errExt := a.httpClient.Do(reqExt)
		if errExt != nil {
			add(TestResult{
				Name:       "2. Segurança — Bloqueio de Acesso Externo (403 Forbidden)",
				Status:     "SKIP",
				DurationMs: time.Since(t2).Milliseconds(),
				Summary:    fmt.Sprintf("Não foi possível alcançar %s a partir do container (%v).", extURL, errExt),
			})
		} else {
			bodyExt, _ := io.ReadAll(io.LimitReader(respExt.Body, 512))
			_ = respExt.Body.Close()
			if respExt.StatusCode == http.StatusForbidden {
				add(TestResult{
					Name:       "2. Segurança — Bloqueio de Acesso Externo (403 Forbidden)",
					Status:     "PASS",
					DurationMs: time.Since(t2).Milliseconds(),
					Summary:    "Acesso público a /hooks/tasks/* corretamente bloqueado com HTTP 403.",
					Created:    map[string]any{"testedUrl": extURL, "httpStatus": respExt.StatusCode, "response": strings.TrimSpace(string(bodyExt))},
				})
			} else {
				add(TestResult{
					Name:       "2. Segurança — Bloqueio de Acesso Externo (403 Forbidden)",
					Status:     "FAIL",
					DurationMs: time.Since(t2).Milliseconds(),
					Created:    map[string]any{"testedUrl": extURL, "httpStatus": respExt.StatusCode, "response": strings.TrimSpace(string(bodyExt))},
					Error:      fmt.Sprintf("Esperado HTTP 403 Forbidden no acesso externo, mas recebeu HTTP %d.", respExt.StatusCode),
					Hint:       "Confirme que o acesso externo aos endpoints de ingestão de tarefas está bloqueado na configuração de segurança da plataforma.",
				})
			}
		}
	}

	hookBase := a.internalURL + "/hooks/tasks/" + url.PathEscape(a.queueID)

	// 3. Autenticação: Token inválido deve ser rejeitado (401 ou 403)
	t3 := time.Now()
	reqBad, _ := http.NewRequestWithContext(ctx, http.MethodPost, hookBase, strings.NewReader(`{"payload":{"check":"invalid-token"}}`))
	reqBad.Header.Set("Authorization", "Bearer tsk_invalid_token_test")
	reqBad.Header.Set("Content-Type", "application/json")
	respBad, errBad := a.httpClient.Do(reqBad)
	if errBad != nil {
		add(TestResult{
			Name:       "3. Autenticação — Rejeição de Token Inválido",
			Status:     "FAIL",
			DurationMs: time.Since(t3).Milliseconds(),
			Error:      fmt.Sprintf("Erro HTTP ao chamar gateway interno: %v", errBad),
		})
	} else {
		rawBad, _ := io.ReadAll(io.LimitReader(respBad.Body, 512))
		_ = respBad.Body.Close()
		if respBad.StatusCode == http.StatusUnauthorized || respBad.StatusCode == http.StatusForbidden {
			add(TestResult{
				Name:       "3. Autenticação — Rejeição de Token Inválido",
				Status:     "PASS",
				DurationMs: time.Since(t3).Milliseconds(),
				Summary:    fmt.Sprintf("Token inválido corretamente rejeitado (HTTP %d).", respBad.StatusCode),
				Created:    map[string]any{"httpStatus": respBad.StatusCode, "response": strings.TrimSpace(string(rawBad))},
			})
		} else {
			add(TestResult{
				Name:       "3. Autenticação — Rejeição de Token Inválido",
				Status:     "FAIL",
				DurationMs: time.Since(t3).Milliseconds(),
				Error:      fmt.Sprintf("Esperado HTTP 401/403 para token inválido, recebido HTTP %d: %s", respBad.StatusCode, strings.TrimSpace(string(rawBad))),
			})
		}
	}

	// 4. CreateTask Imediato + Validação End-to-End no /webhook/receiver
	t4 := time.Now()
	immediateTaskName := fmt.Sprintf("e2e-%s", runID)
	payloadObj := map[string]any{
		"runId":     runID,
		"kind":      "create-task-immediate",
		"timestamp": time.Now().UTC().Format(time.RFC3339),
	}
	createBody := map[string]any{
		"name":           immediateTaskName,
		"httpMethod":     "POST",
		"delaySeconds":   0,
		"timeoutSeconds": 15,
		"payload":        payloadObj,
	}
	if a.selfPublicURL != "" {
		createBody["url"] = a.selfPublicURL + "/webhook/receiver"
	}
	var waiter chan ReceivedWebhook
	if a.selfPublicURL != "" {
		waiter = a.registerWaiter(runID)
		defer a.unregisterWaiter(runID)
	}
	rawReq4, _ := json.Marshal(createBody)
	req4, _ := http.NewRequestWithContext(ctx, http.MethodPost, hookBase, bytes.NewReader(rawReq4))
	req4.Header.Set("Authorization", "Bearer "+a.webhookToken)
	req4.Header.Set("Content-Type", "application/json")
	resp4, err4 := a.httpClient.Do(req4)
	if err4 != nil {
		add(TestResult{
			Name:       "4. CreateTask Imediato + Entrega End-to-End",
			Status:     "FAIL",
			DurationMs: time.Since(t4).Milliseconds(),
			Error:      fmt.Sprintf("Falha de rede no CreateTask: %v", err4),
		})
	} else {
		rawResp4, _ := io.ReadAll(io.LimitReader(resp4.Body, 4096))
		_ = resp4.Body.Close()
		var parsedResp4 map[string]any
		_ = json.Unmarshal(rawResp4, &parsedResp4)
		if resp4.StatusCode < 200 || resp4.StatusCode >= 300 {
			add(TestResult{
				Name:       "4. CreateTask Imediato + Entrega End-to-End",
				Status:     "FAIL",
				DurationMs: time.Since(t4).Milliseconds(),
				Created:    map[string]any{"taskName": immediateTaskName, "request": createBody, "httpStatus": resp4.StatusCode},
				Error:      fmt.Sprintf("CreateTask retornou HTTP %d: %s", resp4.StatusCode, strings.TrimSpace(string(rawResp4))),
				Hint:       "Confira se a fila existe, se o token está correto e se a URL destino é HTTPS pública (Anti-SSRF bloqueia IPs privados).",
			})
		} else {
			createdData := map[string]any{
				"taskName":   immediateTaskName,
				"httpStatus": resp4.StatusCode,
				"apiResult":  parsedResp4,
			}
			report.Created["immediateTask"] = createdData
			if waiter != nil {
				select {
				case delivered := <-waiter:
					createdData["webhookDelivered"] = delivered
					if delivered.SignatureValid != nil && !*delivered.SignatureValid {
						add(TestResult{
							Name:       "4. CreateTask Imediato + Entrega End-to-End",
							Status:     "FAIL",
							DurationMs: time.Since(t4).Milliseconds(),
							Created:    createdData,
							Error:      "Tarefa foi entregue em /webhook/receiver, mas a assinatura HMAC-SHA256 (X-Task-Signature) não conferiu com TASK_HMAC_SECRET.",
							Hint:       "Verifique se a fila está configurada com autenticação HMAC e o mesmo segredo informado em TASK_HMAC_SECRET.",
						})
					} else {
						add(TestResult{
							Name:       "4. CreateTask Imediato + Entrega End-to-End",
							Status:     "PASS",
							DurationMs: time.Since(t4).Milliseconds(),
							Summary:    fmt.Sprintf("Tarefa %q criada e entregue ao vivo em /webhook/receiver com cabeçalhos X-Task-*.", immediateTaskName),
							Created:    createdData,
						})
					}
				case <-time.After(8 * time.Second):
					add(TestResult{
						Name:       "4. CreateTask Imediato + Entrega End-to-End",
						Status:     "FAIL",
						DurationMs: time.Since(t4).Milliseconds(),
						Created:    createdData,
						Error:      fmt.Sprintf("Tarefa criada (HTTP %d), mas o callback não chegou em %s/webhook/receiver dentro de 8 segundos.", resp4.StatusCode, a.selfPublicURL),
						Hint:       "Confirme se a fila está em estado RUNNING (não PAUSED) e se SELF_PUBLIC_URL está acessível externamente via HTTPS.",
					})
				}
			} else {
				add(TestResult{
					Name:       "4. CreateTask Imediato (Enfileiramento)",
					Status:     "PASS",
					DurationMs: time.Since(t4).Milliseconds(),
					Summary:    "Tarefa criada com sucesso na fila (configure SELF_PUBLIC_URL para validar também o callback HTTP ao vivo).",
					Created:    createdData,
				})
			}
		}
	}

	// 5. CreateTask Agendado (delaySeconds: 20) + Deduplicação por name
	t5 := time.Now()
	schedName := fmt.Sprintf("sched-%s", runID)
	schedBody := map[string]any{
		"name":         schedName,
		"httpMethod":   "POST",
		"delaySeconds": 20,
		"payload":      map[string]any{"runId": runID, "kind": "scheduled-dedup"},
	}
	if a.selfPublicURL != "" {
		schedBody["url"] = a.selfPublicURL + "/webhook/receiver"
	}
	rawSched, _ := json.Marshal(schedBody)
	req5a, _ := http.NewRequestWithContext(ctx, http.MethodPost, hookBase, bytes.NewReader(rawSched))
	req5a.Header.Set("Authorization", "Bearer "+a.webhookToken)
	req5a.Header.Set("Content-Type", "application/json")
	resp5a, err5a := a.httpClient.Do(req5a)
	if err5a != nil {
		add(TestResult{
			Name:       "5. Agendamento Futuro (delaySeconds) & Deduplicação",
			Status:     "FAIL",
			DurationMs: time.Since(t5).Milliseconds(),
			Error:      fmt.Sprintf("Falha ao agendar tarefa: %v", err5a),
		})
	} else {
		body5a, _ := io.ReadAll(io.LimitReader(resp5a.Body, 2048))
		_ = resp5a.Body.Close()
		if resp5a.StatusCode < 200 || resp5a.StatusCode >= 300 {
			add(TestResult{
				Name:       "5. Agendamento Futuro (delaySeconds) & Deduplicação",
				Status:     "FAIL",
				DurationMs: time.Since(t5).Milliseconds(),
				Error:      fmt.Sprintf("Agendamento falhou com HTTP %d: %s", resp5a.StatusCode, strings.TrimSpace(string(body5a))),
			})
		} else {
			// Tenta duplicar o mesmo name
			req5b, _ := http.NewRequestWithContext(ctx, http.MethodPost, hookBase, bytes.NewReader(rawSched))
			req5b.Header.Set("Authorization", "Bearer "+a.webhookToken)
			req5b.Header.Set("Content-Type", "application/json")
			resp5b, err5b := a.httpClient.Do(req5b)
			if err5b != nil {
				add(TestResult{
					Name:       "5. Agendamento Futuro (delaySeconds) & Deduplicação",
					Status:     "FAIL",
					DurationMs: time.Since(t5).Milliseconds(),
					Error:      fmt.Sprintf("Falha ao testar deduplicação: %v", err5b),
				})
			} else {
				body5b, _ := io.ReadAll(io.LimitReader(resp5b.Body, 2048))
				_ = resp5b.Body.Close()
				created5 := map[string]any{
					"scheduledTaskName": schedName,
					"firstStatus":       resp5a.StatusCode,
					"duplicateStatus":   resp5b.StatusCode,
					"duplicateResponse": strings.TrimSpace(string(body5b)),
				}
				report.Created["scheduledTask"] = created5
				if resp5b.StatusCode == http.StatusConflict || resp5b.StatusCode == http.StatusBadRequest {
					add(TestResult{
						Name:       "5. Agendamento Futuro (delaySeconds) & Deduplicação",
						Status:     "PASS",
						DurationMs: time.Since(t5).Milliseconds(),
						Summary:    fmt.Sprintf("Tarefa %q agendada (+20s) e duplicata corretamente rejeitada (HTTP %d).", schedName, resp5b.StatusCode),
						Created:    created5,
					})
				} else {
					add(TestResult{
						Name:       "5. Agendamento Futuro (delaySeconds) & Deduplicação",
						Status:     "FAIL",
						DurationMs: time.Since(t5).Milliseconds(),
						Created:    created5,
						Error:      fmt.Sprintf("Esperado HTTP 409/400 na tarefa duplicada %q, mas recebeu HTTP %d.", schedName, resp5b.StatusCode),
					})
				}
			}
		}
	}

	// 6. BufferTask (?buffer=1&delay=10)
	t6 := time.Now()
	bufURL := hookBase + "?buffer=1&delay=10"
	bufPayload := fmt.Sprintf(`{"runId":%q,"mode":"buffer-task","ok":true}`, runID)
	req6, _ := http.NewRequestWithContext(ctx, http.MethodPost, bufURL, strings.NewReader(bufPayload))
	req6.Header.Set("Authorization", "Bearer "+a.webhookToken)
	req6.Header.Set("Content-Type", "application/json")
	resp6, err6 := a.httpClient.Do(req6)
	if err6 != nil {
		add(TestResult{
			Name:       "6. BufferTask (?buffer=1)",
			Status:     "FAIL",
			DurationMs: time.Since(t6).Milliseconds(),
			Error:      fmt.Sprintf("Erro de rede ao chamar BufferTask: %v", err6),
		})
	} else {
		body6, _ := io.ReadAll(io.LimitReader(resp6.Body, 2048))
		_ = resp6.Body.Close()
		var parsed6 map[string]any
		_ = json.Unmarshal(body6, &parsed6)
		created6 := map[string]any{"url": bufURL, "httpStatus": resp6.StatusCode, "response": parsed6}
		report.Created["bufferTask"] = created6
		if resp6.StatusCode >= 200 && resp6.StatusCode < 300 {
			add(TestResult{
				Name:       "6. BufferTask (?buffer=1)",
				Status:     "PASS",
				DurationMs: time.Since(t6).Milliseconds(),
				Summary:    "Payload bruto enfileirado com sucesso via BufferTask (?buffer=1).",
				Created:    created6,
			})
		} else {
			add(TestResult{
				Name:       "6. BufferTask (?buffer=1)",
				Status:     "FAIL",
				DurationMs: time.Since(t6).Milliseconds(),
				Created:    created6,
				Error:      fmt.Sprintf("BufferTask retornou HTTP %d: %s", resp6.StatusCode, strings.TrimSpace(string(body6))),
				Hint:       "Para usar BufferTask (?buffer=1), a fila Task precisa ter uma URL HTTP Padrão configurada no painel.",
			})
		}
	}

	if report.Failed > 0 {
		report.Status = "FAIL"
	} else {
		report.Status = "PASS"
	}
	report.DurationMs = time.Since(started).Milliseconds()
	return report
}

func (a *App) authorizeTestRequest(w http.ResponseWriter, r *http.Request) bool {
	if a.testAccessKey == "" {
		return true
	}
	provided := strings.TrimSpace(r.URL.Query().Get("key"))
	if provided == "" {
		provided = strings.TrimSpace(r.Header.Get("X-Test-Key"))
	}
	if len(provided) == len(a.testAccessKey) && subtle.ConstantTimeCompare([]byte(provided), []byte(a.testAccessKey)) == 1 {
		return true
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusUnauthorized)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error": "Acesso não autorizado. Informe ?key=<TEST_ACCESS_KEY> ou o cabeçalho X-Test-Key.",
	})
	return false
}

func (a *App) handleTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	if !a.authorizeTestRequest(w, r) {
		return
	}
	report := a.runSuite(r.Context())
	if r.URL.Query().Get("format") == "json" || strings.Contains(r.Header.Get("Accept"), "application/json") {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		if report.Status != "PASS" {
			w.WriteHeader(http.StatusInternalServerError)
		}
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		_ = enc.Encode(report)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if report.Status != "PASS" {
		w.WriteHeader(http.StatusInternalServerError)
	}
	_ = reportTemplate.Execute(w, report)
}

func (a *App) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok", "service": "hospeda-test-task"})
	})
	mux.HandleFunc("/webhook/receiver", a.handleWebhookReceiver)
	mux.HandleFunc("/test", a.handleTest)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		http.Redirect(w, r, "/test", http.StatusFound)
	})
	return mux
}

var reportTemplate = template.Must(template.New("report").Funcs(template.FuncMap{
	"prettyJSON": func(v any) string {
		b, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			return fmt.Sprintf("%v", v)
		}
		return string(b)
	},
}).Parse(`<!doctype html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{.Service}} — Diagnóstico /test</title>
<style>
  :root{--bg:#071b33;--card:#0d233e;--dark:#041224;--line:#183860;--lime:#b9ef55;--cyan:#56d8ef;--muted:#8fa6be;--red:#f87171;--amber:#fde047}
  *{box-sizing:border-box}
  body{margin:0;padding:24px 16px 48px;background:var(--bg);color:#f0f5fa;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;line-height:1.5}
  .wrap{max-width:1040px;margin:0 auto}
  .hero{background:linear-gradient(135deg,#0b2341,#051324);border:1px solid var(--line);border-radius:14px;padding:22px 24px;margin-bottom:18px;display:flex;justify-content:space-between;align-items:center;gap:16px;flex-wrap:wrap}
  .eyebrow{font-size:11px;font-weight:800;letter-spacing:1.4px;text-transform:uppercase;color:var(--cyan)}
  h1{margin:4px 0 6px;font-size:22px}
  .meta{font-size:12.5px;color:var(--muted)}
  .actions{display:flex;gap:8px;flex-wrap:wrap}
  .btn{display:inline-flex;align-items:center;gap:6px;padding:9px 14px;border-radius:8px;font-weight:700;font-size:13px;text-decoration:none;border:1px solid var(--line);color:#f0f5fa;background:#0a203b}
  .btn.primary{background:var(--lime);color:#06182c;border-color:var(--lime)}
  .banner{padding:14px 18px;border-radius:12px;margin-bottom:18px;font-weight:700;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px}
  .banner.PASS{background:rgba(185,239,85,.12);border:1px solid rgba(185,239,85,.45);color:var(--lime)}
  .banner.FAIL{background:rgba(248,113,113,.14);border:1px solid rgba(248,113,113,.5);color:#fecaca}
  .kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;margin-bottom:18px}
  .kpi{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:14px 16px}
  .kpi small{display:block;font-size:11px;text-transform:uppercase;letter-spacing:.8px;color:var(--muted)}
  .kpi strong{font-size:24px;display:block;margin-top:4px}
  .card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:18px;margin-bottom:16px}
  .card h2{margin:0 0 12px;font-size:16px;color:#fff}
  .test-item{background:var(--dark);border:1px solid var(--line);border-radius:10px;padding:14px 16px;margin-bottom:10px}
  .test-item.FAIL{border-color:rgba(248,113,113,.55)}
  .test-item.PASS{border-color:rgba(185,239,85,.35)}
  .test-head{display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap}
  .badge{padding:3px 10px;border-radius:999px;font-size:11px;font-weight:800;letter-spacing:.5px}
  .badge.PASS{background:rgba(185,239,85,.16);color:var(--lime);border:1px solid rgba(185,239,85,.4)}
  .badge.FAIL{background:rgba(248,113,113,.18);color:#fca5a5;border:1px solid rgba(248,113,113,.45)}
  .badge.SKIP{background:rgba(253,224,71,.14);color:var(--amber);border:1px solid rgba(253,224,71,.35)}
  .summary{margin:8px 0 0;font-size:13px;color:#cbd5e1}
  .errbox{margin-top:10px;padding:10px 12px;border-radius:8px;background:rgba(127,29,29,.4);border:1px solid rgba(248,113,113,.45);color:#fecaca;font-size:12.5px}
  .hint{margin-top:6px;color:#fde68a;font-size:12px}
  pre{margin:10px 0 0;padding:10px 12px;border-radius:8px;background:#030d1a;border:1px solid #132c4c;color:#9ec5ee;font-size:12px;overflow:auto;max-height:260px;white-space:pre-wrap;word-break:break-word}
</style>
</head>
<body>
<div class="wrap">
  <div class="hero">
    <div>
      <div class="eyebrow">HOSPEDA APP · VALIDAÇÃO AO VIVO (/test)</div>
      <h1>{{.Service}}</h1>
      <div class="meta">Run ID: <code>{{.RunID}}</code> · Container: <code>{{.Hostname}}</code> · Executado em {{.ExecutedAt}} ({{.DurationMs}} ms)</div>
    </div>
    <div class="actions">
      <a class="btn primary" href="/test">↻ Rodar Testes Novamente</a>
      <a class="btn" href="/test?format=json">📄 Ver JSON</a>
    </div>
  </div>

  <div class="banner {{.Status}}">
    <span>{{if eq .Status "PASS"}}✅ TODOS OS TESTES PASSARAM COM SUCESSO{{else}}❌ FALHAS DETECTADAS — VERIFIQUE AS MENSAGENS DE ERRO ABAIXO{{end}}</span>
    <span>{{.Passed}} passou · {{.Failed}} falhou · {{.Skipped}} pulado</span>
  </div>

  <div class="kpis">
    <div class="kpi"><small>Aprovados</small><strong style="color:var(--lime)">{{.Passed}}</strong></div>
    <div class="kpi"><small>Falhas</small><strong style="color:var(--red)">{{.Failed}}</strong></div>
    <div class="kpi"><small>Pulados</small><strong style="color:var(--amber)">{{.Skipped}}</strong></div>
    <div class="kpi"><small>Tempo Total</small><strong style="color:var(--cyan)">{{.DurationMs}} ms</strong></div>
  </div>

  <div class="card">
    <h2>🧪 Testes Realizados</h2>
    {{range .Tests}}
    <div class="test-item {{.Status}}">
      <div class="test-head">
        <strong>{{.Name}}</strong>
        <div><span class="badge {{.Status}}">{{.Status}}</span> <span class="meta">{{.DurationMs}} ms</span></div>
      </div>
      {{if .Summary}}<p class="summary">{{.Summary}}</p>{{end}}
      {{if .Error}}
      <div class="errbox">
        <strong>Erro:</strong> {{.Error}}
        {{if .Hint}}<div class="hint"><strong>💡 Como corrigir:</strong> {{.Hint}}</div>{{end}}
      </div>
      {{end}}
      {{if .Created}}<pre>{{prettyJSON .Created}}</pre>{{end}}
    </div>
    {{end}}
  </div>

  <div class="card">
    <h2>📦 Informações Criadas &amp; Configuração Ativa</h2>
    <pre>{{prettyJSON .Created}}</pre>
    <pre>{{prettyJSON .Config}}</pre>
  </div>
</div>
</body>
</html>`))

func main() {
	app := newAppFromEnv()
	port := envOr("PORT", "8080")
	srv := &http.Server{
		Addr:              ":" + port,
		Handler:           app.routes(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
	}
	log.Printf("[hospeda-test-task] escutando em :%s (rota pública: /test)", port)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("erro fatal servidor HTTP: %v", err)
	}
}
