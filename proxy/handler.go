package proxy

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"

	"github.com/adelrahimi/promptfence/config"
	"github.com/adelrahimi/promptfence/detect"
	"github.com/adelrahimi/promptfence/stats"
)

type Handler struct {
	engine    *detect.Engine
	router    *Router
	collector *stats.Collector
	cfg       *config.Config
}

func NewHandler(cfg *config.Config, engine *detect.Engine, router *Router, collector *stats.Collector) *Handler {
	return &Handler{
		engine:    engine,
		router:    router,
		collector: collector,
		cfg:       cfg,
	}
}

type openAIMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type openAIError struct {
	Error struct {
		Message string `json:"message"`
		Type    string `json:"type"`
	} `json:"error"`
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Stats endpoint
	if r.URL.Path == h.cfg.Stats.Endpoint && h.cfg.Stats.Enabled {
		h.collector.ServeHTTP(w, r)
		return
	}

	// Health check
	if r.URL.Path == "/health" {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"status":"ok"}`))
		return
	}

	body, err := io.ReadAll(r.Body)
	if err != nil {
		httpError(w, "failed to read request body", http.StatusBadRequest)
		return
	}
	r.Body.Close()

	// Extract text content from each message
	texts := extractTexts(body)
	combined := strings.Join(texts, "\n")

	// Scan for sensitive content
	result := h.engine.Scan(combined)
	h.collector.Record(result.Action, len(result.Matches))

	switch result.Action {
	case "block":
		msg := result.Message
		if msg == "" {
			msg = "Request blocked: sensitive content detected"
		}
		log.Printf("[BLOCK] %d matches found", len(result.Matches))
		writeBlockResponse(w, msg)
		return

	case "redact":
		log.Printf("[REDACT] %d matches, redacting and forwarding to cloud", len(result.Matches))
		tokenizer := detect.NewTokenizer()
		redactedTexts := make([]string, len(texts))
		for i, t := range texts {
			msgResult := h.engine.Scan(t)
			redactedTexts[i] = h.engine.Redact(t, msgResult.Matches, tokenizer)
		}
		modifiedBody := replaceTexts(body, redactedTexts)
		h.forwardToCloud(w, r, modifiedBody, tokenizer)
		return

	default:
		// No sensitive content detected, pass through to cloud
		h.forwardToCloud(w, r, body, nil)
	}
}

func (h *Handler) forwardToCloud(w http.ResponseWriter, origReq *http.Request, body []byte, tokenizer *detect.Tokenizer) {
	targetURL := *h.router.CloudURL()
	targetURL.Path = origReq.URL.Path
	targetURL.RawQuery = origReq.URL.RawQuery

	req, err := http.NewRequestWithContext(origReq.Context(), origReq.Method, targetURL.String(), bytes.NewReader(body))
	if err != nil {
		httpError(w, "failed to create upstream request", http.StatusInternalServerError)
		return
	}

	copyHeaders(origReq.Header, req.Header)
	h.router.SetCloudHeaders(req)
	req.Header.Set("Content-Length", fmt.Sprintf("%d", len(body)))

	isStreaming := isStreamRequest(body)

	client := &http.Client{}
	resp, err := client.Do(req)
	if err != nil {
		httpError(w, fmt.Sprintf("upstream error: %v", err), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	copyHeaders(resp.Header, w.Header())

	if isStreaming && tokenizer != nil {
		// For streaming + redaction: buffer and restore each SSE chunk
		h.streamWithRestore(w, resp.Body, tokenizer)
	} else if tokenizer != nil {
		// Non-streaming with redaction: buffer full response, restore, send
		respBody, err := io.ReadAll(resp.Body)
		if err != nil {
			httpError(w, "failed to read upstream response", http.StatusBadGateway)
			return
		}
		restored := RestoreResponse(string(respBody), tokenizer)
		w.WriteHeader(resp.StatusCode)
		w.Write([]byte(restored))
	} else {
		// No redaction needed: stream through directly
		w.WriteHeader(resp.StatusCode)
		io.Copy(w, resp.Body)
	}
}

func (h *Handler) streamWithRestore(w http.ResponseWriter, body io.Reader, tokenizer *detect.Tokenizer) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		respBody, err := io.ReadAll(body)
		if err != nil {
			log.Printf("[STREAM] failed to read response body: %v", err)
		}
		restored := RestoreResponse(string(respBody), tokenizer)
		w.Write([]byte(restored))
		return
	}

	w.WriteHeader(http.StatusOK)
	scanner := bufio.NewScanner(body)
	for scanner.Scan() {
		line := scanner.Text()
		restored := RestoreResponse(line, tokenizer)
		fmt.Fprintf(w, "%s\n", restored)
		flusher.Flush()
	}
	if err := scanner.Err(); err != nil {
		log.Printf("[STREAM] error reading upstream: %v", err)
	}
}

// extractTexts returns the content of each message individually.
func extractTexts(body []byte) []string {
	var raw struct {
		Messages []openAIMessage `json:"messages"`
	}
	if err := json.Unmarshal(body, &raw); err != nil {
		return []string{string(body)}
	}

	texts := make([]string, len(raw.Messages))
	for i, msg := range raw.Messages {
		texts[i] = msg.Content
	}
	return texts
}

// replaceTexts writes redacted message contents back into the original JSON,
// preserving all unknown fields (temperature, tools, max_tokens, etc.).
func replaceTexts(body []byte, newTexts []string) []byte {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil {
		return body
	}

	msgsRaw, ok := raw["messages"]
	if !ok {
		return body
	}

	var msgs []map[string]json.RawMessage
	if err := json.Unmarshal(msgsRaw, &msgs); err != nil {
		return body
	}

	for i := range msgs {
		if i < len(newTexts) {
			encoded, err := json.Marshal(newTexts[i])
			if err != nil {
				continue
			}
			msgs[i]["content"] = encoded
		}
	}

	updatedMsgs, err := json.Marshal(msgs)
	if err != nil {
		return body
	}
	raw["messages"] = updatedMsgs

	result, err := json.Marshal(raw)
	if err != nil {
		return body
	}
	return result
}

func isStreamRequest(body []byte) bool {
	var req struct {
		Stream *bool `json:"stream"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		return false
	}
	return req.Stream != nil && *req.Stream
}

func copyHeaders(src http.Header, dst http.Header) {
	for key, vals := range src {
		for _, val := range vals {
			dst.Add(key, val)
		}
	}
}

func httpError(w http.ResponseWriter, msg string, code int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(openAIError{
		Error: struct {
			Message string `json:"message"`
			Type    string `json:"type"`
		}{
			Message: msg,
			Type:    "proxy_error",
		},
	})
}

func writeBlockResponse(w http.ResponseWriter, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusForbidden)
	json.NewEncoder(w).Encode(openAIError{
		Error: struct {
			Message string `json:"message"`
			Type    string `json:"type"`
		}{
			Message: msg,
			Type:    "content_blocked",
		},
	})
}
