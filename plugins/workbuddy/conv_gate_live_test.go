//go:build live

// conv_gate_live_test.go — Intl channel-verification gate (v0.9.60).
//
// The Intl gateway (www.codebuddy.ai) validates every chat call in two
// independent steps, both live-verified 2026-10-17:
//
//  1. the official client's conversation header family must be present
//     (X-Conversation-ID et al.) — otherwise 400 code=11128 "request
//     illegal"; and
//  2. messages[0] must be a system prompt — otherwise 400 code=11128
//     "first message is not system prompt".
//
// This test posts the plugin's REAL outbound request (prepareUpstreamBody +
// backendHeaders, the exact production path) to the real gateway, so a
// regression in either leg fails here before release.
//
// Run:
//
//	WB_JWT=... WB_UID=... go test -tags live -run TestLiveConvGate -v ./plugins/workbuddy
//
// Skipped unless -tags live AND WB_JWT are set, so normal CI stays hermetic.
package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
)

func liveIntlSA() *storedAuth {
	return &storedAuth{
		Auth:    storedTokens{AccessToken: os.Getenv("WB_JWT"), Domain: "www.codebuddy.ai", Region: "intl", LoginPlatform: "ide"},
		Account: storedAccount{UID: os.Getenv("WB_UID")},
	}
}

// livePluginChatPost builds and sends the plugin's production request shape
// and returns the upstream status plus the raw response body.
func livePluginChatPost(t *testing.T, sa *storedAuth, model string, payload map[string]any) (int, string, *http.Request, []byte) {
	t.Helper()
	raw, _ := json.Marshal(payload)
	body := prepareUpstreamBody(raw, raw, sa, model)
	req, err := http.NewRequest(http.MethodPost, endpointChatFor(sa), bytes.NewReader(body))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	backendHeaders(req, sa)
	stream, status, _, err := hostHTTPDoStream(req)
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	defer stream.Close()
	reader := newHostStreamReader(stream)
	out, _ := io.ReadAll(io.LimitReader(reader, 1<<20))
	_ = reader.Close()
	return status, string(out), req, body
}

func TestLiveConvGate_IntlPluginShapeAccepted(t *testing.T) {
	if os.Getenv("WB_JWT") == "" {
		t.Skip("WB_JWT not set — live channel-gate verification skipped")
	}
	model := os.Getenv("WB_MODEL")
	if model == "" {
		model = "deepseek-v4.1-flash-sg"
	}
	sa := liveIntlSA()
	status, respBody, req, body := livePluginChatPost(t, sa, model, map[string]any{
		"model":      model,
		"messages":   []map[string]any{{"role": "user", "content": "只回复 ok"}},
		"stream":     false,
		"max_tokens": 20,
	})

	// Leg 1: the conversation header family must be on the wire.
	for _, h := range []string{"X-Conversation-ID", "X-Conversation-Request-ID", "X-Conversation-Message-ID", "X-Trace-ID"} {
		if req.Header.Get(h) == "" {
			t.Errorf("outbound request is missing %s", h)
		}
	}
	// Leg 2: the body must open with a system message.
	var sent struct {
		Messages []struct {
			Role string `json:"role"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(body, &sent); err != nil {
		t.Fatalf("outbound body is not JSON: %v", err)
	}
	if len(sent.Messages) == 0 || !strings.EqualFold(sent.Messages[0].Role, "system") {
		t.Fatalf("outbound body does not open with a system message: %s", string(body))
	}

	if status != http.StatusOK {
		t.Fatalf("Intl chat rejected: status=%d body=%s", status, respBody)
	}
	if strings.Contains(respBody, "11128") {
		t.Fatalf("Intl channel gate still blocking: %s", respBody)
	}
}
