package main

// conversation_headers_test.go — v0.9.60: the Intl channel verification gate.
//
// Live evidence (2026-10-17, www.codebuddy.ai): the Intl gate has two legs,
// each failing with its own code=11128. A chat request without
// X-Conversation-ID is rejected with HTTP 400 "request illegal"
// ("这次调用没通过渠道校验，可能不是官方客户端发出的"); with the family present, a
// user-first body is rejected with "first message is not system prompt" —
// which is why ensureSystemMessage now covers Intl as well as Global
// (payload_system_first_test.go). Family + leading system message returns 200
// (conv_gate_live_test.go). CN accepts the same family. These tests pin the
// outgoing header contract.

import (
	"net/http"
	"strings"
	"testing"
)

func TestApplyConversationHeaders_FillsFamily(t *testing.T) {
	req := &http.Request{Header: http.Header{}}
	applyConversationHeaders(req)

	conv := req.Header.Get("X-Conversation-ID")
	if conv == "" {
		t.Fatal("X-Conversation-ID must always be present — the Intl gate rejects a missing one")
	}
	if got := req.Header.Get("X-Conversation-Request-ID"); got != conv {
		t.Errorf("X-Conversation-Request-ID = %q, want the conversation id %q", got, conv)
	}
	if got := req.Header.Get("X-Trace-ID"); got != conv {
		t.Errorf("X-Trace-ID = %q, want the conversation id %q", got, conv)
	}
	if req.Header.Get("X-Conversation-Message-ID") == "" {
		t.Error("X-Conversation-Message-ID must be present")
	}
	// UUID v4 shape: 8-4-4-4-12 hex groups.
	if parts := strings.Split(conv, "-"); len(parts) != 6 {
		t.Errorf("conversation id %q is not UUID-shaped", conv)
	}
}

func TestApplyConversationHeaders_PreservesCallerValues(t *testing.T) {
	req := &http.Request{Header: http.Header{}}
	req.Header.Set("X-Conversation-ID", "wb-task-1")
	req.Header.Set("X-Conversation-Request-ID", "req-1")
	req.Header.Set("X-Conversation-Message-ID", "msg-1")
	req.Header.Set("X-Trace-ID", "trace-1")
	applyConversationHeaders(req)

	for k, want := range map[string]string{
		"X-Conversation-ID":         "wb-task-1",
		"X-Conversation-Request-ID": "req-1",
		"X-Conversation-Message-ID": "msg-1",
		"X-Trace-ID":                "trace-1",
	} {
		if got := req.Header.Get(k); got != want {
			t.Errorf("%s = %q, want caller value %q", k, got, want)
		}
	}
}

func TestBackendHeaders_StampsConversationFamilyEveryRealm(t *testing.T) {
	for _, tc := range []struct {
		name string
		sa   *storedAuth
	}{
		{"intl", &storedAuth{Auth: storedTokens{AccessToken: "at", Domain: "codebuddy.ai"}}},
		{"cn", &storedAuth{Auth: storedTokens{AccessToken: "at", Domain: "copilot.tencent.com"}}},
	} {
		req := &http.Request{Header: http.Header{}}
		backendHeaders(req, tc.sa)
		if req.Header.Get("X-Conversation-ID") == "" {
			t.Errorf("%s: backendHeaders did not stamp X-Conversation-ID", tc.name)
		}
	}
}
