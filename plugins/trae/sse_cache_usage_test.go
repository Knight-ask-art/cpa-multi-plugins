package main

import (
	"strings"
	"testing"
)

// v0.12.84: a SOLO token_usage event that reports a cache hit must reach the
// OpenAI usage block with the canonical keys CPA reads.
func TestConvertSOLOStreamCarriesCacheHit(t *testing.T) {
	sse := "event:output\ndata:{\"response\":\"hi\"}\n\n" +
		"event:token_usage\ndata:{\"prompt_tokens\":500,\"completion_tokens\":5,\"total_tokens\":505,\"cache_read_input_tokens\":400}\n\n" +
		"event:done\ndata:{\"finish_reason\":\"stop\"}\n\n"
	var usageLine string
	for raw := range convertSOLOStreamToOpenAI(strings.NewReader(sse), "m", nil) {
		if strings.Contains(string(raw), "\"usage\"") {
			usageLine = string(raw)
		}
	}
	if usageLine == "" {
		t.Fatal("no usage chunk emitted")
	}
	for _, want := range []string{`"cached_tokens":400`, `"cache_read_input_tokens":400`, `"cached_tokens":400`} {
		if !strings.Contains(usageLine, want) {
			t.Errorf("usage chunk missing %s: %s", want, usageLine)
		}
	}
}

func TestConvertSOLOStreamCacheMissStaysBare(t *testing.T) {
	sse := "event:output\ndata:{\"response\":\"hi\"}\n\n" +
		"event:token_usage\ndata:{\"prompt_tokens\":12,\"completion_tokens\":1,\"total_tokens\":13}\n\n" +
		"event:done\ndata:{\"finish_reason\":\"stop\"}\n\n"
	for raw := range convertSOLOStreamToOpenAI(strings.NewReader(sse), "m", nil) {
		s := string(raw)
		if strings.Contains(s, "\"usage\"") {
			if strings.Contains(s, "cached_tokens") {
				t.Fatalf("a genuine miss must not gain cache fields: %s", s)
			}
			return
		}
	}
	t.Fatal("no usage chunk emitted")
}
