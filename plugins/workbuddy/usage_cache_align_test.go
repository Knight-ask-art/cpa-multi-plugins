package main

import (
	"encoding/json"
	"testing"
)

// intlUsageChunk is the terminal chunk of a warm-prefix Intl stream, captured
// live 2026-10-17 from www.codebuddy.ai: the real hit is in
// prompt_cache_hit_tokens while cached_tokens / cache_read_input_tokens are
// hard-coded 0.
const intlUsageChunk = `{"id":"wb-msg-1","model":"deepseek-v4.1-flash","object":"chat.completion.chunk","created":1,"choices":[],"usage":{"prompt_tokens":7213,"completion_tokens":1,"total_tokens":7214,"completion_tokens_details":{"reasoning_tokens":0,"cached_tokens":0},"prompt_tokens_details":{"reasoning_tokens":0,"cached_tokens":0},"prompt_cache_hit_tokens":7040,"prompt_cache_miss_tokens":173,"cache_read_input_tokens":0,"cache_creation_input_tokens":0,"prompt_cache_write_tokens":0,"completion_thinking_tokens":0,"cached_tokens":0}}`

func usageOf(t *testing.T, cleaned string) map[string]any {
	t.Helper()
	var chunk map[string]any
	if err := json.Unmarshal([]byte(cleaned), &chunk); err != nil {
		t.Fatalf("cleaned chunk is not JSON: %v (%s)", err, cleaned)
	}
	m, _ := chunk["usage"].(map[string]any)
	if m == nil {
		t.Fatalf("usage missing after cleaning: %s", cleaned)
	}
	return m
}

func TestCleanChunkJSON_AlignsIntlCacheUsage(t *testing.T) {
	m := usageOf(t, cleanChunkJSON(intlUsageChunk))
	if got := m["cached_tokens"]; got != float64(7040) {
		t.Fatalf("cached_tokens=%v want 7040", got)
	}
	if got := m["cache_read_input_tokens"]; got != float64(7040) {
		t.Fatalf("cache_read_input_tokens=%v want 7040", got)
	}
	details, _ := m["prompt_tokens_details"].(map[string]any)
	if details == nil || details["cached_tokens"] != float64(7040) {
		t.Fatalf("prompt_tokens_details.cached_tokens not aligned: %v", details)
	}
	cdetails, _ := m["completion_tokens_details"].(map[string]any)
	if cdetails == nil || cdetails["cached_tokens"] != float64(7040) {
		t.Fatalf("completion_tokens_details.cached_tokens not aligned: %v", cdetails)
	}
	// Token accounting untouched: prompt_tokens stays cache-inclusive.
	if m["prompt_tokens"] != float64(7213) || m["total_tokens"] != float64(7214) {
		t.Fatalf("prompt/total accounting changed: %v / %v", m["prompt_tokens"], m["total_tokens"])
	}
	// The raw hit/miss pair is display data — preserved verbatim.
	if m["prompt_cache_hit_tokens"] != float64(7040) || m["prompt_cache_miss_tokens"] != float64(173) {
		t.Fatalf("raw hit/miss keys must be preserved: %v", m)
	}
}

func TestCleanChunkJSON_CacheMissStaysZero(t *testing.T) {
	// Cold prefix: hit=0. Nothing may be invented.
	raw := `{"choices":[],"usage":{"prompt_tokens":12,"prompt_cache_hit_tokens":0,"cached_tokens":0,"cache_read_input_tokens":0}}`
	m := usageOf(t, cleanChunkJSON(raw))
	if m["cached_tokens"] != float64(0) || m["cache_read_input_tokens"] != float64(0) {
		t.Fatalf("zero-hit usage must stay zero: %v", m)
	}
}

func TestCleanChunkJSON_OpenAIShapeUntouched(t *testing.T) {
	// CN / OpenAI-shaped realms: cached_tokens is authoritative. The cleaner
	// only fills ABSENT cache keys — it must never overwrite a value the realm
	// reported (and never invent a prompt_tokens_details block).
	raw := `{"choices":[{"index":0,"delta":{"content":"hi"}}],"usage":{"prompt_tokens":100,"completion_tokens":5,"total_tokens":105,"cached_tokens":80}}`
	before := usageOf(t, raw)
	m := usageOf(t, cleanChunkJSON(raw))
	if m["cached_tokens"] != before["cached_tokens"] || m["prompt_tokens"] != before["prompt_tokens"] {
		t.Fatalf("OpenAI-shaped cached/prompt tokens changed: %v", m)
	}
	if m["cache_read_input_tokens"] != float64(80) {
		t.Fatalf("absent cache_read_input_tokens should mirror cached_tokens, got %v", m["cache_read_input_tokens"])
	}
}

func TestCleanChunkJSON_CacheReadWinsOverHit(t *testing.T) {
	// Anthropic-flavoured blocks put the read count in cache_read_input_tokens;
	// when both carry values the read count is the authoritative one.
	raw := `{"choices":[],"usage":{"cache_read_input_tokens":50,"prompt_cache_hit_tokens":9}}`
	m := usageOf(t, cleanChunkJSON(raw))
	if m["cached_tokens"] != float64(50) {
		t.Fatalf("cached_tokens=%v want 50 (cache_read_input_tokens)", m["cached_tokens"])
	}
}
