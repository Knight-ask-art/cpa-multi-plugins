package main

import "testing"

func TestUsageDetailFromMap(t *testing.T) {
	m := map[string]any{
		"total_tokens":      float64(100),
		"prompt_tokens":     float64(40),
		"completion_tokens": float64(60),
	}
	d := usageDetailFromMap(m)
	if d.TotalTokens != 100 {
		t.Fatalf("total=%d want 100", d.TotalTokens)
	}
	if d.InputTokens != 40 {
		t.Fatalf("input=%d want 40", d.InputTokens)
	}
	if d.OutputTokens != 60 {
		t.Fatalf("output=%d want 60", d.OutputTokens)
	}
}
func TestUsageDetailFromMap_Nil(t *testing.T) {
	d := usageDetailFromMap(nil)
	if d.TotalTokens != 0 {
		t.Fatal("nil should be zero")
	}
}
func TestUsageDetailFromMap_Partial(t *testing.T) {
	m := map[string]any{"total_tokens": float64(50)}
	d := usageDetailFromMap(m)
	if d.TotalTokens != 50 {
		t.Fatalf("total=%d want 50", d.TotalTokens)
	}
	// partial: only total set
}
func TestUsageDetailFromCompletion(t *testing.T) {
	payload := []byte(`{"usage":{"total_tokens":200,"prompt_tokens":80,"completion_tokens":120}}`)
	d := usageDetailFromCompletion(payload)
	if d.TotalTokens != 200 {
		t.Fatalf("total=%d want 200", d.TotalTokens)
	}
}
func TestUsageDetailFromCompletion_Invalid(t *testing.T) {
	d := usageDetailFromCompletion([]byte(`not json`))
	if d.TotalTokens != 0 {
		t.Fatal("invalid should be zero")
	}
}
func TestSseUsageCollector(t *testing.T) {
	c := &sseUsageCollector{}
	c.feed(`{"usage":{"total_tokens":42}}`)
	if c.last == nil || c.last["total_tokens"] == nil {
		t.Fatal("collector should capture usage")
	}
	c.feed(`{"choices":[]}`) // no usage
	// last should still be the previous one
	if c.last["total_tokens"] == nil {
		t.Fatal("collector should retain last usage")
	}
}

// Intl gateway usage shape, captured live 2026-10-17 on www.codebuddy.ai: the
// cache counters the realm actually fills are prompt_cache_hit_tokens /
// prompt_cache_miss_tokens, while cached_tokens and cache_read_input_tokens
// are present but hard-coded 0.
func TestUsageDetailFromMap_IntlPromptCacheHit(t *testing.T) {
	m := map[string]any{
		"prompt_tokens":             float64(7213),
		"completion_tokens":         float64(1),
		"total_tokens":              float64(7214),
		"cached_tokens":             float64(0),
		"cache_read_input_tokens":   float64(0),
		"prompt_cache_hit_tokens":   float64(7040),
		"prompt_cache_miss_tokens":  float64(173),
		"prompt_cache_write_tokens": float64(0),
	}
	d := usageDetailFromMap(m)
	if d.CachedTokens != 7040 {
		t.Fatalf("cached=%d want 7040 (prompt_cache_hit_tokens)", d.CachedTokens)
	}
	if d.CacheReadTokens != 7040 {
		t.Fatalf("cache_read=%d want 7040 (prompt_cache_hit_tokens)", d.CacheReadTokens)
	}
	if d.InputTokens != 7213 {
		t.Fatalf("input=%d want 7213", d.InputTokens)
	}
}

func TestUsageDetailFromMap_OpenAIShapeUnchanged(t *testing.T) {
	// CN / OpenAI-shaped realms fill cached_tokens only; that value must win
	// over the (absent) Intl key.
	m := map[string]any{
		"prompt_tokens":     float64(13187),
		"completion_tokens": float64(33),
		"total_tokens":      float64(13220),
		"prompt_tokens_details": map[string]any{
			"cached_tokens": float64(13173),
		},
	}
	d := usageDetailFromMap(m)
	if d.CachedTokens != 0 {
		t.Fatalf("cached=%d want 0 (nested details are a different lane)", d.CachedTokens)
	}
	flat := map[string]any{"prompt_tokens": float64(500), "cached_tokens": float64(400)}
	if d := usageDetailFromMap(flat); d.CachedTokens != 400 {
		t.Fatalf("flat cached_tokens: cached=%d want 400", d.CachedTokens)
	}
}
