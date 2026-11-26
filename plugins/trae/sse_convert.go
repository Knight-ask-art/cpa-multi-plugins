// sse_convert.go: SOLO SSE → OpenAI SSE real-time converter.
// Reads upstream SOLO SSE events and emits OpenAI-compatible SSE chunks.
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/mmqz/cpa-multi-plugins/plugins/trae/upstream"
)

// convertSOLOStreamToOpenAI reads SOLO SSE from r and emits OpenAI SSE chunks
// to the returned channel. Each emitted []byte is "data: {...}\n\n".
func convertSOLOStreamToOpenAI(r io.Reader, model string, onErr func(*upstream.SOLOStreamError)) <-chan []byte {
	ch := make(chan []byte, 32)
	go func() {
		defer close(ch)
		id := fmt.Sprintf("chatcmpl-%d", time.Now().UnixNano())
		created := time.Now().Unix()

		emit := func(obj map[string]any) {
			raw, _ := json.Marshal(obj)
			// v0.12.36: payload MUST be bare JSON — the host SSE-writer
			// frames every chunk as "data: %s\n\n" (openai_handlers.go),
			// so a pre-framed "data: {...}\n\n" payload reached clients as
			// "data: data: {...}" and strict OpenAI SSE clients
			// (deepseek-harness) died with "Unexpected token 'd' ... is
			// not valid JSON". Same contract as workbuddy's
			// pumpUpstreamStream (no prefix by default).
			ch <- raw
		}

		// Role chunk
		emit(map[string]any{
			"id": id, "object": "chat.completion.chunk", "created": created, "model": model,
			"choices": []any{map[string]any{"index": 0, "delta": map[string]any{"role": "assistant"}, "finish_reason": nil}},
		})

		br := bufio.NewReaderSize(r, 64*1024)
		var event, dataLine string
		var pendingUsage map[string]any
		sawDone := false

		for {
			line, err := br.ReadString('\n')
			line = strings.TrimRight(line, "\r\n")
			if line == "" && event != "" {
				ev, parseErr := upstream.ParseSOLOLine(event, dataLine)
				if parseErr == nil && ev != nil {
					switch ev.Event {
					case "output":
						delta := map[string]any{}
						if ev.Response != "" {
							delta["content"] = ev.Response
						}
						if ev.Reasoning != "" {
							delta["reasoning_content"] = ev.Reasoning
						}
						if len(ev.ToolCalls) > 0 && string(ev.ToolCalls) != "null" {
							var tc []map[string]any
							if json.Unmarshal(ev.ToolCalls, &tc) == nil {
								for _, call := range tc {
									if fc, ok := call["function_call"].(map[string]any); ok {
										call["function"] = fc
										delete(call, "function_call")
									}
									if fn, ok := call["function"].(map[string]any); ok {
										delete(fn, "namespace")
										delete(fn, "partial_arguments")
									}
								}
								delta["tool_calls"] = tc
							}
						}
						if len(delta) > 0 {
							emit(map[string]any{
								"id": id, "object": "chat.completion.chunk", "created": created, "model": model,
								"choices": []any{map[string]any{"index": 0, "delta": delta, "finish_reason": nil}},
							})
						}
					case "token_usage":
						pendingUsage = ev.Usage
					case "done":
						emit(map[string]any{
							"id": id, "object": "chat.completion.chunk", "created": created, "model": model,
							"choices": []any{map[string]any{"index": 0, "delta": map[string]any{}, "finish_reason": ev.FinishReason}},
						})
						if pendingUsage != nil {
							pt := getFloatVal(pendingUsage, "prompt_tokens")
							ct := getFloatVal(pendingUsage, "completion_tokens")
							tt := getFloatVal(pendingUsage, "total_tokens")
							if tt == 0 {
								tt = pt + ct
							}
							emit(map[string]any{
								"id": id, "object": "chat.completion.chunk", "created": created, "model": model,
								"choices": []any{},
								"usage":   cacheAlignedUsage(map[string]any{"prompt_tokens": int64(pt), "completion_tokens": int64(ct), "total_tokens": int64(tt)}, pendingUsage),
							})
						}
						sawDone = true
					case "error":
						se := &upstream.SOLOStreamError{Code: ev.ErrorCode, Msg: ev.ErrorMessage}
						if onErr != nil {
							onErr(se)
						}
						msg := soloStreamEventMsg(ev.ErrorCode, ev.ErrorMessage)
						emit(map[string]any{
							"id": id, "object": "chat.completion.chunk", "created": created, "model": model,
							"choices": []any{},
							"error":   map[string]any{"message": msg, "type": "api_error"},
						})
						sawDone = true
					}
				}
				event = ""
				dataLine = ""
			} else if strings.HasPrefix(line, "event:") {
				event = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
			} else if strings.HasPrefix(line, "data:") {
				dataLine = strings.TrimPrefix(line, "data:")
			}
			if err != nil {
				break
			}
		}
		// v0.12.36: no "data: [DONE]" here — the host appends the final
		// "data: [DONE]\n\n" itself when the chunk channel closes
		// (openai_handlers.go handleStreamResult); emitting our own made
		// clients see "data: data: [DONE]" / duplicate DONE markers.
		_ = sawDone // tracked for future use (e.g. conditional [DONE])
	}()
	return ch
}

// cacheAlignedUsage returns the OpenAI usage block for a SOLO/INTL
// token_usage event with the cache view aligned (workbuddy 0.9.61 parity).
// The upstream token_usage event carries every counter it knows under its own
// names; only cached_tokens / cache_read_input_tokens /
// prompt_tokens_details.cached_tokens are read by CPA's collectors (gjson
// Exists()), so a hit reported only under an upstream-native key (e.g.
// cached_tokens directly, or cache_read_input_tokens) must also appear there.
// Absent keys are filled, reported positive values are never overwritten, and
// a genuine miss stays empty — nothing is invented.
func cacheAlignedUsage(base, raw map[string]any) map[string]any {
	cached := firstPositive(raw, "cached_tokens", "cache_read_input_tokens", "prompt_cache_hit_tokens")
	if raw != nil {
		if d, ok := raw["prompt_tokens_details"].(map[string]any); ok && cached == 0 {
			cached = firstPositive(d, "cached_tokens")
		}
	}
	if cached == 0 {
		return base
	}
	base["cached_tokens"] = cached
	base["cache_read_input_tokens"] = cached
	base["prompt_tokens_details"] = map[string]any{"cached_tokens": cached}
	return base
}

// firstPositive returns the first positive count among keys, or 0. JSON
// numbers decode as float64; integer values (stringified or int64) are
// tolerated too.
func firstPositive(m map[string]any, keys ...string) int64 {
	if m == nil {
		return 0
	}
	for _, k := range keys {
		switch n := m[k].(type) {
		case float64:
			if n > 0 {
				return int64(n)
			}
		case float32:
			if n > 0 {
				return int64(n)
			}
		case int:
			if n > 0 {
				return int64(n)
			}
		case int64:
			if n > 0 {
				return n
			}
		}
	}
	return 0
}

func getFloatVal(m map[string]any, key string) float64 {
	if v, ok := m[key].(float64); ok {
		return v
	}
	return 0
}
