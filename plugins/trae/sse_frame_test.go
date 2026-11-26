// sse_frame_test.go — 2026-10-17: 锁定"按客户端类型分帧"这一层。
//
// 背景（详见 main.go 里 clientNeedsSSEFrame 的注释）：宿主把插件 chunk 送出去
// 之前有两条路——原生 OpenAI 端点由宿主自己套 data: 前缀，跨格式客户端（Claude
// Code 走 /v1/messages）则由 sdktranslator.TranslateStream 的响应转换器消费，而
// OpenAI→Claude 的流式转换器会丢掉一切不带 data: 前缀的帧
// (translator/openai/claude/openai_claude_response.go:129)。trae 之前一律发裸
// JSON，于是 Claude Code 下整条流静默变空（只剩 message_delta + message_stop），
// 文本和 tool_use 全丢——表现就是"完全不会调用工具"。同仓库的 workbuddy /
// qoder / mimo / zcode 四个插件本来就有这层判断。
//
// 这个测试锁两件事：分帧判断本身，以及分帧不改动入参切片。
package main

import (
	"bytes"
	"testing"
)

const bareChunk = `{"id":"chatcmpl-1","choices":[{"delta":{"content":"你好"}}]}`

func TestClientNeedsSSEFrameForAnthropicClients(t *testing.T) {
	// Claude Code 的 /v1/messages：宿主走转换器，必须自带 data: 前缀。
	for _, path := range []string{"/v1/messages", "/v1/messages?beta=true", "/v1/responses", "/v1beta/models/x:generateContent"} {
		if !clientNeedsSSEFrame(map[string]any{"request_path": path}) {
			t.Errorf("%s: 跨格式客户端必须分帧，否则整条流会被转换器丢空", path)
		}
	}
}

func TestClientNeedsSSEFrameForNativeOpenAI(t *testing.T) {
	// 原生 OpenAI 端点：宿主 chat-completions writer 自己套壳，插件必须给裸
	// JSON，再套一层就成了 data: data: {...}（v0.12.36 的回归）。
	for _, path := range []string{"/v1/chat/completions", "/v1/completions", "/V1/Chat/Completions"} {
		if clientNeedsSSEFrame(map[string]any{"request_path": path}) {
			t.Errorf("%s: 原生 OpenAI 路径不得分帧，否则客户端收到 data: data:", path)
		}
	}
}

func TestClientNeedsSSEFrameDefaultsToFraming(t *testing.T) {
	// metadata 缺失时按"要翻译"处理：原生 OpenAI 路径总会带 request_path，
	// 而 Claude 路径少补一次前缀就是整条流变空——两种错的代价不对称。
	for _, md := range []map[string]any{nil, {}, {"request_path": ""}, {"request_path": 42}} {
		if !clientNeedsSSEFrame(md) {
			t.Errorf("metadata=%v: 缺 request_path 时应按需要分帧处理", md)
		}
	}
}

func TestSSEFrameChunk(t *testing.T) {
	chunk := []byte(bareChunk)
	framed := sseFrameChunk(map[string]any{"request_path": "/v1/messages"}, chunk)
	if !bytes.HasPrefix(framed, []byte("data: ")) {
		t.Fatalf("Claude 客户端的分帧结果必须以 data: 开头，got %q", framed)
	}
	if got := string(framed[len("data: "):]); got != bareChunk {
		t.Fatalf("前缀之后必须逐字节等于原 chunk，got %q", got)
	}
	if string(chunk) != bareChunk {
		t.Fatalf("分帧不得改动入参切片，got %q", chunk)
	}

	raw := sseFrameChunk(map[string]any{"request_path": "/v1/chat/completions"}, chunk)
	if !bytes.Equal(raw, chunk) {
		t.Fatalf("原生 OpenAI 路径必须原样透传，got %q", raw)
	}
}
