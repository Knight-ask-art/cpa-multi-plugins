// executor.go builds and sends the coding-plan chat traffic: OpenAI-format
// request bodies pass through to the provider's OpenAI-compatible gateway
// (api.z.ai / open.bigmodel.cn /chat/completions) with the ZCode identity +
// trace + V4 signing headers applied.
//
// Upstream contract notes (TriDefender/zcode-api):
//   - Coding-plan OpenAI upstream auth is `Authorization: Bearer {key}` where
//     {key} is the RESOLVED plan key ("{id}.{secret}") from auth_keyres.go.
//   - The LLM User-Agent carries the `ai-sdk/anthropic/3.0.81` SDK suffix.
//   - Trace headers attribute every model request: x-request-id,
//     x-zcode-session-type: main, x-zcode-trace-id, x-query-id, x-session-id.
//     Since 0.2.6 x-session-id names the CONVERSATION (conversationSessionID,
//     session_id.go) on both planes — BigModel's prompt cache follows it —
//     while x-query-id stays per-request; start-plan also carries
//     x-zcode-query-source: main_turn (0.2.4).
//   - The V4 signing gate decides per (origin, credential) whether Ed25519 +
//     PoW headers ride the request (signing.go); this layer just asks.
package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/google/uuid"
)

// startPlanAnthropicEndpoint is the start-plan gateway the live ZCode desktop
// client posts Anthropic messages to (the legacy OpenAI route
// /api/v1/zcode-plan/chat/completions 404s since the 2026-08-28 server-side
// rollout). Signing is exempt on this path (see signing.go). Var (not const)
// so tests can point it at an httptest server.
var startPlanAnthropicEndpoint = "https://zcode.z.ai/api/v1/zcode-plan/anthropic/v1/messages"

// chatRoute is one plan's upstream contract: where to POST, which header
// set to apply, and whether the upstream speaks Anthropic messages (start-
// plan) or OpenAI chat completions (coding-plan). The anthropic flag drives
// the request/response/SSE translation layer (anthropic.go / anthropic_sse.go).
// offPeakTicketID non-empty marks the off-peak ticketed lane (offpeak.go):
// the endpoint is the ticketed messages gateway, headers carry the plan-key
// + ticket identity, and failures get the lane's business-code treatment.
type chatRoute struct {
	endpoint        string
	anthropic       bool
	applyHeaders    func(*http.Request, *storedAuth, string)
	offPeakTicketID string
	// plane is the display identity of the upstream this route rides
	// (plane_track.go). Every construction site sets it; the dispatch sites
	// count a hit under it so the panel can show which channel actually
	// served the traffic.
	plane string
}

// routeFor resolves the chat route for one credential and model: start-plan
// accounts (and coding-plan accounts whose requested model is known to carry
// its entitlement on the JWT plane — plane.go) ride the zcode.z.ai anthropic
// gateway with the plan JWT; everything else rides the provider's
// OpenAI-compatible endpoint with the resolved plan key.
func routeFor(sa *storedAuth, model string) chatRoute {
	if sa.Auth.Plan == planStart || modelRidesStartPlane(sa, model) {
		return chatRoute{endpoint: startPlanAnthropicEndpoint, anthropic: true, applyHeaders: applyStartPlanChatHeaders, plane: planeJWTAnthropic}
	}
	if authProviderFor(sa) == providerBigmodel {
		return chatRoute{endpoint: chatEndpointFor(sa), applyHeaders: applyChatHeaders, plane: planeBigmodelCoding}
	}
	return chatRoute{endpoint: chatEndpointFor(sa), applyHeaders: applyChatHeaders, plane: planeZaiCoding}
}

// offPeakRouteFor builds the ticketed anthropic chat route (offpeak.go owns
// the header set; here only so routeFor and the lane live in one shape).
func offPeakRouteFor(sa *storedAuth, ticketID string) chatRoute {
	return chatRoute{
		endpoint:        offPeakMessagesEndpoint,
		anthropic:       true,
		applyHeaders:    func(req *http.Request, s *storedAuth, body string) { applyOffPeakChatHeaders(req, s, ticketID, body) },
		offPeakTicketID: ticketID,
		plane:           planeOffPeak,
	}
}

// chatEndpointFor returns the coding-plan OpenAI-compatible chat endpoint.
func chatEndpointFor(sa *storedAuth) string {
	if authProviderFor(sa) == providerBigmodel {
		return openAIBaseBigmodel + "/chat/completions"
	}
	return openAIBaseZai + "/chat/completions"
}

// buildChatBody prepares the upstream request body from the client's
// chat-completions payload: the model field is rewritten to the bare
// upstream model id and the stream flag is pinned per path (streaming pump
// forces stream=true; the non-stream path forces it off so the upstream
// returns a single JSON completion).
func buildChatBody(payload []byte, upstreamModel string, stream bool) (string, error) {
	if len(payload) == 0 {
		return "", fmt.Errorf("empty chat payload")
	}
	// Plugin-side content-gate scrubbing: rewrite the client's own trigger
	// phrases before the body is pinned for the upstream (see sanitize_prompt.go).
	payload = scrubPromptPayload(payload)
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(payload, &obj); err != nil {
		return "", fmt.Errorf("payload parse: %w", err)
	}
	modelJSON, _ := json.Marshal(upstreamModel)
	obj["model"] = modelJSON
	streamJSON, _ := json.Marshal(stream)
	obj["stream"] = streamJSON
	// Only ever lowers a ceiling the client already set; a body with none is
	// left for the upstream's own default (model_policy.go).
	clampBodyMaxTokens(obj)
	out, err := json.Marshal(obj)
	if err != nil {
		return "", err
	}
	return string(out), nil
}

// applyChatHeaders applies the full upstream header set for one coding-plan
// chat call: identity (g6n) + trace + auth + SDK UA suffix + V4 signing
// headers (via the signing manager's retry ladder in the send paths).
func applyChatHeaders(req *http.Request, sa *storedAuth, body string) {
	id := zcodeIdentity()
	req.Header.Set("Content-Type", "application/json")
	for k, v := range buildLlmIdentityHeaders(id) {
		req.Header.Set(k, v)
	}
	// v0.2.6 (magpie zcode 2b56b3b, #388): x-session-id is the CONVERSATION's
	// stable UUID — BigModel keys its prompt cache on it (3/12 turns hit with a
	// per-request fresh UUID, 24/24 with a stable one). The other trace
	// headers stay per-request: they name THIS request, not the conversation.
	applyTraceHeadersWithSession(req, id, conversationSessionIDWithPin([]byte(body), id, sa.Auth.DeviceMid))
	req.Header.Set("Authorization", "Bearer "+sa.Auth.AccessToken)
	ua := req.Header.Get("User-Agent")
	if ua != "" {
		req.Header.Set("User-Agent", ua+" "+llmSDKUserAgentSuffix)
	}
}

// applyTraceHeaders mirrors the client's attribution header set for
// coding-plan traffic: five UUID-attributed headers with session-type main.
func applyTraceHeaders(req *http.Request) {
	applyTraceHeadersWith(req, zcodeIdentity())
}

// applyTraceHeadersWith stamps the trace set with a fresh per-request session
// id — the pre-0.2.6 shape, kept for callers with no chat body to name a
// conversation from.
func applyTraceHeadersWith(req *http.Request, id identityConfigSnapshot) {
	applyTraceHeadersWithSession(req, id, firstNonEmpty(id.sessionID, uuid.NewString()))
}

// applyTraceHeadersWithSession stamps the trace set from an already-resolved
// identity snapshot with a caller-provided conversation session id.
//
// The other ids are fresh UUIDs in real traffic, so identity_trace_id has no
// default: a constant id across thousands of requests is a distinguisher no
// real client produces, and pinning one is only useful for reproducing a
// specific capture.
//
// x-session-id has a consumer beyond attribution: the V4 signing message binds
// to it (sessionIdFromRequest reads it back off the request), so the signer
// sees exactly the value conversationSessionID produced (or the
// identity_session_id pin). That stays self-consistent because the signer
// reads the header rather than generating its own.
func applyTraceHeadersWithSession(req *http.Request, id identityConfigSnapshot, sessionID string) {
	req.Header.Set("x-request-id", uuid.NewString())
	req.Header.Set("x-zcode-session-type", "main")
	req.Header.Set("x-zcode-trace-id", firstNonEmpty(id.traceID, uuid.NewString()))
	req.Header.Set("x-query-id", uuid.NewString())
	req.Header.Set("x-session-id", sessionID)
}

// sessionIdFromRequest extracts the x-session-id value — the signing message
// binds to it, so signing must read exactly the header the request carries.
func sessionIdFromRequest(req *http.Request) string {
	return strings.TrimSpace(req.Header.Get("x-session-id"))
}

// applyStartPlanChatHeaders applies the start-plan gateway's header set:
// identity (g6n) + the three-header trace subset (start-plan omits
// x-query-id — the client has no query context on this plane) +
// x-session-id (0.2.6: the conversation UUID, as the client sends on every
// zcode request) + x-zcode-query-source: main_turn (0.2.4, ZCode 3.16's
// model-request attribution) + `Authorization: Bearer {plan JWT}` + the
// required anthropic-version + the ai-sdk/anthropic UA suffix (bundle
// `Cm`/`k0o`: real anthropic-kind LLM requests arrive as
// `ZCode/{ver} ai-sdk/anthropic/3.0.81`).
//
// The set is whitelist-by-construction (every header is Set explicitly, the
// request is built fresh), so nothing an agent sent can ride through, and the
// endpoint is a fixed const with no query string.
func applyStartPlanChatHeaders(req *http.Request, sa *storedAuth, body string) {
	id := zcodeIdentity()
	req.Header.Set("Content-Type", "application/json")
	for k, v := range buildLlmIdentityHeaders(id) {
		req.Header.Set(k, v)
	}
	req.Header.Set("x-request-id", uuid.NewString())
	req.Header.Set("x-zcode-session-type", "main")
	req.Header.Set("x-zcode-trace-id", firstNonEmpty(id.traceID, uuid.NewString()))
	req.Header.Set("x-session-id", conversationSessionIDWithPin([]byte(body), id, sa.Auth.DeviceMid))
	req.Header.Set("x-zcode-query-source", "main_turn")
	req.Header.Set("Authorization", "Bearer "+sa.Auth.JWT)
	req.Header.Set("anthropic-version", anthropicVersion)
	ua := req.Header.Get("User-Agent")
	if ua != "" {
		req.Header.Set("User-Agent", ua+" "+llmSDKUserAgentSuffix)
	}
}
