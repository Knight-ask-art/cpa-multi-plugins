package main

// queue_head_104_test.go — qoder 0.8.81: upstream 0.8.71/#67 folded onto this
// line. A ticket that reports queueCount == 0 is head-of-queue; the gate's
// boilerplate retryAfterSeconds must not cost a full minute. A ticket with no
// depth, or a JSON-null depth (upstream 0.8.72's review catch), keeps the
// quoted wait.

import (
	"testing"
	"time"
)

const (
	qhTicketEmpty  = `{"code":"10605","message":"{\"isQueued\":true,\"modelKey\":\"dfmodel\",\"queueCount\":0,\"queueType\":\"p3\",\"retryAfterSeconds\":30,\"serviceAvailable\":false,\"subCode\":\"RESOURCE_LIMIT\",\"waitTime\":30}","subCode":"RESOURCE_LIMIT"}`
	qhTicketDepth  = `{"code":"10605","message":"{\"isQueued\":true,\"modelKey\":\"dfmodel\",\"queueCount\":7,\"queueType\":\"p3\",\"retryAfterSeconds\":30,\"subCode\":\"RESOURCE_LIMIT\"}"}`
	qhTicketNone   = `{"code":"10605","message":"{\"isQueued\":true,\"modelKey\":\"dfmodel\",\"queueType\":\"p3\",\"retryAfterSeconds\":30,\"subCode\":\"RESOURCE_LIMIT\"}"}`
	qhTicketNull   = `{"code":"10605","message":"{\"isQueued\":true,\"modelKey\":\"dfmodel\",\"queueCount\":null,\"queueType\":\"p3\",\"retryAfterSeconds\":30,\"subCode\":\"RESOURCE_LIMIT\"}"}`
	qhTicketQuoted = `{"code":"10605","message":"{\"isQueued\":true,\"modelKey\":\"dfmodel\",\"queueCount\":\"0\",\"retryAfterSeconds\":30,\"subCode\":\"RESOURCE_LIMIT\"}"}`
)

func TestResourceLimitQueueDepth(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
		want int
		seen bool
	}{
		{"empty", qhTicketEmpty, 0, true},
		{"quoted zero", qhTicketQuoted, 0, true},
		{"real depth", qhTicketDepth, 7, true},
		{"absent", qhTicketNone, 0, false},
		{"null is not reported", qhTicketNull, 0, false},
		{"not json", "not json at all", 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, seen := resourceLimitQueueDepth(tc.body)
			if got != tc.want || seen != tc.seen {
				t.Fatalf("depth = (%d,%v), want (%d,%v)", got, seen, tc.want, tc.seen)
			}
		})
	}
}

func TestResourceLimitRetryAfterHeadOfQueue(t *testing.T) {
	if got := resourceLimitRetryAfter(qhTicketEmpty); got != resourceLimitEmptyQueueCooldown {
		t.Fatalf("empty-queue wait = %s, want %s", got, resourceLimitEmptyQueueCooldown)
	}
	// The short window must also pass the general clamp the cooldown table
	// applies; if the clamp floor were raised above it the pair would cool
	// for longer than intended.
	if resourceLimitEmptyQueueCooldown < resourceLimitRetryAfterMin {
		t.Fatalf("empty-queue cooldown %s is below the clamp floor", resourceLimitEmptyQueueCooldown)
	}
	for _, tc := range []struct {
		name string
		body string
	}{
		{"real depth keeps the quoted wait", qhTicketDepth},
		{"absent depth keeps the quoted wait", qhTicketNone},
		{"null depth keeps the quoted wait", qhTicketNull},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := resourceLimitRetryAfter(tc.body); got != 30*time.Second {
				t.Fatalf("wait = %s, want 30s", got)
			}
		})
	}
}
