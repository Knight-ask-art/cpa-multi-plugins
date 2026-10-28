// tag_scrub.go — issue #30 output-side guard: strip the tag-block output
// format the plugin itself taught the model.
//
// Root cause chain (issue #30, reporter Misaka09982 + friend on DSH): since
// 0.9.26 the reasoning replay (injectReasoningInPlace, issue #5) folds every
// historical assistant turn's reasoning_content into content as a
// "<thought>\n…\n</thought>" block so it survives the gateway's field
// whitelist. deepseek-v4.1-flash imitates the taught shape: answers begin
// with raw <thought>/<analysis>/<summary> blocks that clients (Pi, DSH)
// render verbatim — "Pi 长任务" because long tasks mean a longer folded
// history and thus a stronger imitation prior. Pre-absorb builds (the
// "original author" line the reporter compares against) never taught the
// pattern, hence never leaked it.
//
// Removing the replay would resurrect issue #5 (the model loses its own
// prior chain of thought across turns). The fix is therefore output-side:
// recognize exactly the leading tag-block run the fold produces — plus the
// two drift variants the reporter saw and DeepSeek's native <think> — and
// drop it from the client-visible stream, on every executor path:
//
//	pumpStreamFrames            (async pump, live streaming)
//	aggregateSSEWithCollector   (sync fallback, live streaming)
//	aggregateCompletion         (non-stream fold)
//
// Deliberately conservative:
//   - Only a LEADING run of COMPLETE blocks (whitespace between allowed) is
//     removed — the taught pattern is "answer begins with the block". The
//     first real content byte ends scrubbing for good, so legitimate HTML
//     (<details><summary>…) and code fences are never touched.
//   - Fail-open: an unterminated block, a divergence, or the 1 MB hold cap
//     releases the buffer verbatim (pre-fix behavior) instead of eating the
//     answer or stalling the stream.
//   - Since 0.9.59 a mid-content / trailing block is stripped too, but only
//     under a stricter shape (midScan): the opening line is EXACTLY
//     "<thought>"/"<analysis>"/"<summary>"/"<think>" (≤3 leading spaces), it
//     follows a blank line, it sits outside a fenced code block, and the block
//     closes on an exactly-matching "</name>" line (a line ending with it also
//     works — its leading text is kept). This is the "一大段文字然后出现标签
//     <summary>" shape reported on deepseek-v4.1-flash; inline tags,
//     <details><summary>, single-line "<summary>x</summary>", indented code
//     and fenced samples all stay byte-for-byte. An unterminated block (or one
//     past the 16 KB body cap) is replayed verbatim, opening line included.
package main

import (
	"encoding/json"
	"sort"
	"strings"
)

// scrubTagNames are the tags stripped in the leading run: the three the
// reporter listed plus <think> (DeepSeek's native thinking marker — the
// most plausible drift target for the same model family).
var scrubTagNames = []string{"thought", "analysis", "summary", "think"}

// tagScrubHoldLimit caps the undecidable prefix buffer. A thinking block can
// legitimately run for tens of KB; anything past 1 MB without a decision is
// released verbatim (fail-open) so a hostile or broken upstream can neither
// stall the stream nor balloon memory.
const tagScrubHoldLimit = 1 << 20

// thoughtTagScrubber reassembles the leading region of one choice's content
// across chunk boundaries and decides byte-by-byte whether it is a run of
// strippable tag blocks or real content. Zero value is ready to use; one
// instance per choice per stream.
type thoughtTagScrubber struct {
	buf      string // held-back bytes not yet released (only while undecided)
	decided  bool   // true once real content started (or fail-open tripped) — pass-through forever
	scrubbed bool   // at least one block was removed (observability / tests)

	// v0.9.59 mid-content state (active once decided): strip a standalone
	// tag block that appears AFTER real content — the shape the reporter
	// described as "一大段文字然后出现标签<summary>". Same fail-open
	// philosophy, plus a fenced-code guard so HTML samples survive.
	inited      bool
	lineStart   bool   // next byte begins a line
	prevBlank   bool   // previous line was blank (block boundary)
	fence       string // active code-fence marker ("" = outside a fence)
	pending     string // bytes held while deciding the current line/block
	inBlock     bool   // holding a candidate block body
	blockName   string // tag name of the block being held
	blockOpen   string // the opening line, replayed verbatim on fail-open
	lineHasText bool   // current line already carried non-space text
}

func newThoughtTagScrubber() *thoughtTagScrubber {
	return &thoughtTagScrubber{inited: true, lineStart: true, prevBlank: true}
}

// ensureInit makes a zero-value scrubber behave like a fresh one.
func (s *thoughtTagScrubber) ensureInit() {
	if !s.inited {
		s.inited = true
		s.lineStart = true
		s.prevBlank = true
	}
}

// feed consumes one content fragment and returns the text safe to emit now.
// While undecided it may return "" (everything held back); once decided it is
// a pure pass-through with zero allocation.
func (s *thoughtTagScrubber) feed(fragment string) string {
	s.ensureInit()
	if s.decided {
		return s.midScan(fragment)
	}
	s.buf += fragment
	out, done := s.consume()
	if done {
		s.decided = true
		s.buf = ""
		return s.midScan(out)
	}
	if len(s.buf) > tagScrubHoldLimit {
		out := s.buf
		s.buf = ""
		s.decided = true
		return s.midScan(out)
	}
	return out
}

// flush ends the stream: any bytes still held are released verbatim. This is
// the fail-open path for an unterminated leading block (stream cut mid-
// thought, finish_reason=length) — the client sees the raw tail exactly as
// it would have pre-fix, instead of losing it.
func (s *thoughtTagScrubber) flush() string {
	s.ensureInit()
	if !s.decided {
		out := s.buf
		s.buf = ""
		s.decided = true
		return s.midScan(out) + s.midFlush()
	}
	return s.midFlush()
}

// consume strips complete leading tag blocks from s.buf and reports whether
// a decision was reached. Releasable bytes are returned only on decision —
// while undecided nothing is emitted, so the wire never shows a block we
// later decide to strip (SSE has no recall).
func (s *thoughtTagScrubber) consume() (string, bool) {
	b := s.buf
	for {
		j := 0
		for j < len(b) && isScrubSpace(b[j]) {
			j++
		}
		if j == len(b) {
			s.buf = b // compact: stripped blocks are gone for good
			// Whitespace so far — a tag may still open in the next chunk.
			return "", false
		}
		if b[j] != '<' {
			// Real content begins: the run is over, release everything
			// (including the leading whitespace) verbatim.
			return b, true
		}
		name, hdrLen, ambiguous := matchScrubTagOpen(b[j:])
		if ambiguous {
			s.buf = b // compact, then wait for more bytes
			return "", false
		}
		if name == "" {
			return b, true // '<' that opens none of our tags: real content
		}
		rest := b[j+hdrLen:]
		end := strings.Index(rest, "</"+name+">")
		if end < 0 {
			s.buf = b // inside an open block; keep buffering (cap guarded)
			return "", false
		}
		b = rest[end+len(name)+3:]
		s.scrubbed = true
		// Loop: consecutive blocks (whitespace-separated) are also stripped.
	}
}

func isScrubSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f'
}

// matchScrubTagOpen decides whether s (guaranteed to start with '<') opens
// one of scrubTagNames.
//   - name set, hdrLen = len("<name>"): exact open tag matched
//   - name "", ambiguous=false: diverged — real content
//   - ambiguous=true: more bytes needed ("<thou", "<thought" without '>', …)
func matchScrubTagOpen(s string) (name string, hdrLen int, ambiguous bool) {
	if len(s) < 2 {
		return "", 0, true // "<" alone — need one more byte to diverge
	}
	body := s[1:]
	for _, t := range scrubTagNames {
		if strings.HasPrefix(body, t) {
			if len(body) > len(t) {
				if body[len(t)] == '>' {
					return t, len(t) + 2, false // exact match
				}
				continue // "<thoughtX…" can never be "<thought>" — not it
			}
			return "", 0, true // "<thought" with the '>' byte pending
		}
		// Proper-prefix case: "<tho" is a prefix of "thought" — still ambiguous.
		if len(body) < len(t) && strings.HasPrefix(t, body) {
			return "", 0, true
		}
	}
	return "", 0, false
}

// midBlockHoldLimit caps how many bytes a candidate mid-content block may
// hold. A real summary/thought block is small; past this the hold is released
// verbatim (fail-open) so a hostile upstream cannot stall a stream or balloon
// memory.
const midBlockHoldLimit = 16 << 10

// midScan is the post-content scanner: it strips a *standalone* tag block —
// an opening line that is exactly "<thought>"/"<analysis>"/"<summary>"/"<think>"
// (small indentation tolerated), following a blank line, outside a fenced code
// block — together with its body, up to a line that is exactly "</name>" or
// ends with it. Everything else passes through byte-for-byte, and no byte is
// held longer than the few needed to classify one line (or one block candidate,
// capped by midBlockHoldLimit).
func (s *thoughtTagScrubber) midScan(text string) string {
	if text == "" {
		return ""
	}
	s.pending += text
	var out strings.Builder
	s.midProcess(&out)
	return out.String()
}

// midProcess drains as much of s.pending as it can classify right now.
func (s *thoughtTagScrubber) midProcess(out *strings.Builder) {
	for {
		if s.inBlock {
			if s.consumeBlock(out) {
				continue
			}
			return
		}
		if s.lineStart {
			if !s.decideLineStart(out) {
				return
			}
			continue
		}
		if !s.emitThroughNewline(out) {
			return
		}
	}
}

// midFlush releases whatever the mid scanner still holds (stream ended).
func (s *thoughtTagScrubber) midFlush() string {
	out := s.blockOpen + s.pending
	s.pending = ""
	s.blockOpen = ""
	s.inBlock = false
	s.blockName = ""
	s.lineStart = false
	s.lineHasText = true
	return out
}

// emitThroughNewline emits pending through its first newline (or all of it
// when no newline has arrived yet), keeping the per-line bookkeeping in sync.
// It returns true when a whole line was emitted and more bytes may follow.
func (s *thoughtTagScrubber) emitThroughNewline(out *strings.Builder) bool {
	nl := strings.IndexByte(s.pending, '\n')
	if nl < 0 {
		p := s.pending
		s.pending = ""
		out.WriteString(p)
		s.lineStart = false
		if strings.TrimSpace(p) != "" {
			s.lineHasText = true
		}
		return false
	}
	seg := s.pending[:nl]
	out.WriteString(seg)
	out.WriteByte('\n')
	s.pending = s.pending[nl+1:]
	if strings.TrimSpace(seg) != "" {
		s.lineHasText = true
	}
	s.prevBlank = !s.lineHasText
	s.lineHasText = false
	s.lineStart = true
	return true
}

// decideLineStart classifies the start of a line without releasing more than
// it must. It returns false when more bytes are needed to decide; the caller
// then holds them (bounded by the tag line's own length, a few bytes).
func (s *thoughtTagScrubber) decideLineStart(out *strings.Builder) bool {
	p := s.pending
	i := 0
	for i < len(p) && i < 4 && (p[i] == ' ' || p[i] == '\t') {
		i++
	}
	if i >= 4 {
		// Deep indentation: never a fence or a taught tag line (CommonMark
		// treats 4+ spaces as code). Release the line as ordinary content.
		return s.emitThroughNewline(out)
	}
	if i == len(p) {
		return false // still only indentation — hold
	}
	switch c := p[i]; {
	case c == '\n':
		return s.emitThroughNewline(out)
	case c == '\r':
		if len(p) < i+2 {
			return false // wait for the potential '\n' of CRLF
		}
		return s.emitThroughNewline(out)
	case c == '`' || c == '~':
		if len(p) < i+3 {
			return false
		}
		if p[i] == p[i+1] && p[i+1] == p[i+2] {
			tok := strings.Repeat(string(c), 3)
			out.WriteString(p[:i+3])
			s.pending = p[i+3:]
			if s.fence == "" {
				s.fence = tok
			} else if s.fence == tok {
				s.fence = ""
			}
			s.lineStart = false
			s.lineHasText = true
			return true
		}
		return s.emitThroughNewline(out)
	case c == '<' && s.prevBlank && s.fence == "":
		name, maybe := scrubCandidatePrefix(p[i:])
		if maybe {
			return false
		}
		if name == "" {
			return s.emitThroughNewline(out)
		}
		after := i + 1 + len(name) + 1 // index just past '>'
		if after >= len(p) {
			return false // need the byte after '>' to tell "<summary>" from "<summary>x"
		}
		rest := -1
		switch p[after] {
		case '\n':
			rest = after + 1
		case '\r':
			if after+1 >= len(p) {
				return false
			}
			if p[after+1] != '\n' {
				return s.emitThroughNewline(out)
			}
			rest = after + 2
		default:
			return s.emitThroughNewline(out)
		}
		s.pending = p[rest:]
		s.inBlock = true
		s.blockName = name
		s.blockOpen = p[:rest]
		s.lineStart = true
		s.prevBlank = true
		s.lineHasText = false
		return true
	default:
		return s.emitThroughNewline(out)
	}
}

// consumeBlock looks for the end of the held block. The block closes on a line
// that is exactly "</name>", or on a line ending with "</name>" (that line's
// leading text is kept, only the tag is dropped). Anything past the hold cap is
// released verbatim — fail-open, never truncate.
func (s *thoughtTagScrubber) consumeBlock(out *strings.Builder) bool {
	closeTag := "</" + s.blockName + ">"
	off := 0
	for {
		nl := strings.IndexByte(s.pending[off:], '\n')
		if nl < 0 {
			break
		}
		line := s.pending[off : off+nl]
		trimmed := strings.TrimRight(line, " \t\r")
		if trimmed == closeTag {
			s.pending = s.pending[off+nl+1:]
			s.endBlock()
			return true
		}
		if strings.HasSuffix(trimmed, closeTag) {
			prefix := trimmed[:len(trimmed)-len(closeTag)]
			out.WriteString(prefix)
			out.WriteByte('\n')
			s.pending = s.pending[off+nl+1:]
			s.endBlock()
			if strings.TrimSpace(prefix) != "" {
				s.lineHasText = true
				s.prevBlank = false
			}
			return true
		}
		off += nl + 1
	}
	if len(s.pending) > midBlockHoldLimit {
		out.WriteString(s.blockOpen)
		out.WriteString(s.pending)
		s.pending = ""
		s.blockOpen = ""
		s.inBlock = false
		s.blockName = ""
		s.lineStart = false
		s.lineHasText = true
		s.prevBlank = false
	}
	return false
}

func (s *thoughtTagScrubber) endBlock() {
	s.inBlock = false
	s.blockName = ""
	s.blockOpen = ""
	s.scrubbed = true
	s.lineStart = true
	s.prevBlank = true
	s.lineHasText = false
}

// scrubCandidatePrefix inspects the start of a line and reports whether it
// opens one of the scrub tags. maybe=true means more bytes are needed.
func scrubCandidatePrefix(s string) (name string, maybe bool) {
	i := 0
	for i < len(s) && i < 3 && s[i] == ' ' {
		i++
	}
	if i == len(s) {
		return "", true // indentation so far
	}
	if s[i] != '<' {
		return "", false
	}
	body := s[i+1:]
	for _, t := range scrubTagNames {
		if strings.HasPrefix(body, t) {
			if len(body) > len(t) {
				if body[len(t)] == '>' {
					return t, false
				}
				continue
			}
			return "", true // '>' byte still pending
		}
		if len(body) < len(t) && strings.HasPrefix(t, body) {
			return "", true // "<su" is a prefix of "summary"
		}
	}
	return "", false
}

// scrubTagBlocksOneShot is the non-stream variant: scrub a complete content
// string (aggregateCompletion). An unterminated leading block survives
// verbatim, mirroring the streaming fail-open policy.
func scrubTagBlocksOneShot(content string) string {
	if content == "" {
		return content
	}
	s := newThoughtTagScrubber()
	out := s.feed(content)
	return out + s.flush()
}

// scrubTagBlocksInChunk rewrites every choice's delta.content in one SSE
// frame through the per-choice scrubber held in state (created on demand,
// keyed by choice index). Returns the frame unchanged when no byte changed,
// so the common post-first-token case costs one decode + no re-encode.
func scrubTagBlocksInChunk(frame string, state map[int]*thoughtTagScrubber) string {
	var obj map[string]any
	if json.Unmarshal([]byte(frame), &obj) != nil {
		return frame
	}
	choices, ok := obj["choices"].([]any)
	if !ok {
		return frame
	}
	changed := false
	for _, c := range choices {
		choice, ok := c.(map[string]any)
		if !ok {
			continue
		}
		idx := 0
		if v, ok := choice["index"].(float64); ok {
			idx = int(v)
		}
		st := state[idx]
		if st == nil {
			st = newThoughtTagScrubber()
			state[idx] = st
		}
		delta, ok := choice["delta"].(map[string]any)
		if !ok {
			continue
		}
		content, ok := delta["content"].(string)
		if !ok {
			continue
		}
		out := st.feed(content)
		if out == content {
			continue
		}
		if out == "" {
			delete(delta, "content") // lets cleanChunkJSON drop a now-empty delta
		} else {
			delta["content"] = out
		}
		changed = true
	}
	if !changed {
		return frame
	}
	encoded, err := json.Marshal(obj)
	if err != nil {
		return frame
	}
	return string(encoded)
}

// syntheticContentFrameJSON renders a minimal completion-chunk frame carrying
// text for one choice — used to release scrubber tails (fail-open bytes) in
// the same wire shape the upstream used.
func syntheticContentFrameJSON(index int, text string) string {
	encoded, err := json.Marshal(map[string]any{
		"object": "chat.completion.chunk",
		"choices": []map[string]any{{
			"index": index,
			"delta": map[string]any{"content": text},
		}},
	})
	if err != nil {
		return ""
	}
	return string(encoded)
}

// scrubTailChunks drains every scrubber still holding bytes (stream ended
// mid-decision) and returns one cleaned, optionally SSE-framed chunk per
// choice, in index order. Empty when nothing was held.
func scrubTailChunks(state map[int]*thoughtTagScrubber, sseFramed bool) [][]byte {
	if len(state) == 0 {
		return nil
	}
	indexes := make([]int, 0, len(state))
	for i := range state {
		indexes = append(indexes, i)
	}
	sort.Ints(indexes)
	var out [][]byte
	for _, i := range indexes {
		tail := state[i].flush()
		if tail == "" {
			continue
		}
		frame := syntheticContentFrameJSON(i, tail)
		if frame == "" {
			continue
		}
		cleaned := cleanChunkJSON(frame)
		if cleaned == "" {
			continue
		}
		if sseFramed {
			cleaned = "data: " + cleaned
		}
		out = append(out, []byte(cleaned))
	}
	return out
}
