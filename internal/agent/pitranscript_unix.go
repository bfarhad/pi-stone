//go:build !windows

package agent

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"regexp"
	"strings"

	"github.com/bfarhad/pi-stone/internal/proto"
)

const (
	piMaxRecord     = 256 << 10 // a longer record is replaced by a marker
	piMaxTranscript = 4 << 20   // records per upload; the rest is cut with a marker
	piRedacted      = "[redacted]"
)

var (
	// JSON fields whose string value is dropped.
	piSecretField = regexp.MustCompile(`(?i)key|token|secret|passw(or)?d|authorization`)
	// Secrets inside any string. Order matters: PEM blocks first, so their lines are not matched again.
	piSecretText = []*regexp.Regexp{
		regexp.MustCompile(`-----BEGIN[A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END[A-Z ]*PRIVATE KEY-----|$)`),
		regexp.MustCompile(`(?i)\bauthorization\s*[:=]\s*(?:(?:bearer|basic)\s+)?[A-Za-z0-9._~+/=-]+`),
		regexp.MustCompile(`(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{16,}`),
		regexp.MustCompile(`\bBasic\s+[A-Za-z0-9+/]{12,}={0,2}`),
		regexp.MustCompile(`\b(?:sk-|gh[pousr]_|github_pat_|glpat-|xox[a-z]-|AKIA)[A-Za-z0-9_-]{8,}`),
		regexp.MustCompile(`://[^/\s:@]+:[^/\s@]+@`), // user:password@ in a URL
	}
	// NAME=value, NAME: value or "NAME": "value" (JSON printed by a tool) where the name looks like a secret; the name stays.
	piSecretPair = regexp.MustCompile(`(?i)\b([A-Za-z0-9_.-]*(?:key|token|secret|passw(?:or)?d)[A-Za-z0-9_.-]*)("?\s*[=:]\s*)("[^"]*"|'[^']*'|[^\s"',;]+)`)
)

// readTranscript reads one session file with the safe-read rules of the inventory and redacts it.
func readTranscript(pf piFile, sid string) proto.PiTranscript {
	r, err := os.OpenRoot(pf.Home)
	if err != nil {
		return proto.PiTranscript{Error: "session file not readable"}
	}
	defer r.Close()
	f, _ := (&piHome{r: r, uid: pf.UID, warn: map[string]bool{}}).open(pf.Rel)
	if f == nil {
		return proto.PiTranscript{Error: "session file not readable"}
	}
	defer f.Close()
	return buildTranscript(f, sid)
}

// buildTranscript turns session JSONL into redacted records. The first record must be the header of sid,
// so a file swapped since the scan is not sent.
func buildTranscript(rd io.Reader, sid string) proto.PiTranscript {
	var t proto.PiTranscript
	marker := func(note string) json.RawMessage {
		b, _ := json.Marshal(map[string]string{"type": "pi-stone", "note": note})
		return b
	}
	br := bufio.NewReaderSize(io.LimitReader(rd, piMaxSessionRead), 64<<10)
	size, first := 0, true
	for {
		line, err := readLine(br, piMaxRecord)
		var rec json.RawMessage
		switch {
		case errors.Is(err, errLineTooLong):
			rec = marker("record over 256 KiB left out")
		case len(bytes.TrimSpace(line)) > 0:
			var v any
			dec := json.NewDecoder(bytes.NewReader(line))
			dec.UseNumber()
			if dec.Decode(&v) != nil {
				rec = marker("record is not JSON, left out")
				break
			}
			if first {
				h, _ := v.(map[string]any)
				if h["type"] != "session" || h["id"] != sid {
					return proto.PiTranscript{Error: "session file changed"}
				}
			}
			rec, _ = json.Marshal(redact(v, &t.Redactions))
		}
		if rec != nil {
			if first && errors.Is(err, errLineTooLong) {
				return proto.PiTranscript{Error: "session file changed"}
			}
			first = false
			if size+len(rec)+1 > piMaxTranscript {
				t.Truncated = true
				t.Records = append(t.Records, marker("transcript cut at 4 MiB"))
				return t
			}
			t.Records, size = append(t.Records, rec), size+len(rec)+1
		}
		if err != nil && !errors.Is(err, errLineTooLong) {
			break
		}
	}
	if first {
		return proto.PiTranscript{Error: "session file is empty"}
	}
	return t
}

// redact replaces secrets in decoded JSON and counts them. Best effort: the dashboard says so.
func redact(v any, n *int) any {
	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			if s, ok := e.(string); ok && s != "" && s != piRedacted && piSecretField.MatchString(k) {
				x[k] = piRedacted
				*n++
			} else {
				x[k] = redact(e, n)
			}
		}
	case []any:
		for i := range x {
			x[i] = redact(x[i], n)
		}
	case string:
		return redactText(x, n)
	}
	return v
}

func redactText(s string, n *int) string {
	for _, re := range piSecretText {
		s = re.ReplaceAllStringFunc(s, func(string) string { *n++; return piRedacted })
	}
	return piSecretPair.ReplaceAllStringFunc(s, func(m string) string {
		p := piSecretPair.FindStringSubmatch(m)
		if strings.Trim(p[3], `"'`) == piRedacted {
			return m
		}
		*n++
		return p[1] + p[2] + piRedacted
	})
}
