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
	"slices"
	"time"

	"github.com/bfarhad/pi-stone/internal/proto"
)

const (
	piMaxSessionRead = 64 << 20 // bytes read per session file; the rest marks the record partial
	piMaxLine        = 4 << 20  // longer lines (big tool output) are skipped and mark the record partial
)

var piSessionID = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// piLine holds only the fields metadata needs. Message text, tool arguments and output are never decoded.
type piLine struct {
	Type      string   `json:"type"`
	ID        string   `json:"id"`
	Timestamp string   `json:"timestamp"`
	Cwd       string   `json:"cwd"`
	Name      string   `json:"name"`
	ModelID   string   `json:"modelId"`
	Usage     *piUsage `json:"usage"`
	Message   *struct {
		Role    string          `json:"role"`
		Model   string          `json:"model"`
		Usage   *piUsage        `json:"usage"`
		Content json.RawMessage `json:"content"`
	} `json:"message"`
}

type piUsage struct {
	Input  int64 `json:"input"`
	Output int64 `json:"output"`
	Cost   struct {
		Total float64 `json:"total"`
	} `json:"cost"`
}

// parsePiSession reads the metadata of one session file with the safe-read rules of the inventory.
func parsePiSession(pf piFile) (proto.PiSession, bool) {
	r, err := os.OpenRoot(pf.Home)
	if err != nil {
		return proto.PiSession{}, false
	}
	defer r.Close()
	h := &piHome{r: r, uid: pf.UID, warn: map[string]bool{}}
	f, fi := h.open(pf.Rel)
	if f == nil {
		return proto.PiSession{}, false
	}
	defer f.Close()
	s := proto.PiSession{User: pf.User, Tools: map[string]int{}}
	s.Partial = fi.Size() > piMaxSessionRead
	last := time.Time{}
	addModel := func(m string) {
		if m = cut(m, 100); m != "" && len(s.Models) < 8 && !slices.Contains(s.Models, m) {
			s.Models = append(s.Models, m)
		}
	}
	addUsage := func(u *piUsage) {
		if u != nil {
			s.Input, s.Output, s.Cost = s.Input+max(0, u.Input), s.Output+max(0, u.Output), s.Cost+max(0, u.Cost.Total)
		}
	}
	br := bufio.NewReaderSize(io.LimitReader(f, piMaxSessionRead), 64<<10)
	first := true
	for {
		line, err := readLine(br, piMaxLine)
		if errors.Is(err, errLineTooLong) {
			s.Partial = true
			s.Entries++
			continue
		}
		if len(bytes.TrimSpace(line)) > 0 {
			var l piLine
			if json.Unmarshal(line, &l) != nil {
				s.Partial = true
			} else if first && l.Type == "session" {
				s.ID, s.Cwd = l.ID, cut(l.Cwd, 512)
				if t, e := time.Parse(time.RFC3339Nano, l.Timestamp); e == nil {
					s.Created = t.UTC().Format(time.RFC3339)
				}
			} else {
				s.Entries++
				if t, e := time.Parse(time.RFC3339Nano, l.Timestamp); e == nil && t.After(last) {
					last = t
				}
				switch l.Type {
				case "session_info":
					s.Name = cut(l.Name, 200)
				case "model_change":
					addModel(l.ModelID)
				case "usage", "compaction", "branch_summary":
					addUsage(l.Usage)
				case "message":
					if m := l.Message; m != nil && m.Role == "assistant" {
						addModel(m.Model)
						addUsage(m.Usage)
						var blocks []struct{ Type, Name string }
						if json.Unmarshal(m.Content, &blocks) == nil {
							for _, b := range blocks {
								if b.Type == "toolCall" {
									n := cut(b.Name, 64)
									if _, ok := s.Tools[n]; !ok && len(s.Tools) >= 32 {
										n = "other"
									}
									s.Tools[n]++
								}
							}
						}
					}
				}
			}
			first = false
		}
		if err != nil {
			break
		}
	}
	if !piSessionID.MatchString(s.ID) {
		return proto.PiSession{}, false // no valid header: not a session file
	}
	if !last.IsZero() {
		s.Last = last.UTC().Format(time.RFC3339)
	} else {
		s.Last = s.Created
	}
	if len(s.Tools) == 0 {
		s.Tools = nil
	}
	return s, true
}

var errLineTooLong = errors.New("line too long")

// readLine returns the next line without its LF. A line over max is skipped to its end and reported as
// errLineTooLong. At the end of input it returns the last line and io.EOF.
func readLine(br *bufio.Reader, max int) ([]byte, error) {
	var buf []byte
	for {
		chunk, err := br.ReadSlice('\n')
		if len(buf)+len(chunk) > max {
			for errors.Is(err, bufio.ErrBufferFull) { // drop the rest of the line; a following read sees EOF
				_, err = br.ReadSlice('\n')
			}
			return nil, errLineTooLong
		}
		buf = append(buf, chunk...)
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		return bytes.TrimSuffix(buf, []byte("\n")), err
	}
}
