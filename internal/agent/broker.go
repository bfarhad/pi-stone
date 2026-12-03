package agent

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/bfarhad/pi-stone/internal/proto"
	"github.com/bfarhad/pi-stone/internal/sign"
)

// Rejection reasons, as in the agent-channel spec.
const (
	ReasonBadSignature = "bad signature"
	ReasonWrongHost    = "wrong host"
	ReasonNotYetValid  = "not yet valid"
	ReasonExpired      = "expired"
	ReasonReplay       = "replay"
	ReasonHashMismatch = "cell hash mismatch"
	ReasonRisk         = "risk not allowed"
	ReasonRuntime      = "runtime not supported"
	ReasonDryRunFirst  = "dry run required first"
	ReasonBadParam     = "bad parameter name"
	ReasonBadPayload   = "bad payload"
)

const clockSkew = 60 * time.Second

func orDiscard(l *slog.Logger) *slog.Logger {
	if l == nil {
		return slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return l
}

// Broker is the local policy broker: it decides whether a signed job may run.
type Broker struct {
	HostID  string
	Pub     ed25519.PublicKey
	Policy  Policy
	Seen    *SeenStore
	Now     func() time.Time
	Runtime func(rt string) bool // is this runtime available on this host? nil = yes

	dryRunDone map[string]bool // recipe@version -> a dry run was accepted (require_dry_run_first); memory only
}

// Rejection says why a job must not run. Detail is for the operator and never contains param values.
type Rejection struct{ Reason, Detail string }

func (r *Rejection) Error() string { return r.Reason + ": " + r.Detail }

var paramName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// RouteID extracts job_id from an UNVERIFIED payload, only to know where to post a rejection.
func RouteID(payload []byte) string {
	var p struct {
		JobID string `json:"job_id"`
	}
	if json.Unmarshal(payload, &p) != nil || p.JobID == "" || len(p.JobID) > 128 {
		return ""
	}
	return p.JobID
}

// routeRunID is RouteID for a run order.
func routeRunID(payload []byte) string {
	var p struct {
		RunID string `json:"run_id"`
	}
	if json.Unmarshal(payload, &p) != nil || p.RunID == "" || len(p.RunID) > 128 {
		return ""
	}
	return p.RunID
}

// routeFetchID is RouteID for a pi transcript fetch order.
func routeFetchID(payload []byte) string {
	var p struct {
		FetchID string `json:"fetch_id"`
	}
	if json.Unmarshal(payload, &p) != nil || p.FetchID == "" || len(p.FetchID) > 128 {
		return ""
	}
	return p.FetchID
}

func normRuntime(r string) string {
	if r == "python3" {
		return "python"
	}
	return r
}

// Verify runs the checks in the contract order: signature over the exact bytes, host id,
// validity window with 60 s skew, replay (persisted), cell hashes, local policy.
// It returns the parsed payload only when everything passed. The job id is marked seen as
// soon as the window check passes, so a job that is rejected later cannot be replayed either.
func (b *Broker) Verify(env proto.Envelope) (*proto.JobPayload, *Rejection) {
	rej := func(reason, f string, a ...any) (*proto.JobPayload, *Rejection) {
		return nil, &Rejection{reason, fmt.Sprintf(f, a...)}
	}
	if !sign.Verify(b.Pub, env.Payload, env.Signature) {
		return rej(ReasonBadSignature, "signature does not verify")
	}
	var p proto.JobPayload
	if err := json.Unmarshal(env.Payload, &p); err != nil || p.JobID == "" {
		return rej(ReasonBadPayload, "payload is not a job")
	}
	if p.HostID != b.HostID {
		return rej(ReasonWrongHost, "job is addressed to another host")
	}
	now := b.Now()
	if now.Add(clockSkew).Before(p.NotBefore) {
		return rej(ReasonNotYetValid, "not_before is in the future")
	}
	if !now.Add(-clockSkew).Before(p.Expires) {
		return rej(ReasonExpired, "job expired at %s", p.Expires.Format(time.RFC3339))
	}
	added, err := b.Seen.Add(p.JobID, p.Expires)
	if err != nil {
		return rej(ReasonBadPayload, "job id: %v", err)
	}
	if !added {
		return rej(ReasonReplay, "job id already seen")
	}
	for _, c := range p.Cells {
		if sign.CellSHA256(c.Source) != strings.ToLower(c.Sha256) {
			return rej(ReasonHashMismatch, "cell %s", c.ID)
		}
	}
	if !slices.Contains(b.Policy.AllowRisks, p.Risk) {
		return rej(ReasonRisk, "risk %q, policy allows %v", p.Risk, b.Policy.AllowRisks)
	}
	for k := range p.Params {
		if !paramName.MatchString(k) {
			return rej(ReasonBadParam, "%q", k)
		}
	}
	for _, c := range SelectCells(&p) {
		rt := normRuntime(c.Runtime)
		if !slices.ContainsFunc(b.Policy.AllowRuntimes, func(a string) bool { return normRuntime(a) == rt }) ||
			!supportedRuntime(rt) || (b.Runtime != nil && !b.Runtime(rt)) {
			return rej(ReasonRuntime, "cell %s: %s", c.ID, c.Runtime)
		}
	}
	key := fmt.Sprintf("%s@%d", p.Recipe.Name, p.Recipe.Version)
	if b.Policy.RequireDryRunFirst && p.Phase == "apply" && !p.DryRun && !b.dryRunDone[key] {
		return rej(ReasonDryRunFirst, "no dry run of %s seen", key)
	}
	if p.DryRun {
		if b.dryRunDone == nil {
			b.dryRunDone = map[string]bool{}
		}
		b.dryRunDone[key] = true
	}
	return &p, nil
}

func supportedRuntime(rt string) bool { return rt == "bash" || rt == "powershell" || rt == "python" }

func osMatches(os []string) bool {
	if len(os) == 0 {
		return true
	}
	return slices.ContainsFunc(os, func(o string) bool {
		o = strings.ToLower(o)
		return o == runtime.GOOS || (runtime.GOOS == "darwin" && o == "macos")
	})
}

// SelectCells returns the cells to run, in payload order: cells of the requested phase for
// this OS. On a dry run of phase apply, when the recipe has check cells for this OS, those
// run instead (nothing is changed).
func SelectCells(p *proto.JobPayload) []proto.Cell {
	pick := func(phase string) (out []proto.Cell) {
		for _, c := range p.Cells {
			if c.Phase == phase && osMatches(c.OS) {
				out = append(out, c)
			}
		}
		return
	}
	if p.DryRun && p.Phase == "apply" {
		if cs := pick("check"); len(cs) > 0 {
			return cs
		}
	}
	return pick(p.Phase)
}

// VerifyRun checks a signed AI run order: signature over the exact bytes, host id, validity window
// and replay. The AI policy (enabled, models) is applied by the caller.
func (b *Broker) VerifyRun(env proto.Envelope) (*proto.RunPayload, *Rejection) {
	rej := func(reason, f string, a ...any) (*proto.RunPayload, *Rejection) {
		return nil, &Rejection{reason, fmt.Sprintf(f, a...)}
	}
	if !sign.Verify(b.Pub, env.Payload, env.Signature) {
		return rej(ReasonBadSignature, "signature does not verify")
	}
	var p proto.RunPayload
	if err := json.Unmarshal(env.Payload, &p); err != nil || p.RunID == "" || p.Prompt == "" {
		return rej(ReasonBadPayload, "payload is not a run")
	}
	if p.HostID != b.HostID {
		return rej(ReasonWrongHost, "run is addressed to another host")
	}
	now := b.Now()
	if now.Add(clockSkew).Before(p.NotBefore) {
		return rej(ReasonNotYetValid, "not_before is in the future")
	}
	if !now.Add(-clockSkew).Before(p.Expires) {
		return rej(ReasonExpired, "run expired at %s", p.Expires.Format(time.RFC3339))
	}
	if r := b.fresh(p.RunID, p.Expires); r != nil {
		return nil, r
	}
	return &p, nil
}

// VerifyFetch checks a pi transcript fetch order like VerifyRun: signature, host, window, replay.
func (b *Broker) VerifyFetch(env proto.Envelope) (*proto.PiFetchPayload, *Rejection) {
	rej := func(reason, f string, a ...any) (*proto.PiFetchPayload, *Rejection) {
		return nil, &Rejection{reason, fmt.Sprintf(f, a...)}
	}
	if !sign.Verify(b.Pub, env.Payload, env.Signature) {
		return rej(ReasonBadSignature, "signature does not verify")
	}
	var p proto.PiFetchPayload
	if err := json.Unmarshal(env.Payload, &p); err != nil || p.FetchID == "" || p.User == "" || p.SessionID == "" {
		return rej(ReasonBadPayload, "payload is not a fetch")
	}
	if p.HostID != b.HostID {
		return rej(ReasonWrongHost, "fetch is addressed to another host")
	}
	now := b.Now()
	if now.Add(clockSkew).Before(p.NotBefore) {
		return rej(ReasonNotYetValid, "not_before is in the future")
	}
	if !now.Add(-clockSkew).Before(p.Expires) {
		return rej(ReasonExpired, "fetch expired at %s", p.Expires.Format(time.RFC3339))
	}
	if r := b.fresh(p.FetchID, p.Expires); r != nil {
		return nil, r
	}
	return &p, nil
}

// fresh records an order id and rejects one seen before.
func (b *Broker) fresh(id string, expires time.Time) *Rejection {
	added, err := b.Seen.Add(id, expires)
	if err != nil {
		return &Rejection{ReasonBadPayload, fmt.Sprintf("order id: %v", err)}
	}
	if !added {
		return &Rejection{ReasonReplay, "order id already seen"}
	}
	return nil
}
