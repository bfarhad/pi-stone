// Package store defines the persistence interface of the control plane. Implementations:
// memstore (tests and --dev) and pgstore (PostgreSQL). Every record carries tenant_id 'default'
// in v0.1 (a column in pgstore); there is no row-level security yet.
package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/bfarhad/pi-stone/internal/proto"
)

var (
	ErrNotFound = errors.New("not found")
	ErrConflict = errors.New("conflict")
	// ErrUnsupported is returned by a store that does not implement a method yet (usage in pgstore).
	ErrUnsupported = errors.New("not supported by this store")
)

// Job states.
const (
	JobQueued     = "queued"
	JobDispatched = "dispatched"
	JobRunning    = "running"
	JobSucceeded  = "succeeded"
	JobFailed     = "failed"
	JobRejected   = "rejected"
	JobExpired    = "expired"
	JobCancelled  = "cancelled"
)

// Recipe statuses.
const (
	RecipeDraft      = "draft"
	RecipeCandidate  = "candidate"
	RecipeVerified   = "verified"
	RecipeApproved   = "approved"
	RecipeDeprecated = "deprecated"
)

type Token struct {
	ID      string    `json:"id"`
	Name    string    `json:"name"`
	Hash    string    `json:"hash"` // hex SHA-256 of the token value
	Created time.Time `json:"created"`
	Revoked bool      `json:"revoked"`
	// Scopes limit the token to /mcp (mcp:read, mcp:propose, mcp:run). A token without scopes is an operator token
	// for the REST API and cannot use /mcp.
	Scopes []string `json:"scopes,omitempty"`
	// LastUsed is when the token last authenticated a request; written at most about once a minute.
	LastUsed time.Time `json:"last_used"`
}

type EnrollToken struct {
	ID       string            `json:"id"`
	Hash     string            `json:"hash"`
	Expires  time.Time         `json:"expires"`
	Created  time.Time         `json:"created"`
	UsesLeft int               `json:"uses_left"`
	Labels   map[string]string `json:"labels"`
	// Approval is "manual" when a host that enrolls with this token waits for an operator; empty means automatic.
	Approval string `json:"approval,omitempty"`
}

// AI run states.
const (
	AIRunQueued    = "queued"
	AIRunRunning   = "running" // handed to the agent
	AIRunSucceeded = "succeeded"
	AIRunFailed    = "failed"
	AIRunCancelled = "cancelled"
	AIRunExpired   = "expired"
)

// AI proposal states. A proposal is something pi asks to run on its own host: a recipe, a phase and
// parameters. A read recipe runs at once (Auto); anything else waits for an operator.
const (
	ProposalPending   = "pending"
	ProposalApproved  = "approved" // a job exists (JobID)
	ProposalRejected  = "rejected"
	ProposalCancelled = "cancelled" // the run ended first
)

type AIProposal struct {
	ID        string         `json:"id"`
	Recipe    string         `json:"recipe"`
	Version   int            `json:"version"` // pinned when proposed
	Phase     string         `json:"phase"`
	DryRun    bool           `json:"dry_run"`
	Params    map[string]any `json:"params,omitempty"` // never secrets: recipes with secret parameters are refused
	Reason    string         `json:"reason"`
	Status    string         `json:"status"` // recipe status when proposed
	State     string         `json:"state"`
	Auto      bool           `json:"auto"`
	JobID     string         `json:"job_id,omitempty"`
	DecidedBy string         `json:"decided_by,omitempty"`
	Created   time.Time      `json:"created"`
	Decided   time.Time      `json:"decided"`
	Expires   time.Time      `json:"expires"`
}

// An AI draft is a recipe the model wrote during a run. It never runs; an operator saves or discards it.
const (
	DraftPending   = "pending"
	DraftSaved     = "saved"
	DraftDiscarded = "discarded"
)

// PiSession is one interactive pi session reported by a host agent (metadata only).
type PiSession struct {
	HostID string `json:"host_id"`
	proto.PiSession
}

// PiTranscript is one fetched, redacted transcript of an interactive pi session. Kept 30 days, deleted with the host.
type PiTranscript struct {
	ID        string    `json:"id"`
	HostID    string    `json:"host_id"`
	User      string    `json:"user"`
	SessionID string    `json:"session_id"`
	CreatedBy string    `json:"created_by"`
	Created   time.Time `json:"created"`
	Done      time.Time `json:"done"`
	proto.PiTranscript
}

type AIDraft struct {
	ID           string    `json:"id"`
	Name         string    `json:"name"`
	YAML         string    `json:"yaml"`
	Reason       string    `json:"reason"`
	State        string    `json:"state"`
	SavedVersion int       `json:"saved_version,omitempty"`
	DecidedBy    string    `json:"decided_by,omitempty"`
	Created      time.Time `json:"created"`
	Decided      time.Time `json:"decided"`
}

// AIRun is one pi run on one host. The transcript (the pi records) is kept apart, see RunEvent.
type AIRun struct {
	ID        string          `json:"id"`
	HostID    string          `json:"host_id"`
	Prompt    string          `json:"prompt"`
	Model     string          `json:"model"`
	DraftOK   bool            `json:"recipe_draft,omitempty"` // the operator allowed recipe drafts for this run
	Free      bool            `json:"free,omitempty"`         // free mode: pi's proposals run without asking (ai.commands any)
	FreeBy    string          `json:"free_by,omitempty"`      // who turned free mode on (actor), for the audit of the jobs it makes
	State     string          `json:"state"`
	Reason    string          `json:"reason,omitempty"`
	CreatedBy string          `json:"created_by"`
	Created   time.Time       `json:"created"`
	Started   time.Time       `json:"started"`
	Ended     time.Time       `json:"ended"`
	Expires   time.Time       `json:"expires"`
	Proposals []AIProposal    `json:"proposals,omitempty"`
	Drafts    []AIDraft       `json:"drafts,omitempty"`
	Rejected  int             `json:"draft_rejected,omitempty"` // drafts the linter refused; the run is told to stop after a few
	Events    int             `json:"events"`                   // records stored
	Bytes     int             `json:"bytes"`                    // size of the stored records
	Truncated bool            `json:"truncated"`                // records were dropped at the size cap
	Envelope  *proto.Envelope `json:"envelope,omitempty"`       // the signed order until the agent takes it
}

type AIRunFilter struct {
	HostID string
	State  string
}

// RunEvent is one pi record of a run, numbered from 1.
type RunEvent struct {
	Seq    int             `json:"seq"`
	Time   time.Time       `json:"time"`
	Record json.RawMessage `json:"record"`
}

type Host struct {
	Seq      int64             `json:"seq"`
	ID       string            `json:"id"`
	Name     string            `json:"name"`
	Labels   map[string]string `json:"labels"`
	Facts    proto.Facts       `json:"facts"`
	LastSeen time.Time         `json:"last_seen"`
	Enrolled time.Time         `json:"enrolled"`
	Revoked  bool              `json:"revoked"`
	Notes    string            `json:"notes,omitempty"`
	// Pending: enrolled with a manual-approval token and not yet approved. It may poll but gets no jobs.
	Pending bool `json:"pending,omitempty"`
	// EnrolledVia is the id of the enroll token or install link the host used.
	EnrolledVia string `json:"enrolled_via,omitempty"`
	// Updates is the host's latest pending-updates list (agent 0.8.35 and later, apt hosts).
	Updates *proto.Updates `json:"updates,omitempty"`
	// Usage is the latest resource use the agent sent (agent 0.8.38 and later; Linux and macOS).
	Usage *proto.Usage `json:"usage,omitempty"`
}

type HostFilter struct {
	LabelKey    string
	LabelValue  string
	HasValue    bool   // false: any value for LabelKey
	EnrolledVia string // only hosts that enrolled with this token or link
}

type CellSum struct {
	ID     string `json:"id"`
	Sha256 string `json:"sha256"`
}

// RecipeVersion is immutable except Status.
type RecipeVersion struct {
	Name     string    `json:"name"`
	Kind     string    `json:"kind,omitempty"` // "Scaffold", or empty for a recipe
	Version  int       `json:"version"`        // assigned by the store
	Status   string    `json:"status"`
	Checksum string    `json:"checksum"` // of the normalized content; identical content maps to one version
	YAML     string    `json:"yaml"`
	Cells    []CellSum `json:"cells"`
	Created  time.Time `json:"created"`
}

type RecipeSummary struct {
	Name          string `json:"name"`
	LatestVersion int    `json:"latest_version"`
	Status        string `json:"status"`
	Kind          string `json:"kind,omitempty"` // of the latest version
}

type Transition struct {
	State string    `json:"state"`
	Time  time.Time `json:"time"`
}

type Job struct {
	Seq       int64             `json:"seq"`
	ID        string            `json:"id"`
	HostID    string            `json:"host_id"`
	Recipe    proto.RecipeRef   `json:"recipe"`
	Phase     string            `json:"phase"`
	State     string            `json:"state"`
	DryRun    bool              `json:"dry_run"`
	Params    map[string]string `json:"params"` // secrets already replaced by ***
	CreatedBy string            `json:"created_by"`
	Created   time.Time         `json:"created"`
	Expires   time.Time         `json:"expires"`
	History   []Transition      `json:"history"`
	Result    *proto.Result     `json:"result,omitempty"`
	// Wait is the job this one waits for (the previous step of a scaffold on this host). The job is
	// signed again with a fresh expiry when that one succeeded, and cancelled when it did not.
	Wait     string       `json:"wait,omitempty"`
	Scaffold *ScaffoldRef `json:"scaffold,omitempty"`
	// SandboxResult is reserved for the Business sandbox runner; always empty in Community.
	SandboxResult json.RawMessage `json:"sandbox_result,omitempty"`
	// Envelope holds the signed payload while queued. Secret parameter values live only here and
	// are wiped (set to nil) at dispatch.
	Envelope *proto.Envelope `json:"envelope,omitempty"`
}

// ScaffoldRef names the scaffold a job is a step of. Step counts from 1.
type ScaffoldRef struct {
	Name    string `json:"name"`
	Version int    `json:"version"`
	Step    int    `json:"step"`
	Steps   int    `json:"steps"`
}

type JobFilter struct {
	HostID string
	State  string
	Desc   bool // newest first; the cursor then lists jobs with a lower seq
}

type AuditEntry struct {
	Seq      int64           `json:"seq"`
	Time     time.Time       `json:"time"`
	Actor    string          `json:"actor"`
	Action   string          `json:"action"`
	Target   string          `json:"target"`
	Detail   json.RawMessage `json:"detail"`
	PrevHash string          `json:"prev_hash"`
	Hash     string          `json:"hash"`
}

// Usage is one LLM gateway request. Tokens are 0 when the upstream failed or sent no usage.
type Usage struct {
	Seq          int64     `json:"seq"`
	Time         time.Time `json:"time"`
	HostID       string    `json:"host_id"`
	RunID        string    `json:"run_id,omitempty"`
	User         string    `json:"user,omitempty"`
	Model        string    `json:"model"`
	InputTokens  int64     `json:"input_tokens"`
	OutputTokens int64     `json:"output_tokens"`
	Status       int       `json:"status"`
}

// User is a person who signs in with a password. Hash is "pbkdf2-sha256$rounds$salt$key" and is never returned by an API.
type User struct {
	ID      string    `json:"id"`
	Name    string    `json:"name"` // as typed; unique ignoring case
	Hash    string    `json:"hash"`
	Created time.Time `json:"created"`
	// LastUsed is when a session of the user last made a request; written at most about once a minute.
	LastUsed time.Time `json:"last_used"`
}

// Schedule runs a recipe on hosts later, once or every EveryMinutes. The server creates the jobs when Next is due,
// through the same path as POST /v1/jobs. The recipe version is pinned and the risk acknowledgement was given when
// the schedule was made. It never holds secret parameter values.
type Schedule struct {
	ID           string         `json:"id"`
	Name         string         `json:"name"`
	Recipe       string         `json:"recipe"`
	Version      int            `json:"version"`
	Hosts        []string       `json:"hosts"`
	AllHosts     bool           `json:"all_hosts,omitempty"` // run on every approved host that fits at run time (Hosts is empty)
	Phase        string         `json:"phase"`
	Params       map[string]any `json:"params,omitempty"`
	DryRun       bool           `json:"dry_run"`
	TTLSeconds   int            `json:"ttl_seconds"`
	AckRisk      bool           `json:"ack_risk"`
	AckVia       string         `json:"ack_via,omitempty"` // where the acknowledgement was given: dashboard, cli or api
	EveryMinutes int            `json:"every_minutes"`     // 0 = once
	Enabled      bool           `json:"enabled"`
	Next         time.Time      `json:"next"`
	Runs         int            `json:"runs"`
	LastRun      time.Time      `json:"last_run"`
	LastJobs     []string       `json:"last_jobs,omitempty"`
	LastError    string         `json:"last_error,omitempty"`
	CreatedBy    string         `json:"created_by"`
	Created      time.Time      `json:"created"`
}

// Session is a signed-in browser. Hash is the hex SHA-256 of the cookie value.
type Session struct {
	Hash    string    `json:"hash"`
	UserID  string    `json:"user_id"`
	Created time.Time `json:"created"`
	Expires time.Time `json:"expires"`
}

// Store is safe for concurrent use. Update* methods run fn atomically on the stored record; if fn
// returns an error nothing is written and that error is returned unchanged.
type Store interface {
	Close() error
	// Ping reports readiness: database reachable and migrations applied.
	Ping(ctx context.Context) error

	CreateToken(ctx context.Context, t Token) error
	TokenByHash(ctx context.Context, hash string) (Token, error) // ErrNotFound when unknown or revoked
	ListTokens(ctx context.Context) ([]Token, error)             // active tokens
	RevokeToken(ctx context.Context, id string) error
	RenameToken(ctx context.Context, id, name string) error        // ErrNotFound when unknown or revoked
	TouchToken(ctx context.Context, id string, at time.Time) error // sets LastUsed; ErrNotFound when unknown or revoked
	CountTokens(ctx context.Context) (int, error)                  // active tokens

	CreateEnrollToken(ctx context.Context, t EnrollToken) error
	// ConsumeEnrollToken atomically takes one use; ErrNotFound when unknown, expired or used up.
	ConsumeEnrollToken(ctx context.Context, hash string, now time.Time) (EnrollToken, error)
	ListEnrollTokens(ctx context.Context) ([]EnrollToken, error)
	DeleteEnrollToken(ctx context.Context, id string) error // ErrNotFound when unknown

	CreateHost(ctx context.Context, h Host) (Host, error) // assigns Seq
	GetHost(ctx context.Context, id string) (Host, error)
	ListHosts(ctx context.Context, f HostFilter, afterSeq int64, limit int) ([]Host, error)
	UpdateHost(ctx context.Context, id string, fn func(*Host) error) (Host, error)
	DeleteHost(ctx context.Context, id string) error // ErrNotFound when unknown; jobs keep the id

	// AI runs. ListAIRuns returns the newest first, at most limit. AIRunsByState lists runs in the given states, oldest first; it is cheap for open states (queued, running).
	CreateAIRun(ctx context.Context, r AIRun) error
	GetAIRun(ctx context.Context, id string) (AIRun, error)
	ListAIRuns(ctx context.Context, f AIRunFilter, limit int) ([]AIRun, error)
	AIRunsByState(ctx context.Context, hostID string, states ...string) ([]AIRun, error) // hostID "" = every host
	// PurgeAIRuns deletes ended runs (and their records) that ended before the given time. It returns how many.
	PurgeAIRuns(ctx context.Context, before time.Time) (int, error)
	UpdateAIRun(ctx context.Context, id string, fn func(*AIRun) error) (AIRun, error)
	// AppendRunEvents numbers and stores records after the run's last one, until the run holds
	// maxBytes; the rest is dropped and the run is marked truncated. It returns the stored count.
	AppendRunEvents(ctx context.Context, id string, now time.Time, recs []json.RawMessage, maxBytes int) (int, error)
	RunEvents(ctx context.Context, id string, afterSeq, limit int) ([]RunEvent, error)

	// AddRecipeVersion stores rv as the next version of rv.Name unless a version with the same
	// checksum exists; then that one is returned with created=false.
	AddRecipeVersion(ctx context.Context, rv RecipeVersion) (out RecipeVersion, created bool, err error)
	GetRecipeVersion(ctx context.Context, name string, version int) (RecipeVersion, error) // version 0 = latest
	ListRecipes(ctx context.Context, afterName string, limit int) ([]RecipeSummary, error)
	UpdateRecipeStatus(ctx context.Context, name string, version int, fn func(*RecipeVersion) error) (RecipeVersion, error)
	DeleteRecipe(ctx context.Context, name string) error // every version; ErrNotFound when there is none

	CreateJobs(ctx context.Context, jobs []Job) ([]Job, error) // all or none; assigns Seq
	GetJob(ctx context.Context, id string) (Job, error)
	ListJobs(ctx context.Context, f JobFilter, afterSeq int64, limit int) ([]Job, error)
	// JobsByState returns jobs in any of states, optionally for one host, oldest first.
	JobsByState(ctx context.Context, hostID string, states ...string) ([]Job, error)
	UpdateJob(ctx context.Context, id string, fn func(*Job) error) (Job, error)

	// AppendAudit serializes appends: build receives the last entry (nil when empty) and returns the
	// next one (seq, prev_hash and hash set by the caller). Entries are never updated or deleted.
	AppendAudit(ctx context.Context, build func(last *AuditEntry) (AuditEntry, error)) (AuditEntry, error)
	ListAudit(ctx context.Context, afterSeq int64, limit int) ([]AuditEntry, error)

	// AddUsage assigns Seq. Both usage methods return ErrUnsupported on stores without them.
	AddUsage(ctx context.Context, u Usage) (Usage, error)
	ListUsage(ctx context.Context, afterSeq int64, limit int) ([]Usage, error) // limit <= 0: all

	// Users and sessions: all return ErrUnsupported on stores without them (PostgreSQL for now).
	CreateUser(ctx context.Context, u User) error // ErrConflict when the name is taken (ignoring case)
	UserByName(ctx context.Context, name string) (User, error)
	GetUser(ctx context.Context, id string) (User, error)
	ListUsers(ctx context.Context) ([]User, error)
	UpdateUser(ctx context.Context, id string, fn func(*User) error) (User, error) // not for the name: use RenameUser
	RenameUser(ctx context.Context, id, name string) (User, error)                 // ErrNotFound, or ErrConflict when the name is taken (ignoring case)
	DeleteUser(ctx context.Context, id string) error                               // also deletes the user's sessions
	CountUsers(ctx context.Context) (int, error)

	// pi sessions on hosts: ErrUnsupported on stores without them (PostgreSQL for now). Put replaces records with the same
	// host, user and id and then keeps the max newest (by Last) of the host. Deleted with the host.
	PutPiSessions(ctx context.Context, hostID string, ss []proto.PiSession, max int) error
	ListPiSessions(ctx context.Context, hostID string) ([]PiSession, error) // newest first
	// PutPiTranscript first deletes transcripts created before purgeBefore, then stores t. Deleted with the host.
	PutPiTranscript(ctx context.Context, t PiTranscript, purgeBefore time.Time) error
	GetPiTranscript(ctx context.Context, hostID, id string) (PiTranscript, error)

	// Schedules: ErrUnsupported on stores without them (PostgreSQL for now).
	CreateSchedule(ctx context.Context, sc Schedule) error
	GetSchedule(ctx context.Context, id string) (Schedule, error)
	ListSchedules(ctx context.Context) ([]Schedule, error) // oldest first
	UpdateSchedule(ctx context.Context, id string, fn func(*Schedule) error) (Schedule, error)
	DeleteSchedule(ctx context.Context, id string) error
	CreateSession(ctx context.Context, s Session) error
	SessionByHash(ctx context.Context, hash string, now time.Time) (Session, error) // ErrNotFound when unknown or expired
	DeleteSession(ctx context.Context, hash string) error
	// DeleteUserSessions removes every session of the user except keepHash (empty keeps none).
	DeleteUserSessions(ctx context.Context, userID, keepHash string) error
	PurgeSessions(ctx context.Context, now time.Time) error
}

// Clone deep-copies a record through JSON so callers never alias store memory.
func Clone[T any](v T) T {
	var out T
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	if err := json.Unmarshal(b, &out); err != nil {
		panic(err)
	}
	return out
}
