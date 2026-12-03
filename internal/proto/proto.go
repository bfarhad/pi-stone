// Package proto holds the wire types shared by pi-stone (server), pi-stone-agent (agent) and pi-stonectl.
// Contract: the v0.1 agent-channel, enrollment and jobs specs.
package proto

import (
	"encoding/json"
	"time"
)

// Cell is one executable unit of a recipe, as carried inside a signed job.
// Sha256 is the lowercase hex SHA-256 of Source.
type Cell struct {
	ID      string   `json:"id"`
	Runtime string   `json:"runtime"` // bash | powershell | python | typescript
	OS      []string `json:"os"`      // linux | windows
	Phase   string   `json:"phase"`   // check | apply | verify | rollback
	Source  string   `json:"source"`
	Sha256  string   `json:"sha256"`
}

type RecipeRef struct {
	Name    string `json:"name"`
	Version int    `json:"version"`
}

// JobPayload is serialized to JSON and signed as raw bytes. Params values are strings;
// bool is "True"/"False", list is comma-separated, int is decimal.
type JobPayload struct {
	JobID        string            `json:"job_id"`
	HostID       string            `json:"host_id"`
	Recipe       RecipeRef         `json:"recipe"`
	Phase        string            `json:"phase"` // check | apply
	Risk         string            `json:"risk"`  // read | write | restart | reboot
	DryRun       bool              `json:"dry_run"`
	Params       map[string]string `json:"params"`
	SecretParams []string          `json:"secret_params,omitempty"` // names of params whose values the agent must redact
	Cells        []Cell            `json:"cells"`
	NotBefore    time.Time         `json:"not_before"`
	Expires      time.Time         `json:"expires"`
	Nonce        string            `json:"nonce"`
}

// Envelope is what the agent receives. Payload is the exact signed bytes (base64 in JSON).
type Envelope struct {
	Payload   []byte `json:"payload"`
	Signature []byte `json:"signature"`
	KeyID     string `json:"key_id"`
}

type Facts struct {
	Hostname       string            `json:"hostname"`
	OSFamily       string            `json:"os_family"` // debian | rhel | suse | alpine | darwin | windows | freebsd | other
	OSName         string            `json:"os_name"`
	OSVersion      string            `json:"os_version"`
	Arch           string            `json:"arch"`
	Kernel         string            `json:"kernel"`
	PackageManager string            `json:"package_manager"`
	InitSystem     string            `json:"init_system"`
	Runtimes       map[string]string `json:"runtimes"` // name -> version, only those present
	AgentVersion   string            `json:"agent_version"`
	Fingerprint    string            `json:"fingerprint"`
	Pi             []PiInstall       `json:"pi,omitempty"` // interactive pi installs; not part of the fingerprint
}

// PiInstall is one Unix account's interactive pi, as the agent found it. Names only: never keys or file content.
type PiInstall struct {
	User        string   `json:"user"`
	Version     string   `json:"version,omitempty"`
	Drift       bool     `json:"drift,omitempty"`
	Providers   []string `json:"providers,omitempty"`
	AuthFile    bool     `json:"auth_file,omitempty"` // auth.json exists; it is never opened
	Packages    []string `json:"packages,omitempty"`
	Sessions    int      `json:"sessions"`
	LastSession string   `json:"last_session,omitempty"` // RFC 3339
	Managed     bool     `json:"managed_provider,omitempty"`
	Warnings    []string `json:"warnings,omitempty"`
}

// PiSession is the metadata of one interactive pi session file. Never message text, tool arguments or output.
type PiSession struct {
	User    string         `json:"user"`
	ID      string         `json:"id"`
	Name    string         `json:"name,omitempty"`
	Cwd     string         `json:"cwd,omitempty"`
	Created string         `json:"created,omitempty"` // RFC 3339
	Last    string         `json:"last,omitempty"`    // RFC 3339, last entry
	Models  []string       `json:"models,omitempty"`
	Input   int64          `json:"input_tokens"`
	Output  int64          `json:"output_tokens"`
	Cost    float64        `json:"cost"`
	Entries int            `json:"entries"`
	Tools   map[string]int `json:"tools,omitempty"` // tool-call counts by tool name
	Partial bool           `json:"partial,omitempty"`
}

type PiSessionsRequest struct {
	Sessions []PiSession `json:"sessions"`
}

type EnrollRequest struct {
	Token  string `json:"token"`
	CSRPEM string `json:"csr_pem"`
	Facts  Facts  `json:"facts"`
}

type EnrollResponse struct {
	HostID             string `json:"host_id"`
	ClientCertPEM      string `json:"client_cert_pem"`
	CAPEM              string `json:"ca_pem"`
	SigningKeyID       string `json:"signing_key_id"`
	SigningPublicKey   []byte `json:"signing_public_key"` // raw ed25519, 32 bytes
	PollIntervalSecond int    `json:"poll_interval_seconds"`
}

type RenewRequest struct {
	CSRPEM string `json:"csr_pem"`
}
type RenewResponse struct {
	ClientCertPEM string `json:"client_cert_pem"`
	// CABundlePEM is every CA the agent must trust for the server, the active CA first. During a CA rotation it
	// holds the old and the new CA; the agent replaces its ca.pem with it.
	CABundlePEM string `json:"ca_bundle_pem,omitempty"`
}

// PollRequest is the body of a poll. CASHA256 is ca.SetSum of the CAs the agent trusts; older agents send {}.
type PollRequest struct {
	CASHA256 string `json:"ca_sha256,omitempty"`
}

// JobProgress is the output so far of the running cell of a job (redacted, at most the last 64 KiB).
type JobProgress struct {
	Cell   string `json:"cell"`
	Output string `json:"output"`
}

// LogLine is one warning or error the agent logged, sent with the heartbeat so the dashboard shows it.
type LogLine struct {
	Time  time.Time `json:"time"`
	Level string    `json:"level"` // WARN or ERROR
	Msg   string    `json:"msg"`
	Attrs string    `json:"attrs,omitempty"` // key=value pairs
}

type HeartbeatRequest struct {
	Facts   Facts     `json:"facts"`
	Usage   *Usage    `json:"usage,omitempty"`   // resource use now; nil where the agent cannot read it
	Log     []LogLine `json:"log,omitempty"`     // warnings and errors since the last accepted heartbeat
	Updates *Updates  `json:"updates,omitempty"` // a new pending-updates list, sent once
}

// Usage is how busy a host is at one moment, sent with every heartbeat. A value the OS does not give stays zero
// (CPUPercent is nil on the first sample: it needs two readings).
type Usage struct {
	CPUPercent *float64 `json:"cpu_percent,omitempty"` // busy share of all CPUs since the previous heartbeat, 0-100
	CPUs       int      `json:"cpus"`
	Load1      float64  `json:"load1"`
	MemTotal   uint64   `json:"mem_total"`  // bytes
	MemUsed    uint64   `json:"mem_used"`   // total minus available
	DiskTotal  uint64   `json:"disk_total"` // the root file system, bytes
	DiskUsed   uint64   `json:"disk_used"`
	Uptime     int64    `json:"uptime_seconds"`
}

// Updates are the pending package updates of a host, read from its package lists (the agent does not refresh
// them: that needs the network and changes the host).
type Updates struct {
	Manager      string          `json:"manager"` // apt
	Collected    time.Time       `json:"collected"`
	ListsUpdated time.Time       `json:"lists_updated"` // when the package lists were last refreshed (apt update)
	Packages     []PendingUpdate `json:"packages"`
	// Installed is every installed package as advisories name it: source packages on dpkg hosts, binary packages
	// with epoch:version-release on rpm hosts (agent 0.8.38 and later).
	Installed []InstalledPackage `json:"installed,omitempty"`
	// Advisories are the vulnerabilities the host's own database reports: pkg audit (VuXML) on FreeBSD, where OSV has
	// no advisories. The base system shows as the packages FreeBSD and FreeBSD-kernel.
	Advisories []HostAdvisory `json:"advisories,omitempty"`
}

// HostAdvisory is one advisory that affects one installed package.
type HostAdvisory struct {
	ID            string   `json:"id"` // VuXML id
	Package       string   `json:"package"`
	Installed     string   `json:"installed"`
	CVEs          []string `json:"cves,omitempty"`
	Summary       string   `json:"summary"`
	URL           string   `json:"url,omitempty"`
	Fixed         string   `json:"fixed,omitempty"` // first fixed version; "" when the advisory names none
	FixedByUpdate bool     `json:"fixed_by_update"` // the pending update (base: freebsd-update) is no longer affected
}

type InstalledPackage struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type PendingUpdate struct {
	Name          string `json:"name"`
	Installed     string `json:"installed"`
	Candidate     string `json:"candidate"`
	Security      bool   `json:"security,omitempty"`       // the candidate comes from the security pocket
	Source        string `json:"source,omitempty"`         // source package: the name advisories use
	SourceVersion string `json:"source_version,omitempty"` // installed version of the source package
}

type PollResponse struct {
	Jobs []Envelope `json:"jobs"`
	// Runs are signed AI run orders (RunPayload), at most one at a time per host.
	Runs []Envelope `json:"runs,omitempty"`
	// Fetches are signed orders to upload one interactive pi session transcript (PiFetchPayload).
	Fetches []Envelope `json:"fetches,omitempty"`
	// RenewCert asks the agent to renew its client certificate now: a CA rotation is under way and the
	// agent's trusted CAs or its certificate are not the newest.
	RenewCert bool `json:"renew_cert,omitempty"`
}

// PiFetchPayload is a signed order to upload the redacted transcript of one interactive pi session.
// FetchID is required, so a job or run payload never passes as a fetch.
type PiFetchPayload struct {
	FetchID   string    `json:"fetch_id"`
	HostID    string    `json:"host_id"`
	User      string    `json:"user"`
	SessionID string    `json:"session_id"`
	NotBefore time.Time `json:"not_before"`
	Expires   time.Time `json:"expires"`
	Nonce     string    `json:"nonce"`
}

// PiTranscript is what the agent uploads for a fetch: the redacted records, or the reason it refused.
type PiTranscript struct {
	Records    []json.RawMessage `json:"records,omitempty"`
	Redactions int               `json:"redactions"`
	Truncated  bool              `json:"truncated,omitempty"`
	Error      string            `json:"error,omitempty"`
}

// RunPayload is a signed order to start one pi run. The agent checks the signature, host id,
// validity window and replay like for a job, and its own AI policy decides the rest.
type RunPayload struct {
	RunID  string `json:"run_id"`
	HostID string `json:"host_id"`
	Prompt string `json:"prompt"`
	Model  string `json:"model"`
	// RecipeDraft lets the model hand the operator a recipe (the recipe_draft tool). Off unless the operator asked.
	RecipeDraft bool `json:"recipe_draft,omitempty"`
	// Commands gives pi the run_command tool: shell commands it writes, run as pi.command jobs (ai.commands any).
	Commands  bool      `json:"commands,omitempty"`
	NotBefore time.Time `json:"not_before"`
	Expires   time.Time `json:"expires"`
	Nonce     string    `json:"nonce"`
}

// RunEvents is what the agent posts for a run: pi records in order, and the end of the run once.
// The answer tells the agent whether to go on (cancel true: stop pi).
type RunEvents struct {
	Records []json.RawMessage `json:"records,omitempty"`
	// Done is set once, on the last post: succeeded or failed, with a reason for failed.
	Done   string `json:"done,omitempty"`
	Reason string `json:"reason,omitempty"`
}

type RunAck struct {
	Cancel bool `json:"cancel"`
}

type CellResult struct {
	ID        string    `json:"id"`
	ExitCode  int       `json:"exit_code"`
	Started   time.Time `json:"started"`
	Finished  time.Time `json:"finished"`
	Output    string    `json:"output"`
	Truncated bool      `json:"truncated"`
}

// Result statuses.
const (
	StatusSucceeded = "succeeded"
	StatusFailed    = "failed"
	StatusRejected  = "rejected"
)

type Result struct {
	Status  string       `json:"status"`
	Reason  string       `json:"reason,omitempty"` // for rejected or failed (timeout, bad signature, ...)
	Cells   []CellResult `json:"cells"`
	Message string       `json:"message,omitempty"`
}

// ErrorBody is the JSON error format of both APIs.
type ErrorBody struct {
	Error struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}
