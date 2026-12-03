package server

import (
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/bfarhad/pi-stone/internal/config"
)

// Settings changed in the dashboard, over the API or by an MCP client with mcp:admin. They are stored in
// <data_dir>/settings.yaml (only the keys in config.Settings), win over pi-stone.yaml and lose to PISTONE_*
// environment values. Live settings apply at once; the rest at the next start.

// mcpLockedSettings widen who can reach the server or fake a client address, or let pi run any command. An MCP client
// reads untrusted host output, so an injected instruction must not be able to change them: only a person in the
// dashboard can.
var mcpLockedSettings = []string{"operator.listen", "operator.tls.internal_ca", "agent.listen", "routing.trusted_proxies", "ai.commands"}

func (s *Server) overridesPath() string {
	return filepath.Join(s.cfg.Spec.DataDir, config.OverridesFile)
}

// running is the value in use now: the config the server started with, plus the live settings.
func (s *Server) running() map[string]any {
	v := s.cfg.Spec.Values()
	v["mcp.enabled"] = s.mcpOn.Load()
	v["ai.commands"] = map[bool]string{true: "any", false: "recipes"}[s.aiAny.Load()]
	v["ui.refresh_seconds"] = int(s.uiRefresh.Load())
	if s.opts.LogLevel != nil {
		v["log_level"] = map[slog.Level]string{slog.LevelDebug: "debug", slog.LevelInfo: "info", slog.LevelWarn: "warn", slog.LevelError: "error"}[s.opts.LogLevel.Level()]
	}
	return v
}

func (s *Server) settingsView() (map[string]any, error) {
	ov, err := config.ReadOverrides(s.overridesPath())
	if err != nil {
		return nil, err
	}
	run := s.running()
	var next map[string]any
	res := map[string]any{"file": s.overridesPath()}
	if c, err := s.cfg.Candidate(ov); err != nil {
		res["error"] = err.Error() // the server would not start with these settings
	} else {
		next = c.Spec.Values()
		res["tunnel_token_file"] = c.Spec.Routing.Tunnel.TokenFile // the file tunnel mode reads at the next start
	}
	items, restart := []map[string]any{}, false
	for _, st := range config.Settings {
		it := map[string]any{"key": st.Key, "value": run[st.Key], "live": st.Live, "help": st.Help}
		if v, ok := ov[st.Key]; ok {
			it["override"] = v
		}
		if s.cfg.EnvSet(st.Env) {
			it["env"] = st.Env
		}
		if next != nil && !st.Live && !reflect.DeepEqual(next[st.Key], run[st.Key]) {
			it["restart"], restart = true, true
		}
		items = append(items, it)
	}
	res["items"], res["restart_needed"] = items, restart
	_, err = os.Stat(filepath.Join(s.cfg.Spec.DataDir, config.TunnelTokenFile))
	res["tunnel_token_saved"] = err == nil
	res["can_restart"] = s.opts.Restart != nil
	return res, nil
}

func (s *Server) getSettings(w http.ResponseWriter, r *http.Request, a actor) error {
	v, err := s.settingsView()
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, v)
	return nil
}

// putSettings takes {"key": value}; null removes the stored value. The whole result must load and validate
// like a fresh start, or nothing is stored.
func (s *Server) putSettings(w http.ResponseWriter, r *http.Request, a actor) error {
	var req map[string]any
	if e := decodeJSON(w, r, defaultBodyLimit, true, &req); e != nil {
		return e
	}
	if len(req) == 0 {
		return invalid("send at least one setting")
	}
	s.setMu.Lock()
	defer s.setMu.Unlock()
	ov, err := config.ReadOverrides(s.overridesPath())
	if err != nil {
		return err
	}
	for k, v := range req {
		st, ok := config.SettingByKey(k)
		if !ok {
			return invalid(truncStr(k, 60) + " cannot be changed here (secrets and paths stay in pi-stone.yaml)")
		}
		if s.cfg.EnvSet(st.Env) {
			return conflict(k + " is set by " + st.Env + ", which wins over stored settings")
		}
		if a.MCP && slices.Contains(mcpLockedSettings, k) {
			return errf(http.StatusForbidden, "forbidden", k+" can be changed only in the dashboard")
		}
		if v == nil {
			delete(ov, k)
		} else {
			ov[k] = v
		}
	}
	c, err := s.cfg.Candidate(ov)
	if err != nil {
		return invalid(err.Error())
	}
	if err := config.WriteOverrides(s.overridesPath(), ov); err != nil {
		return err
	}
	s.mcpOn.Store(c.Spec.MCP.Enabled)
	s.aiAny.Store(c.Spec.AI.Commands == "any")
	s.uiRefresh.Store(int64(c.Spec.UI.RefreshSeconds))
	if s.opts.LogLevel != nil {
		var l slog.Level
		_ = l.UnmarshalText([]byte(c.Spec.LogLevel))
		s.opts.LogLevel.Set(l)
	}
	if err := s.record(r.Context(), a, "settings.update", "settings", map[string]any{"set": req}); err != nil {
		return err
	}
	return s.getSettings(w, r, a)
}

// putTunnelToken saves the cloudflared tunnel token in <data_dir>/cloudflared-token (mode 0600). It is write-only:
// no answer or audit entry carries it. It is used at the next start when routing.mode is tunnel and
// routing.tunnel.token_file is not set.
func (s *Server) putTunnelToken(w http.ResponseWriter, r *http.Request, a actor) error {
	var req struct {
		Token string `json:"token"`
	}
	if e := decodeJSON(w, r, 16<<10, true, &req); e != nil {
		return e
	}
	t := strings.TrimSpace(req.Token)
	if len(t) < 20 || len(t) > 4096 || !tunnelTokenRe.MatchString(t) {
		return invalid("token must be the cloudflared tunnel token (one base64 word, from the Cloudflare dashboard)")
	}
	if err := writeAtomic(filepath.Join(s.cfg.Spec.DataDir, config.TunnelTokenFile), []byte(t+"\n")); err != nil {
		return err
	}
	if err := s.record(r.Context(), a, "settings.tunnel_token", "settings", map[string]any{"saved": true}); err != nil {
		return err
	}
	return s.getSettings(w, r, a)
}

var tunnelTokenRe = regexp.MustCompile(`^[A-Za-z0-9+/=_-]+$`)

// restartServer answers, then stops the server; the binary starts again with the stored settings.
func (s *Server) restartServer(w http.ResponseWriter, r *http.Request, a actor) error {
	if s.opts.Restart == nil {
		return errf(http.StatusNotImplemented, "unsupported", "this server cannot restart itself: restart pi-stone by hand")
	}
	if err := s.record(r.Context(), a, "server.restart", "server", nil); err != nil {
		return err
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"restarting": true})
	time.AfterFunc(500*time.Millisecond, s.opts.Restart) // let the answer leave first
	return nil
}
