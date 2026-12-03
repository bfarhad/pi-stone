package agent

import (
	"context"
	"encoding/json"
	"os"
	"slices"
	"time"
)

const piGatewayState = "pi-gateway-users.json" // accounts the agent gave the provider, to undo it when unlisted

// hostRelay runs the loopback relay for interactive pi of spec.pi_hosts.gateway_users and writes their
// models.json. It also removes the provider from accounts listed before but not now. A taken port or a
// server without models leaves the agent running without the relay.
func (a *agent) hostRelay(ctx context.Context) {
	users := a.piCfg.GatewayUsers
	var prev []string
	if b, err := os.ReadFile(a.st.path(piGatewayState)); err == nil {
		_ = json.Unmarshal(b, &prev)
	}
	var drop []string
	for _, u := range prev {
		if !slices.Contains(users, u) {
			drop = append(drop, u)
		}
	}
	if len(drop) > 0 { // first, so a server without models does not delay it
		_, skipped := piGatewayFiles(piAccounts(), nil, drop, "", nil)
		a.logSkipped(skipped)
		a.saveGatewayUsers(users)
	}
	if len(users) == 0 {
		return
	}
	var m struct {
		Models []string `json:"models"`
	}
	for {
		err := a.cl.get(ctx, "/agent/v1/llm/models", &m)
		if err == nil && len(m.Models) > 0 {
			break
		}
		if ctx.Err() != nil {
			return
		}
		a.log.Warn("pi host relay waits: the server offers no models", "error", errText(err))
		sleep(ctx, time.Minute)
	}
	r, err := NewHostRelay(a.cl.hc, a.cl.base, a.piCfg.RelayPort)
	if err != nil {
		a.log.Warn("pi host relay off", "error", err.Error())
		return
	}
	defer r.Close()
	keys, skipped := piGatewayFiles(piAccounts(), users, nil, r.URL(), m.Models)
	a.logSkipped(skipped)
	r.SetKeys(keys)
	a.saveGatewayUsers(users)
	a.log.Info("pi host relay on", "url", r.URL(), "accounts", len(keys))
	<-ctx.Done()
}

func (a *agent) logSkipped(skipped map[string]string) {
	for u, why := range skipped {
		a.log.Warn("pi host relay: account skipped", "user", u, "reason", why)
	}
}

func (a *agent) saveGatewayUsers(users []string) {
	b, _ := json.Marshal(users)
	if err := a.st.writeFile(piGatewayState, b); err != nil {
		a.log.Warn("pi host relay: state not saved", "error", err.Error())
	}
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
