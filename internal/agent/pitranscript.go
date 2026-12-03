package agent

import (
	"context"
	"net/url"
	"time"

	"github.com/bfarhad/pi-stone/internal/proto"
)

// handleFetch answers one signed transcript fetch order. A rejected or refused order is answered with the
// reason only; no file is read.
func (a *agent) handleFetch(ctx context.Context, env proto.Envelope) {
	p, rej := a.broker.VerifyFetch(env)
	if rej != nil {
		a.log.Warn("pi fetch rejected", "reason", rej.Reason)
		if id := routeFetchID(env.Payload); id != "" {
			a.postFetch(ctx, id, proto.PiTranscript{Error: "rejected: " + rej.Reason})
		}
		return
	}
	t := proto.PiTranscript{Error: "disabled on host"}
	if a.piCfg.Transcripts {
		a.piMu.Lock()
		f, ok := a.piIdx[p.User+"\x00"+p.SessionID]
		a.piMu.Unlock()
		if ok {
			t = readTranscript(f, p.SessionID)
		} else {
			t.Error = "session not found on host"
		}
	}
	a.log.Info("pi fetch answered", "fetch_id", p.FetchID, "records", len(t.Records), "redactions", t.Redactions, "error", t.Error)
	a.postFetch(ctx, p.FetchID, t)
}

func (a *agent) postFetch(ctx context.Context, id string, t proto.PiTranscript) {
	pctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 60*time.Second)
	defer cancel()
	for i := 0; ; i++ {
		err := a.cl.post(pctx, "/agent/v1/pi/fetches/"+url.PathEscape(id), t, nil)
		if err == nil || i == 2 || pctx.Err() != nil {
			if err != nil {
				a.log.Error("pi fetch not delivered", "fetch_id", id, "error", err.Error())
			}
			return
		}
		sleep(pctx, time.Duration(i+1)*time.Second)
	}
}
