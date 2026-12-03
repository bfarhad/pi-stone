//go:build !windows

package agent

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"regexp"
	"slices"
	"syscall"
)

const piModelsFile = ".pi/agent/models.json"

var relayKeyRe = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`) // 32 random bytes, base64url

// piGatewayFiles adds the provider "pi-stone" to models.json of every account in users that has pi
// (~/.pi/agent), and removes it from the accounts in drop. It returns key -> account for the host relay
// and, per account, why it was skipped.
func piGatewayFiles(accts []piAccount, users, drop []string, relayURL string, models []string) (map[string]string, map[string]string) {
	keys, skipped := map[string]string{}, map[string]string{}
	done := map[string]bool{}
	for _, a := range accts {
		listed := slices.Contains(users, a.name)
		if done[a.name] || (!listed && !slices.Contains(drop, a.name)) {
			continue
		}
		done[a.name] = true
		key, err := piGatewayAccount(a, listed, relayURL, models, keys)
		if err != nil {
			skipped[a.name] = err.Error()
		} else if key != "" {
			keys[key] = a.name
		}
	}
	for _, u := range users {
		if !done[u] {
			skipped[u] = "no such account"
		}
	}
	return keys, skipped
}

// piGatewayAccount changes only the "pi-stone" provider of one account's models.json and keeps every other
// field. A file that is a symlink, not owned by the account, over 1 MiB or not valid JSON is left alone.
func piGatewayAccount(a piAccount, listed bool, relayURL string, models []string, taken map[string]string) (string, error) {
	r, err := os.OpenRoot(a.home)
	if err != nil {
		return "", errors.New("home not readable")
	}
	defer r.Close()
	h := &piHome{r: r, uid: a.uid, warn: map[string]bool{}}
	if !h.dir(".pi/agent") {
		if h.warn["symlink"] {
			return "", errors.New("symlink")
		}
		if listed {
			return "", errors.New("no pi install (~/.pi/agent)")
		}
		return "", nil
	}
	doc := map[string]json.RawMessage{}
	var old []byte
	if _, err := r.Lstat(piModelsFile); err == nil {
		if old = h.read(piModelsFile); old == nil {
			return "", fmt.Errorf("models.json left alone: %s", slices.Sorted(maps.Keys(h.warn)))
		}
		if json.Unmarshal(old, &doc) != nil || doc == nil {
			return "", errors.New("models.json left alone: parse")
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return "", err
	} else if !listed {
		return "", nil
	}
	var providers map[string]json.RawMessage
	if p, ok := doc["providers"]; ok && json.Unmarshal(p, &providers) != nil {
		return "", errors.New("models.json left alone: providers is not an object")
	}
	if providers == nil {
		providers = map[string]json.RawMessage{}
	}
	key := ""
	if !listed {
		if _, ok := providers[piProvider]; !ok {
			return "", nil
		}
		delete(providers, piProvider)
	} else {
		// Keep the key already in the file, so an agent restart does not log out a running pi. The file is the
		// account's own: a key it chose there only weakens that account.
		var cur struct {
			APIKey string `json:"apiKey"`
		}
		if p, ok := providers[piProvider]; ok && json.Unmarshal(p, &cur) == nil && relayKeyRe.MatchString(cur.APIKey) && taken[cur.APIKey] == "" {
			key = cur.APIKey
		} else if key, err = newRelayKey(); err != nil {
			return "", err
		}
		ms := make([]map[string]string, 0, len(models))
		for _, m := range models {
			ms = append(ms, map[string]string{"id": m})
		}
		providers[piProvider], _ = json.Marshal(map[string]any{"baseUrl": relayURL, "api": "openai-completions", "apiKey": key, "models": ms})
	}
	doc["providers"], _ = json.Marshal(providers)
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return "", err
	}
	out = append(out, '\n')
	if bytes.Equal(out, old) {
		return key, nil
	}
	if old != nil {
		if _, err := r.Lstat(piModelsFile + ".pi-stone.bak"); errors.Is(err, fs.ErrNotExist) {
			if err := writeOwned(r, piModelsFile+".pi-stone.bak", old, a); err != nil {
				return "", fmt.Errorf("backup: %w", err)
			}
		}
	}
	if err := writeOwned(r, piModelsFile, out, a); err != nil {
		return "", err
	}
	return key, nil
}

func newRelayKey() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// writeOwned replaces rel atomically with a file owned by the account, mode 0600. The rename replaces a
// symlink itself, never its target, and os.Root keeps every step inside the home.
func writeOwned(r *os.Root, rel string, data []byte, a piAccount) error {
	tmp := rel + ".pi-stone.tmp"
	_ = r.Remove(tmp) // left over from a crash
	f, err := r.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Chown(int(a.uid), int(a.gid))
	}
	if err == nil {
		err = f.Chmod(0o600)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = r.Rename(tmp, rel)
	}
	if err != nil {
		_ = r.Remove(tmp)
	}
	return err
}
