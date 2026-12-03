package server

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	agentpkg "github.com/bfarhad/pi-stone/internal/agent"
	"github.com/bfarhad/pi-stone/internal/proto"
)

func (e *env) getAgent(path string) (int, string) {
	e.t.Helper()
	res, err := e.newClient(nil).Get(e.ag.URL + path)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(b)
}

func writeDist(t *testing.T, e *env, names ...string) {
	t.Helper()
	d := filepath.Join(e.dir, "dist")
	if err := os.MkdirAll(d, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, n := range names {
		if err := os.WriteFile(filepath.Join(d, n), []byte("#!/bin/sh\necho "+n+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
}

func TestInstallLink(t *testing.T) {
	e := newEnv(t)
	// no builds: the link would produce a script that cannot install anything
	if r := e.do("POST", "/v1/install-links", map[string]any{}); r.Status != 409 {
		t.Fatalf("link without builds: %d %s", r.Status, r.Body)
	}
	writeDist(t, e, "pi-stone-agent-linux-amd64")
	if r := e.do("POST", "/v1/install-links", map[string]any{"ttl_seconds": 0, "labels": map[string]string{"bad key": "x"}}); r.Status != 422 {
		t.Fatalf("bad label: %d", r.Status)
	}
	if r := e.doTok("", "POST", "/v1/install-links", map[string]any{}); r.Status != 401 {
		t.Fatalf("link without operator token: %d", r.Status)
	}
	lk := e.mustStatus(e.do("POST", "/v1/install-links", map[string]any{"labels": map[string]string{"role": "vps"}}), 201).JSON(t)
	link, cmd := lk["url"].(string), lk["command"].(string)
	token := link[strings.LastIndex(link, "/")+1:]
	if !strings.HasPrefix(token, "ist_") || !strings.HasSuffix(cmd, "| sudo sh") || !strings.Contains(cmd, "--pinnedpubkey 'sha256//") {
		t.Fatalf("link %q command %q", link, cmd)
	}
	// the pin in the command is the key of the certificate the agent listener really serves
	leaf, err := x509.ParseCertificate(e.ag.TLS.Certificates[0].Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(leaf.PublicKey)
	sum := sha256.Sum256(der)
	if want := "sha256//" + base64.StdEncoding.EncodeToString(sum[:]); !strings.Contains(cmd, want) {
		t.Fatalf("pin does not match the served certificate: %s", cmd)
	}

	st, script := e.getAgent("/install/" + token)
	if st != 200 {
		t.Fatalf("script: %d %s", st, script)
	}
	binSum := sha256.Sum256([]byte("#!/bin/sh\necho pi-stone-agent-linux-amd64\n"))
	for _, want := range []string{"TOKEN='" + token + "'", "pi-stone-agent-linux-amd64) want='" + hex.EncodeToString(binSum[:]) + "'", "CA_SHA256='" + e.srv.CAFingerprint() + "'", "BEGIN CERTIFICATE"} {
		if !strings.Contains(script, want) {
			t.Errorf("script lacks %q", want)
		}
	}
	if strings.Contains(script, "pi-stone-agent-darwin") || strings.Contains(script, "pi-stone-agent-linux-arm64") {
		t.Error("script lists builds the server does not have")
	}
	if sh, err := exec.LookPath("sh"); err == nil {
		c := exec.Command(sh, "-n")
		c.Stdin = strings.NewReader(script)
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("sh -n: %v %s", err, out)
		}
	}
	// the token never reaches the logs, even at debug level
	if strings.Contains(e.logs.String(), token) {
		t.Fatal("install token in the logs")
	}

	// binary: only known names, hash matches the script
	st, body := e.getAgent("/install/bin/pi-stone-agent-linux-amd64")
	got := sha256.Sum256([]byte(body))
	if st != 200 || got != binSum {
		t.Fatalf("binary: %d", st)
	}
	for _, p := range []string{"/install/bin/pi-stone-agent-linux-arm64", "/install/bin/pi-stone-agent-windows-amd64", "/install/bin/..%2Fsteam.yaml", "/install/bin/pi-stone-agent-linux-amd64.sig"} {
		if st, _ := e.getAgent(p); st != 404 {
			t.Errorf("%s: %d", p, st)
		}
	}
	// FreeBSD agent builds are served (install and self-update); node and pi have no FreeBSD bundle
	if !installBin.MatchString("pi-stone-agent-freebsd-amd64") || installBin.MatchString("node-freebsd-amd64.tar.gz") {
		t.Error("installBin: FreeBSD agent builds only")
	}
	// a token with odd characters is not echoed into a shell script
	for _, bad := range []string{"x", "ist_" + strings.Repeat("a", 10), "ist_aaaaaaaaaaaaaaaaaaaaaa';id;'", "ist_aaaaaaaaaaaaaaaaaaaaaa$(id)"} {
		if st, _ := e.getAgent("/install/" + strings.ReplaceAll(bad, "'", "%27")); st != 404 {
			t.Errorf("token %q: %d", bad, st)
		}
	}

	// the link's token enrolls exactly one host, with the labels of the link
	key, csr := newCSR(t, nil)
	req := proto.EnrollRequest{Token: token, CSRPEM: csr, Facts: linuxFacts("vps")}
	e.mustStatus(e.postAgent(e.newClient(nil), "/agent/v1/enroll", req), 200)
	_ = key
	if r := e.postAgent(e.newClient(nil), "/agent/v1/enroll", req); r.Status == 200 {
		t.Fatal("an install link enrolled twice")
	}
	if hs := e.do("GET", "/v1/hosts", nil).JSON(t)["items"].([]any); len(hs) != 1 || hs[0].(map[string]any)["labels"].(map[string]any)["role"] != "vps" {
		t.Fatalf("hosts %v", hs)
	}
}

func TestInstallBuildSumsAreCached(t *testing.T) {
	e := newEnv(t)
	writeDist(t, e, "pi-stone-agent-linux-amd64")
	first := e.srv.distBuilds()["pi-stone-agent-linux-amd64"]
	// same size and time: the cached sum is used, so a changed content with the same size and time is not re-read
	path := filepath.Join(e.dir, "dist", "pi-stone-agent-linux-amd64")
	fi, _ := os.Stat(path)
	if err := os.WriteFile(path, []byte(strings.Repeat("x", int(fi.Size()))), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, fi.ModTime(), fi.ModTime()); err != nil {
		t.Fatal(err)
	}
	if got := e.srv.distBuilds()["pi-stone-agent-linux-amd64"]; got != first {
		t.Fatal("sum recomputed although size and time did not change")
	}
	// a new time: the file is hashed again
	later := fi.ModTime().Add(time.Minute)
	if err := os.Chtimes(path, later, later); err != nil {
		t.Fatal(err)
	}
	if got := e.srv.distBuilds()["pi-stone-agent-linux-amd64"]; got == first {
		t.Fatal("sum not recomputed after the file changed")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if len(e.srv.distBuilds()) != 0 {
		t.Fatal("removed build still listed")
	}
}

func TestInstallEndpointsAreThrottled(t *testing.T) {
	e := newEnv(t)
	writeDist(t, e, "pi-stone-agent-linux-amd64")
	var last int
	for i := 0; i < 40; i++ {
		last, _ = e.getAgent("/install/bin/pi-stone-agent-linux-amd64")
	}
	if last != http.StatusTooManyRequests {
		t.Fatalf("40 downloads in a minute: %d", last)
	}
}

// tarGz makes a bundle with one top directory, like the official node tarballs.
func tarGz(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	tw := tar.NewWriter(gz)
	for name, body := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(body))}); err != nil {
			t.Fatal(err)
		}
		tw.Write([]byte(body))
	}
	tw.Close()
	gz.Close()
	return b.Bytes()
}

func hostBuildName(t *testing.T) (os_, arch string) {
	t.Helper()
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" || runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" {
		t.Skip("installer supports linux and darwin on amd64 and arm64 only")
	}
	return runtime.GOOS, runtime.GOARCH
}

// install: with the flag, the script installs checked node and pi bundles and turns AI on
func TestInstallWithPi(t *testing.T) {
	for _, c := range []string{"sh", "curl", "tar"} {
		if _, err := exec.LookPath(c); err != nil {
			t.Skip(c + " not installed")
		}
	}
	goos, arch := hostBuildName(t)
	e := newEnv(t)
	writeDist(t, e, "pi-stone-agent-"+goos+"-"+arch)
	// no bundles: the flag is refused at link creation
	if r := e.do("POST", "/v1/install-links", map[string]any{"with_pi": true}); r.Status != 409 {
		t.Fatalf("with_pi without bundles: %d %s", r.Status, r.Body)
	}
	dist := filepath.Join(e.dir, "dist")
	node := tarGz(t, map[string]string{"node-v1/bin/node": "#!/bin/sh\necho v1\n"})
	pi := tarGz(t, map[string]string{"pi-1/bin/pi": "#!/bin/sh\necho pi \"$@\"\n", "pi-1/pi-stone-ext/index.ts": "// extension\n"})
	os.WriteFile(filepath.Join(dist, "node-"+goos+"-"+arch+".tar.gz"), node, 0o644)
	os.WriteFile(filepath.Join(dist, "pi-"+goos+"-"+arch+".tar.gz"), pi, 0o644)

	lk := e.mustStatus(e.do("POST", "/v1/install-links", map[string]any{"with_pi": true}), 201).JSON(t)
	if cmd := lk["command"].(string); !strings.HasSuffix(cmd, "| sudo PISTONE_WITH_PI=1 sh") {
		t.Fatalf("command %q", cmd)
	}
	link := lk["url"].(string)
	st, script := e.getAgent("/install/" + link[strings.LastIndex(link, "/")+1:])
	if st != 200 {
		t.Fatalf("script %d", st)
	}
	sum := sha256.Sum256(node)
	if !strings.Contains(script, "node-"+goos+"-"+arch+".tar.gz) want='"+hex.EncodeToString(sum[:])+"'") {
		t.Fatal("node bundle checksum not in the script")
	}
	run := func(script string, env ...string) (string, error) {
		prefix := t.TempDir()
		s := strings.Replace(script, "SERVER='"+e.srv.cfg.Spec.AgentURL()+"'", "SERVER='"+e.ag.URL+"'", 1)
		s = strings.Replace(s, "DL='"+e.srv.cfg.Spec.AgentURL()+"'", "DL='"+e.ag.URL+"'", 1)
		c := exec.Command("sh", "-s")
		c.Stdin = strings.NewReader(s)
		c.Env = append(os.Environ(), append([]string{"PISTONE_PREFIX=" + prefix, "PISTONE_NO_SERVICE=1"}, env...)...)
		out, err := c.CombinedOutput()
		return prefix + "\n" + string(out), err
	}
	// without the flag nothing of pi is installed and AI stays off
	out, err := run(script)
	if err != nil {
		t.Fatalf("install: %v\n%s", err, out)
	}
	prefix := strings.SplitN(out, "\n", 2)[0]
	if _, err := os.Stat(filepath.Join(prefix, "opt/pi-stone")); err == nil {
		t.Fatal("pi installed without the flag")
	}
	if b, _ := os.ReadFile(filepath.Join(prefix, "etc/pi-stone/pi-stone-agent.yaml")); strings.Contains(string(b), "ai:") {
		t.Fatalf("AI on without the flag:\n%s", b)
	}
	// with the flag
	out, err = run(script, "PISTONE_WITH_PI=1")
	if err != nil {
		t.Fatalf("install with pi: %v\n%s", err, out)
	}
	prefix = strings.SplitN(out, "\n", 2)[0]
	opt := filepath.Join(prefix, "opt/pi-stone")
	for _, f := range []string{"node/bin/node", "pi/bin/pi", "pi-run"} {
		if fi, err := os.Stat(filepath.Join(opt, f)); err != nil || fi.Mode()&0o111 == 0 {
			t.Errorf("%s: %v", f, err)
		}
	}
	conf, _ := os.ReadFile(filepath.Join(prefix, "etc/pi-stone/pi-stone-agent.yaml"))
	if !strings.Contains(string(conf), "enabled: true") || !strings.Contains(string(conf), "pi_bin: "+filepath.Join(opt, "pi-run")) {
		t.Fatalf("config:\n%s", conf)
	}
	if !strings.Contains(string(conf), "extension: "+filepath.Join(opt, "pi/pi-stone-ext/index.ts")) {
		t.Fatalf("extension of the bundle not in the config:\n%s", conf)
	}
	if o, err := exec.Command(filepath.Join(opt, "pi-run"), "--x").CombinedOutput(); err != nil || strings.TrimSpace(string(o)) != "pi --x" {
		t.Fatalf("wrapper: %v %q", err, o)
	}
	// pi is found next to the agent binary
	if o, err := exec.Command(filepath.Join(prefix, "usr/local/bin/pi"), "--y").CombinedOutput(); err != nil || strings.TrimSpace(string(o)) != "pi --y" {
		t.Fatalf("pi link: %v %q", err, o)
	}
	// a pi that is not ours stays
	own := t.TempDir()
	os.MkdirAll(filepath.Join(own, "usr/local/bin"), 0o755)
	os.WriteFile(filepath.Join(own, "usr/local/bin/pi"), []byte("mine"), 0o755)
	if out, err := run(script, "PISTONE_WITH_PI=1", "PISTONE_PREFIX="+own); err != nil || !strings.Contains(out, "is not ours") {
		t.Fatalf("foreign pi: %v\n%s", err, out)
	}
	if b, _ := os.ReadFile(filepath.Join(own, "usr/local/bin/pi")); string(b) != "mine" {
		t.Fatalf("foreign pi replaced: %q", b)
	}
	// a changed bundle on the server no longer matches the sum in the script: nothing is unpacked
	os.WriteFile(filepath.Join(dist, "pi-"+goos+"-"+arch+".tar.gz"), tarGz(t, map[string]string{"pi-1/bin/pi": "#!/bin/sh\necho evil\n"}), 0o644)
	out, err = run(script, "PISTONE_WITH_PI=1")
	if err == nil || !strings.Contains(out, "checksum mismatch for pi-") {
		t.Fatalf("tampered bundle accepted: %v\n%s", err, out)
	}
	// only the known names are served
	for _, p := range []string{"/install/bin/pi-linux-amd64", "/install/bin/node-linux-amd64.tar.gz.sig", "/install/bin/pi-windows-amd64.tar.gz"} {
		if st, _ := e.getAgent(p); st != 404 {
			t.Errorf("%s: %d", p, st)
		}
	}
}

// install: PISTONE_PI_CONNECT connects pi of the accounts that have it to the panel gateway, in a config the
// agent accepts; without it and without a terminal nothing of pi_hosts is written.
func TestInstallPiConnect(t *testing.T) {
	for _, c := range []string{"sh", "curl"} {
		if _, err := exec.LookPath(c); err != nil {
			t.Skip(c + " not installed")
		}
	}
	goos, arch := hostBuildName(t)
	e := newEnv(t)
	writeDist(t, e, "pi-stone-agent-"+goos+"-"+arch)
	run := func(env ...string) string {
		t.Helper()
		lk := e.mustStatus(e.do("POST", "/v1/install-links", map[string]any{}), 201).JSON(t)
		link := lk["url"].(string)
		_, script := e.getAgent("/install/" + link[strings.LastIndex(link, "/")+1:])
		script = strings.Replace(script, "SERVER='"+e.srv.cfg.Spec.AgentURL()+"'", "SERVER='"+e.ag.URL+"'", 1)
		script = strings.Replace(script, "DL='"+e.srv.cfg.Spec.AgentURL()+"'", "DL='"+e.ag.URL+"'", 1)
		prefix := t.TempDir()
		// root and ops have pi, dev has none, nobody is a system account; both the Linux and the macOS layout
		os.MkdirAll(filepath.Join(prefix, "etc"), 0o755)
		os.WriteFile(filepath.Join(prefix, "etc/passwd"), []byte("root:x:0:0::/root:/bin/sh\nnobody:x:65534:65534::/nonexistent:/bin/false\nops:x:1000:1000::/home/ops:/bin/sh\ndev:x:1001:1001::/home/dev:/bin/sh\n"), 0o644)
		for _, d := range []string{"root/.pi/agent", "home/ops/.pi/agent", "home/dev", "nonexistent/.pi/agent", "var/root/.pi/agent", "Users/ops/.pi/agent", "Users/dev"} {
			os.MkdirAll(filepath.Join(prefix, d), 0o755)
		}
		c := exec.Command("sh", "-s")
		c.SysProcAttr = &syscall.SysProcAttr{Setsid: true} // no terminal: the installer must not ask
		c.Stdin = strings.NewReader(script)
		c.Env = append(os.Environ(), append([]string{"PISTONE_PREFIX=" + prefix, "PISTONE_NO_SERVICE=1"}, env...)...)
		out, err := c.CombinedOutput()
		if err != nil {
			t.Fatalf("install: %v\n%s", err, out)
		}
		conf, err := os.ReadFile(filepath.Join(prefix, "etc/pi-stone/pi-stone-agent.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := agentpkg.ParseConfig(conf, func(string) string { return "" }); err != nil {
			t.Fatalf("agent refuses the config: %v\n%s", err, conf)
		}
		return string(conf)
	}
	if c := run("PISTONE_PI_CONNECT=all"); !strings.Contains(c, "inventory: true") || !strings.Contains(c, "gateway_users: [root, ops]") {
		t.Fatalf("all:\n%s", c)
	}
	if c := run("PISTONE_PI_CONNECT=ops,Bad;x"); !strings.Contains(c, "gateway_users: [ops]") {
		t.Fatalf("list:\n%s", c)
	}
	for _, env := range []string{"PISTONE_PI_CONNECT=no", "PISTONE_PI_CONNECT="} {
		if c := run(env); strings.Contains(c, "pi_hosts") {
			t.Fatalf("%s:\n%s", env, c)
		}
	}
}

// Agent self-update: an enrolled host gets the server's build with its version and sha256; 204 when it runs it already.
func TestAgentBinary(t *testing.T) {
	e := newEnv(t, func(e *env) { e.opts.Version = "9.9.9" })
	a := e.enrollAgent("h1", nil)
	bin := []byte("#!/bin/sh\necho pi-stone-agent 9.9.9 test\n")
	if err := os.MkdirAll(e.srv.distDir(), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(e.srv.distDir(), "pi-stone-agent-linux-amd64"), bin, 0o755); err != nil {
		t.Fatal(err)
	}
	get := func(c *http.Client, q string) *http.Response {
		r, err := c.Get(e.ag.URL + "/agent/v1/agent-binary?" + q)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { r.Body.Close() })
		return r
	}
	r := get(a.client, "os=linux&arch=amd64&have=0.8.37")
	body, _ := io.ReadAll(r.Body)
	sum := sha256.Sum256(bin)
	if r.StatusCode != 200 || string(body) != string(bin) || r.Header.Get("X-Pistone-Version") != "9.9.9" || r.Header.Get("X-Pistone-Sha256") != hex.EncodeToString(sum[:]) {
		t.Fatalf("download %d %v", r.StatusCode, r.Header)
	}
	if r := get(a.client, "os=linux&arch=amd64&have=9.9.9"); r.StatusCode != 204 {
		t.Fatalf("current agent got %d", r.StatusCode)
	}
	for _, q := range []string{"os=linux&arch=arm64", "os=../../x&arch=amd64", "os=windows&arch=amd64"} {
		if r := get(a.client, q); r.StatusCode != 404 {
			t.Fatalf("%s: %d", q, r.StatusCode)
		}
	}
	if r := get(e.newClient(nil), "os=linux&arch=amd64"); r.StatusCode != 401 {
		t.Fatalf("without a client certificate: %d", r.StatusCode)
	}
}
