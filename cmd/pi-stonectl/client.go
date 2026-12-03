package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/bfarhad/pi-stone/internal/proto"
)

const maxResponse = 16 << 20

// call sends one request and returns the body of a 2xx response. Any other status becomes an
// error with the server's message. The token is never part of an error or log line.
func (c *cli) call(method, path string, q url.Values, body []byte, ctype string) ([]byte, error) {
	token, err := c.readToken()
	if err != nil {
		return nil, err
	}
	base, err := url.Parse(strings.TrimRight(c.server, "/"))
	if err != nil || (base.Scheme != "http" && base.Scheme != "https") || base.Host == "" {
		return nil, usageErr(fmt.Sprintf("--server must be an http(s) URL, got %q", c.server))
	}
	if base.Scheme == "http" && !isLoopback(base.Hostname()) {
		fmt.Fprintf(c.errw, "warning: sending the token over plain HTTP to %s\n", base.Host)
	}
	u := base.String() + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	req, err := http.NewRequest(method, u, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	hc, err := c.httpClient()
	if err != nil {
		return nil, err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request to %s failed: %w", base.Host, redactURL(err))
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode/100 == 2 {
		return data, nil
	}
	return nil, apiError(resp.StatusCode, data)
}

func (c *cli) readToken() (string, error) {
	if c.token != "" {
		return c.token, nil
	}
	if c.tokenFile == "" {
		return "", usageErr("no token: use --token-file or PISTONE_TOKEN_FILE (or --token / PISTONE_TOKEN)")
	}
	b, err := os.ReadFile(c.tokenFile)
	if err != nil {
		return "", fmt.Errorf("read token file: %w", err)
	}
	t := strings.TrimSpace(string(b))
	if t == "" {
		return "", fmt.Errorf("token file %s is empty", c.tokenFile)
	}
	return t, nil
}

func (c *cli) httpClient() (*http.Client, error) {
	tc := &tls.Config{MinVersion: tls.VersionTLS12}
	if c.caFile != "" {
		pem, err := os.ReadFile(c.caFile)
		if err != nil {
			return nil, fmt.Errorf("read --ca-file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("--ca-file %s holds no PEM certificate", c.caFile)
		}
		tc.RootCAs = pool
	}
	return &http.Client{Timeout: 90 * time.Second, Transport: &http.Transport{TLSClientConfig: tc}}, nil
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// redactURL keeps the transport error but drops the URL wrapper, which may carry a query.
func redactURL(err error) error {
	if ue, ok := err.(*url.Error); ok {
		return ue.Err
	}
	return err
}

// apiError turns an error response into one readable line.
func apiError(status int, body []byte) error {
	var eb proto.ErrorBody
	msg := ""
	if json.Unmarshal(body, &eb) == nil && eb.Error.Message != "" {
		msg = eb.Error.Message
		if eb.Error.Code != "" {
			msg = eb.Error.Code + ": " + msg
		}
	} else if s := strings.TrimSpace(string(body)); s != "" {
		if len(s) > 200 {
			s = s[:200] + "..."
		}
		msg = s
	}
	text := fmt.Sprintf("%d %s", status, http.StatusText(status))
	if msg != "" {
		text += ": " + msg
	}
	if status == http.StatusUnauthorized {
		text += " (check --token-file)"
	}
	return fmt.Errorf("%s", text)
}
