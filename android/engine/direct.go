package engine

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// directRoots replaces the system roots in tests only (nil = system).
var directRoots *x509.CertPool

// maxDirectBody bounds a direct response (the app's API answers are small).
const maxDirectBody = 4 << 20

// DirectRequest makes one HTTPS request outside the tunnel: protected
// sockets and the bootstrap resolver (resolver.go). The app uses it for its
// panel API only while the tunnel is down (a reconnect after links were
// reset must fetch the new credentials; an Android VPN app cannot resolve
// names on the real network itself). TLS is verified against the system
// roots (/system/etc/security/cacerts on Android: no user CAs), no
// redirects, https only.
//
// headersJSON is a JSON object of request headers. The result is JSON:
// {"status":200,"body":"…"} or {"error":"…"} (no URL or header in errors).
func DirectRequest(method, rawURL, headersJSON, body string, timeoutMs int) string {
	out := func(v map[string]any) string { b, _ := json.Marshal(v); return string(b) }
	status, text, err := directRequest(method, rawURL, headersJSON, body, time.Duration(timeoutMs)*time.Millisecond)
	if err != nil {
		return out(map[string]any{"error": err.Error()})
	}
	return out(map[string]any{"status": status, "body": text})
}

var errDirect = errors.New("direct request failed")

func directRequest(method, rawURL, headersJSON, body string, timeout time.Duration) (int, string, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return 0, "", errors.New("https URL required")
	}
	switch method {
	case http.MethodGet, http.MethodPost:
	default:
		return 0, "", errors.New("method not allowed")
	}
	if timeout <= 0 || timeout > time.Minute {
		timeout = 15 * time.Second
	}
	hdr := map[string]string{}
	if headersJSON != "" {
		if json.Unmarshal([]byte(headersJSON), &hdr) != nil {
			return 0, "", errors.New("bad headers")
		}
	}
	d := &net.Dialer{Timeout: timeout, Control: protectedControl}
	tr := &http.Transport{
		Proxy: nil,
		// the bootstrap resolver (net.DefaultResolver, protected sockets)
		DialContext:         d.DialContext,
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: directRoots},
		TLSHandshakeTimeout: timeout,
		DisableKeepAlives:   true,
		ForceAttemptHTTP2:   true,
	}
	defer tr.CloseIdleConnections()
	c := &http.Client{Transport: tr, Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	var rb io.Reader
	if body != "" {
		rb = strings.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), rb)
	if err != nil {
		return 0, "", errDirect
	}
	for k, v := range hdr {
		if strings.ContainsAny(k+v, "\r\n") {
			return 0, "", errors.New("bad headers")
		}
		req.Header.Set(k, v)
	}
	resp, err := c.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // never echo the URL
		}
		logf(1, "direct: %v", err)
		return 0, "", errDirect
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxDirectBody+1))
	if err != nil || len(b) > maxDirectBody {
		return 0, "", errors.New("response too large or cut")
	}
	return resp.StatusCode, string(b), nil
}
