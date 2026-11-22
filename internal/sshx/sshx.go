// Package sshx runs commands on remote servers over SSH (node auto-install,
// node update, terminal, panel migration) with trust-on-first-use host key
// pinning and streamed output.
package sshx

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// Target describes how to reach a server.
type Target struct {
	Host       string
	Port       int
	User       string
	Password   string
	PrivateKey string
	Passphrase string
	// HostKey is the pinned key ("" on first connection), or an expected
	// "SHA256:..." fingerprint (as printed by ssh-keygen -lf / the cloud
	// console) that the first connection must match.
	HostKey string
}

// Client is an open SSH connection.
type Client struct {
	c           *ssh.Client
	HostKey     string // key seen (base64 wire format, with type prefix)
	Fingerprint string // SHA256 fingerprint of the key seen
}

// Dial connects. With an empty pin the presented key is accepted and
// returned in Client.HostKey so the caller can pin it (TOFU); a pinned key
// that differs aborts the connection (possible MITM).
func Dial(ctx context.Context, t Target) (*Client, error) {
	var methods []ssh.AuthMethod
	if t.PrivateKey != "" {
		var signer ssh.Signer
		var err error
		if t.Passphrase != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(t.PrivateKey), []byte(t.Passphrase))
		} else {
			signer, err = ssh.ParsePrivateKey([]byte(t.PrivateKey))
		}
		if err != nil {
			return nil, fmt.Errorf("کلید خصوصی SSH نامعتبر است: %w", err)
		}
		methods = append(methods, ssh.PublicKeys(signer))
	}
	if t.Password != "" {
		methods = append(methods, ssh.Password(t.Password), ssh.KeyboardInteractive(func(_, _ string, qs []string, _ []bool) ([]string, error) {
			ans := make([]string, len(qs))
			for i := range qs {
				ans[i] = t.Password
			}
			return ans, nil
		}))
	}
	if len(methods) == 0 {
		return nil, errors.New("رمز عبور یا کلید خصوصی SSH وارد نشده است")
	}
	seen, fp := "", ""
	cfg := &ssh.ClientConfig{
		User: t.User, Auth: methods, Timeout: 15 * time.Second,
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			seen = key.Type() + " " + base64.StdEncoding.EncodeToString(key.Marshal())
			fp = ssh.FingerprintSHA256(key)
			if strings.HasPrefix(t.HostKey, "SHA256:") {
				if t.HostKey != fp {
					return errors.New("اثرانگشت کلید میزبان SSH (" + fp + ") با اثرانگشت واردشده مطابقت ندارد؛ اتصال قطع شد (احتمال حمله میانی)")
				}
				return nil
			}
			if t.HostKey != "" && t.HostKey != seen {
				return errors.New("کلید میزبان SSH با کلید ذخیره‌شده مطابقت ندارد (احتمال حمله میانی). اگر سرور را دوباره نصب کرده‌اید، اطلاعات SSH را دوباره ذخیره کنید")
			}
			return nil
		},
	}
	cfg.HostKeyAlgorithms = hostKeyAlgorithms(t.HostKey)
	port := t.Port
	if port == 0 {
		port = 22
	}
	d := net.Dialer{Timeout: 15 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(t.Host, strconv.Itoa(port)))
	if err != nil {
		return nil, fmt.Errorf("اتصال به %s:%d برقرار نشد: %w", t.Host, port, err)
	}
	cc, chans, reqs, err := ssh.NewClientConn(conn, conn.RemoteAddr().String(), cfg)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("ورود SSH ناموفق بود: %w", err)
	}
	return &Client{c: ssh.NewClient(cc, chans, reqs), HostKey: seen, Fingerprint: fp}, nil
}

// Run executes a command, streaming stdout/stderr to w. stdin may be nil.
func (c *Client) Run(ctx context.Context, cmd string, stdin io.Reader, w io.Writer) error {
	s, err := c.c.NewSession()
	if err != nil {
		return err
	}
	defer s.Close()
	s.Stdout, s.Stderr = w, w
	if stdin != nil {
		s.Stdin = stdin
	}
	done := make(chan error, 1)
	go func() { done <- s.Run(cmd) }()
	select {
	case <-ctx.Done():
		s.Signal(ssh.SIGTERM)
		return ctx.Err()
	case err := <-done:
		return err
	}
}

// Close closes the connection.
func (c *Client) Close() error { return c.c.Close() }

// hostKeyAlgorithms makes the server present the key that was verified.
// Admins compare the ED25519 fingerprint (ssh-keygen -lf
// /etc/ssh/ssh_host_ed25519_key.pub), but Go's client otherwise negotiates
// ECDSA first: on a real node the panel pinned an unverified ECDSA key. A
// pinned full key restricts negotiation to that key's algorithm.
func hostKeyAlgorithms(pinned string) []string {
	if typ, _, ok := strings.Cut(pinned, " "); ok && !strings.HasPrefix(pinned, "SHA256:") {
		if typ == ssh.KeyAlgoRSA {
			return []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSA}
		}
		return []string{typ}
	}
	return []string{ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521, ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}
}
