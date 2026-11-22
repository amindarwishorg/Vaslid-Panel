package sshx

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"net"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// startServer runs a minimal SSH server accepting one password.
func startServer(t *testing.T) (port int, hostKey ssh.PublicKey) {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	// like OpenSSH, also offer an ECDSA host key (Go clients prefer it)
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	esigner, _ := ssh.NewSignerFromKey(ek)
	cfg := &ssh.ServerConfig{PasswordCallback: func(c ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
		if c.User() == "root" && string(pw) == "pw" {
			return nil, nil
		}
		return nil, errBad
	}}
	cfg.AddHostKey(esigner)
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				_, chans, reqs, err := ssh.NewServerConn(c, cfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for ch := range chans {
					ch.Reject(ssh.Prohibited, "test")
				}
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, signer.PublicKey()
}

type bad struct{}

func (bad) Error() string { return "bad" }

var errBad = bad{}

// A fingerprint entered from the provider console must be enforced on the
// first connection; a pinned full key on later ones.
func TestHostKeyFingerprintPinning(t *testing.T) {
	port, hk := startServer(t)
	ctx := context.Background()
	base := Target{Host: "127.0.0.1", Port: port, User: "root", Password: "pw"}

	wrong := base
	wrong.HostKey = "SHA256:" + strings.Repeat("A", 43)
	if _, err := Dial(ctx, wrong); err == nil || !strings.Contains(err.Error(), "SHA256:") {
		t.Fatalf("wrong fingerprint must be refused, got %v", err)
	}
	right := base
	right.HostKey = ssh.FingerprintSHA256(hk)
	c, err := Dial(ctx, right)
	if err != nil {
		t.Fatalf("matching fingerprint refused: %v", err)
	}
	// regression (real node): the verified ED25519 key must be the one
	// negotiated and pinned, not the server's ECDSA key
	if c.Fingerprint != right.HostKey || !strings.HasPrefix(c.HostKey, "ssh-ed25519 ") {
		t.Fatalf("fingerprint/key not reported: %q %q", c.Fingerprint, c.HostKey)
	}
	c.Close()
	pinned := base
	pinned.HostKey = c.HostKey
	if c2, err := Dial(ctx, pinned); err != nil {
		t.Fatalf("pinned key refused: %v", err)
	} else {
		c2.Close()
	}
	// a TOFU connection also pins the ED25519 key
	if c3, err := Dial(ctx, base); err != nil || !strings.HasPrefix(c3.HostKey, "ssh-ed25519 ") {
		t.Fatalf("tofu must pin ed25519: %v", err)
	} else {
		c3.Close()
	}
	other := base
	other.HostKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOtherKeyOtherKeyOtherKeyOtherKeyOther"
	if _, err := Dial(ctx, other); err == nil {
		t.Fatal("different pinned key accepted")
	}
}
