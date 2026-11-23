package store

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"strings"

	"golang.org/x/crypto/ssh"
)

// Panel SSH identity: one ED25519 key owned by the panel (sealed in the
// database, never returned by the API) used to install, update and manage
// nodes over SSH without storing a password or the admin's own key per node.
// Nodes authorize it with a from="<panel IP>" restricted line, so the key is
// useless from anywhere else.

const (
	setPanelSSHKey  = "panel_ssh_key"      // sealed OpenSSH private key
	setPanelSSHNext = "panel_ssh_key_next" // sealed, during a rotation
)

// PanelSSHIdentity is the public side of the panel's SSH key.
type PanelSSHIdentity struct {
	PublicKey   string `json:"public_key"`  // "ssh-ed25519 AAAA... vaslid-panel"
	Fingerprint string `json:"fingerprint"` // SHA256:...
	// AuthorizedLine is what a node's authorized_keys must contain.
	AuthorizedLine string `json:"authorized_line"`
}

func newPanelSSHKey(comment string) (string, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	blk, err := ssh.MarshalPrivateKey(priv, comment)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(blk)), nil
}

// PanelSSHKey returns the panel's private key (created on first use).
func (s *Store) PanelSSHKey(ctx context.Context) (string, error) {
	if v := s.Setting(ctx, setPanelSSHKey); v != "" {
		return s.open(v), nil
	}
	k, err := newPanelSSHKey("vaslid-panel")
	if err != nil {
		return "", err
	}
	if err := s.SetSetting(ctx, setPanelSSHKey, s.seal(k)); err != nil {
		return "", err
	}
	return k, nil
}

// PanelSSHNextKey creates (or returns) the key a rotation moves to.
func (s *Store) PanelSSHNextKey(ctx context.Context) (string, error) {
	if v := s.Setting(ctx, setPanelSSHNext); v != "" {
		return s.open(v), nil
	}
	k, err := newPanelSSHKey("vaslid-panel")
	if err != nil {
		return "", err
	}
	return k, s.SetSetting(ctx, setPanelSSHNext, s.seal(k))
}

// CommitPanelSSHRotation makes the next key the current one.
func (s *Store) CommitPanelSSHRotation(ctx context.Context) error {
	next := s.Setting(ctx, setPanelSSHNext)
	if next == "" {
		return errf("چرخش کلیدی در جریان نیست")
	}
	if err := s.SetSetting(ctx, setPanelSSHKey, next); err != nil {
		return err
	}
	return s.SetSetting(ctx, setPanelSSHNext, "")
}

// Identity describes a private key for display and authorized_keys.
func Identity(privPEM, panelIP string) (*PanelSSHIdentity, error) {
	signer, err := ssh.ParsePrivateKey([]byte(privPEM))
	if err != nil {
		return nil, err
	}
	pub := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))) + " vaslid-panel"
	opts := "no-agent-forwarding,no-X11-forwarding,no-port-forwarding"
	if panelIP != "" && !strings.ContainsAny(panelIP, `",`) {
		opts = fmt.Sprintf(`from="%s",%s`, panelIP, opts)
	}
	return &PanelSSHIdentity{PublicKey: pub, Fingerprint: ssh.FingerprintSHA256(signer.PublicKey()), AuthorizedLine: opts + " " + pub}, nil
}

// KeyBody returns the base64 body of an authorized key line (unique per key),
// used to find and remove exactly that key on a node.
func KeyBody(line string) string {
	f := strings.Fields(line)
	for i, x := range f {
		if strings.HasPrefix(x, "ssh-") && i+1 < len(f) {
			return f[i+1]
		}
	}
	return ""
}
