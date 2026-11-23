package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/amindarwishorg/vaslid-panel/internal/jobs"
	"github.com/amindarwishorg/vaslid-panel/internal/sshx"
	"github.com/amindarwishorg/vaslid-panel/internal/store"
)

// Panel SSH identity endpoints (see store/sshid.go).

func (s *Server) panelIdentity(ctx context.Context, priv string) (*store.PanelSSHIdentity, error) {
	return store.Identity(priv, s.S.Setting(ctx, store.SetPanelPublicIP))
}

// getPanelSSHKey shows the public key and the authorized_keys line to add on
// a node. The private key never leaves the panel.
func (s *Server) getPanelSSHKey(w http.ResponseWriter, r *http.Request) {
	priv, err := s.S.PanelSSHKey(r.Context())
	if err != nil {
		writeErr(w, err)
		return
	}
	id, err := s.panelIdentity(r.Context(), priv)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, id)
}

func addKeyCmd(line string) string {
	body := store.KeyBody(line)
	return "umask 077; mkdir -p ~/.ssh && touch ~/.ssh/authorized_keys && (grep -qF " + shq(body) + " ~/.ssh/authorized_keys || printf '%s\\n' " + shq(line) + " >> ~/.ssh/authorized_keys)"
}

func removeKeyCmd(line string) string {
	body := store.KeyBody(line)
	return "f=~/.ssh/authorized_keys; [ -f \"$f\" ] || exit 0; grep -vF " + shq(body) + " \"$f\" > \"$f.vsl\"; cat \"$f.vsl\" > \"$f\"; rm -f \"$f.vsl\""
}

// sshJob runs fn in a background job with live output.
func (s *Server) sshJob(w http.ResponseWriter, r *http.Request, kind, target string, fn func(ctx context.Context, j *jobs.Job) error) {
	s.audit(r, kind, target, "")
	job := s.Jobs.Start(kind, target, principal(r).AdminID, fn)
	writeJSON(w, 200, map[string]string{"job_id": job.ID})
}

// adoptPanelKey: with the node's stored credentials, authorize the panel's
// key on the node, verify it, then switch to it and forget the password /
// private key that was stored before.
func (s *Server) adoptPanelKey(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, err)
		return
	}
	n, t, err := s.sshTarget(r.Context(), id)
	if err != nil {
		writeErr(w, err)
		return
	}
	c0, _ := s.S.GetSSH(r.Context(), id)
	if c0 != nil && c0.AuthMethod == "panel_key" {
		badRequest(w, "این نود از قبل با کلید پنل مدیریت می‌شود")
		return
	}
	priv, err := s.S.PanelSSHKey(r.Context())
	if err != nil {
		writeErr(w, err)
		return
	}
	ident, err := s.panelIdentity(r.Context(), priv)
	if err != nil {
		writeErr(w, err)
		return
	}
	s.sshJob(w, r, "node_ssh_adopt_panel_key", n.Name, func(ctx context.Context, j *jobs.Job) error {
		j.Logf("» اتصال با اطلاعات فعلی و افزودن کلید پنل (" + ident.Fingerprint + ") ...")
		c, err := sshx.Dial(ctx, t)
		if err != nil {
			return err
		}
		pinned := c.HostKey
		err = c.Run(ctx, addKeyCmd(ident.AuthorizedLine), nil, j)
		c.Close()
		if err != nil {
			return fmt.Errorf("افزودن کلید پنل ناموفق بود: %w", err)
		}
		t2 := sshx.Target{Host: t.Host, Port: t.Port, User: t.User, PrivateKey: priv, HostKey: pinned}
		c2, err := sshx.Dial(ctx, t2)
		if err != nil {
			return fmt.Errorf("ورود با کلید پنل ناموفق بود (اطلاعات قبلی حفظ شد): %w", err)
		}
		c2.Close()
		if err := s.S.SaveSSH(context.Background(), store.SSHCred{NodeID: n.ID, Username: t.User, Port: t.Port, AuthMethod: "panel_key", HostKey: pinned}); err != nil {
			return err
		}
		j.Logf("✔ کلید پنل فعال شد؛ رمز یا کلید خصوصی قبلی از پنل حذف شد.")
		return nil
	})
}

// revokePanelKey removes the panel's key from a node and forgets the node's
// SSH credentials (routine updates still work through the agent).
func (s *Server) revokePanelKey(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, err)
		return
	}
	c0, err := s.S.GetSSH(r.Context(), id)
	if err != nil || c0.AuthMethod != "panel_key" {
		badRequest(w, "این نود با کلید پنل مدیریت نمی‌شود")
		return
	}
	n, t, err := s.sshTarget(r.Context(), id)
	if err != nil {
		writeErr(w, err)
		return
	}
	priv := t.PrivateKey
	ident, err := s.panelIdentity(r.Context(), priv)
	if err != nil {
		writeErr(w, err)
		return
	}
	s.sshJob(w, r, "node_ssh_revoke_panel_key", n.Name, func(ctx context.Context, j *jobs.Job) error {
		c, err := sshx.Dial(ctx, t)
		if err != nil {
			return err
		}
		err = c.Run(ctx, removeKeyCmd(ident.AuthorizedLine), nil, j)
		c.Close()
		if err != nil {
			return err
		}
		if err := s.S.DeleteSSH(context.Background(), n.ID); err != nil {
			return err
		}
		j.Logf("✔ کلید پنل از نود حذف و اطلاعات SSH این نود از پنل پاک شد.")
		return nil
	})
}

// rotatePanelSSHKey moves every node managed with the panel key to a new key:
// add the new key, verify a login with it, remove the old one. The new key
// becomes current only when every node succeeded (re-run to retry).
func (s *Server) rotatePanelSSHKey(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	cur, err := s.S.PanelSSHKey(ctx)
	if err != nil {
		writeErr(w, err)
		return
	}
	next, err := s.S.PanelSSHNextKey(ctx)
	if err != nil {
		writeErr(w, err)
		return
	}
	curID, _ := s.panelIdentity(ctx, cur)
	nextID, err := s.panelIdentity(ctx, next)
	if err != nil {
		writeErr(w, err)
		return
	}
	nodes, err := s.S.ListNodes(ctx)
	if err != nil {
		writeErr(w, err)
		return
	}
	s.sshJob(w, r, "panel_ssh_key_rotate", nextID.Fingerprint, func(ctx context.Context, j *jobs.Job) error {
		var failed []string
		for _, n := range nodes {
			c0, err := s.S.GetSSH(ctx, n.ID)
			if err != nil || c0.AuthMethod != "panel_key" {
				continue
			}
			j.Logf("» " + n.Name + " ...")
			t := sshx.Target{Host: n.Address, Port: c0.Port, User: c0.Username, PrivateKey: cur, HostKey: c0.HostKey}
			if err := rotateOn(ctx, t, next, curID.AuthorizedLine, nextID.AuthorizedLine, j); err != nil {
				j.Logf("✖ " + n.Name + ": " + err.Error())
				failed = append(failed, n.Name)
				continue
			}
			j.Logf("✔ " + n.Name)
		}
		if len(failed) > 0 {
			return fmt.Errorf("کلید روی این نودها عوض نشد (کلید فعلی همچنان معتبر است؛ دوباره اجرا کنید): %s", strings.Join(failed, ", "))
		}
		if err := s.S.CommitPanelSSHRotation(context.Background()); err != nil {
			return err
		}
		j.Logf("✔ کلید SSH پنل عوض شد: " + nextID.Fingerprint)
		return nil
	})
}

func rotateOn(ctx context.Context, t sshx.Target, next, oldLine, newLine string, j *jobs.Job) error {
	c, err := sshx.Dial(ctx, t)
	if err != nil {
		return err
	}
	err = c.Run(ctx, addKeyCmd(newLine), nil, j)
	c.Close()
	if err != nil {
		return err
	}
	t.PrivateKey = next
	c2, err := sshx.Dial(ctx, t)
	if err != nil {
		return errors.New("ورود با کلید جدید ناموفق بود")
	}
	defer c2.Close()
	return c2.Run(ctx, removeKeyCmd(oldLine), nil, j)
}
