package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/amindarwishorg/vaslid-panel/internal/db"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/amindarwishorg/vaslid-panel/internal/auth"
	"github.com/amindarwishorg/vaslid-panel/internal/backup"
	"github.com/amindarwishorg/vaslid-panel/internal/certs"
	"github.com/amindarwishorg/vaslid-panel/internal/store"
)

const unit = `[Unit]
Description=Vaslid Panel
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/vaslid-panel run
Restart=always
RestartSec=2
EnvironmentFile=-/etc/vaslid/panel.env
LimitNOFILE=1048576
# Hardening: the panel needs only its own state, low ports and outbound network.
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=/etc/vaslid /var/lib/vaslid
# the GitHub token of a private repository is for the installers only: a
# file-read bug in the internet-facing panel must not expose it
InaccessiblePaths=-/etc/vaslid/github-token
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
LockPersonality=true
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
`

func say(format string, a ...any) { fmt.Printf("Vaslid: "+format+"\n", a...) }

func publicIPv4(ctx context.Context) string {
	if ip := detectPublicIP(); ip != "" {
		return ip
	}
	// Behind 1:1 NAT the local address is private; ask an external echo service.
	for _, u := range []string{"https://api.ipify.org", "https://ipv4.icanhazip.com"} {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		resp, err := (&http.Client{Timeout: 8 * time.Second}).Do(req)
		if err != nil {
			continue
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 64))
		resp.Body.Close()
		if ip := net.ParseIP(strings.TrimSpace(string(b))); ip != nil && ip.To4() != nil {
			return ip.String()
		}
	}
	return ""
}

func setup(args []string) error {
	fs := flag.NewFlagSet("setup", flag.ExitOnError)
	domain := fs.String("domain", "", "panel domain (A record must point to this server)")
	restore := fs.String("restore", "", "restore this backup archive before starting")
	port := fs.Int("port", 443, "HTTPS port")
	email := fs.String("email", "", "ACME account e-mail (optional)")
	yes := fs.Bool("yes", false, "non interactive")
	skipDNS := fs.Bool("skip-dns-check", false, "do not verify that the domain points to this server")
	fs.Parse(args)
	_ = yes
	if os.Geteuid() != 0 {
		return errors.New("setup must run as root")
	}
	ctx := context.Background()
	d := defaultDirs()
	for _, dir := range []string{d.Etc, d.Data} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		os.Chmod(dir, 0o700)
	}
	// A backup to restore is read and checked first: a refused backup (for
	// example from a newer panel) must leave the running panel and its
	// binary untouched. Found in the v1.0.1 rollback test: v1.0.0 stopped
	// the panel before refusing a newer backup.
	var staged *backup.Staged
	if *restore != "" {
		f, err := os.Open(*restore)
		if err != nil {
			return err
		}
		staged, err = backup.Stage(f, 4<<30)
		f.Close()
		if err != nil {
			return fmt.Errorf("backup: %w (nothing was changed)", err)
		}
	}
	// An existing database newer than this binary (a rollback without
	// --restore): refuse before the binary or the service are touched.
	if staged == nil {
		if err := db.CheckNotNewer(d.paths().DBPath); err != nil {
			return fmt.Errorf("%w — to roll back, run this installer with --restore and the pre-update backup (nothing was changed)", err)
		}
	}
	// Install the binary itself.
	self, _ := os.Executable()
	if self != "/usr/local/bin/vaslid-panel" {
		b, err := os.ReadFile(self)
		if err != nil {
			return err
		}
		if err := os.WriteFile("/usr/local/bin/vaslid-panel.new", b, 0o755); err != nil {
			return err
		}
		if err := os.Rename("/usr/local/bin/vaslid-panel.new", "/usr/local/bin/vaslid-panel"); err != nil {
			return err
		}
		say("binary installed to /usr/local/bin/vaslid-panel")
	}
	exec.Command("systemctl", "stop", "vaslid-panel").Run()
	if staged != nil {
		if err := staged.Install(d.paths()); err != nil {
			return fmt.Errorf("restore: %w", err)
		}
		say("backup from version %s restored", staged.Manifest.Version)
	}
	s, err := openStore(d)
	if err != nil {
		return err
	}
	defer s.DB.Close()
	if _, err := certs.LoadOrCreateCA(filepath.Join(d.Etc, "pki")); err != nil {
		return err
	}
	ip := publicIPv4(ctx)
	if ip != "" {
		s.SetSetting(ctx, store.SetPanelPublicIP, ip)
		say("public IPv4: %s", ip)
	}
	if *domain != "" {
		*domain = strings.ToLower(strings.TrimSpace(*domain))
		if !store.ValidAddress(*domain) {
			return fmt.Errorf("invalid domain %q", *domain)
		}
		if !*skipDNS && ip != "" && net.ParseIP(*domain) == nil {
			addrs, err := net.DefaultResolver.LookupHost(ctx, *domain)
			ok := false
			for _, a := range addrs {
				ok = ok || a == ip
			}
			if err != nil || !ok {
				return fmt.Errorf("DNS: %s resolves to %v, not to this server (%s). Create an A record %s -> %s and run the command again", *domain, addrs, ip, *domain, ip)
			}
			say("DNS OK: %s -> %s", *domain, ip)
		}
		s.SetSetting(ctx, store.SetPanelDomain, *domain)
	}
	s.SetSetting(ctx, store.SetPanelPort, fmt.Sprint(*port))
	if *email != "" {
		s.SetSetting(ctx, store.SetACMEEmail, *email)
	}
	if s.Setting(ctx, store.SetPanelPath) == "/" {
		// A random admin path hides the login page from scanners.
		s.SetSetting(ctx, store.SetPanelPath, "/"+strings.ToLower(auth.RandomAlnum(10))+"/")
	}
	user, pass := "", ""
	if s.CountAdmins(ctx) == 0 {
		user, pass = "admin", auth.RandomAlnum(16)
		if _, err := s.CreateAdmin(ctx, user, pass, true, nil); err != nil {
			return err
		}
	}
	// panel.env: keep admin additions, (re)write the listen port line.
	envFile := filepath.Join(d.Etc, "panel.env")
	lines := []string{"# Vaslid panel environment", "VASLID_TZ=Asia/Tehran"}
	if b, err := os.ReadFile(envFile); err == nil {
		lines = nil
		for _, l := range strings.Split(strings.TrimRight(string(b), "\n"), "\n") {
			if !strings.HasPrefix(l, "VASLID_LISTEN=") {
				lines = append(lines, l)
			}
		}
	}
	lines = append(lines, fmt.Sprintf("VASLID_LISTEN=:%d", *port))
	if err := os.WriteFile(envFile, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		return err
	}
	if err := os.WriteFile("/etc/systemd/system/vaslid-panel.service", []byte(unit), 0o644); err != nil {
		return err
	}
	// Firewall: open HTTP (ACME) and HTTPS when ufw is active; never enable it ourselves.
	if out, err := exec.Command("ufw", "status").Output(); err == nil && strings.Contains(string(out), "Status: active") {
		exec.Command("ufw", "allow", "80/tcp").Run()
		exec.Command("ufw", "allow", fmt.Sprintf("%d/tcp", *port)).Run()
		say("ufw: opened 80/tcp and %d/tcp", *port)
	}
	s.DB.Close()
	for _, c := range [][]string{{"daemon-reload"}, {"enable", "vaslid-panel"}, {"restart", "vaslid-panel"}} {
		if out, err := exec.Command("systemctl", c...).CombinedOutput(); err != nil {
			return fmt.Errorf("systemctl %s: %v %s", strings.Join(c, " "), err, out)
		}
	}
	say("service started; waiting for health check ...")
	healthy := false
	tr := &http.Transport{TLSClientConfig: insecureLocal()}
	for i := 0; i < 30; i++ {
		resp, err := (&http.Client{Timeout: 3 * time.Second, Transport: tr}).Get(fmt.Sprintf("https://127.0.0.1:%d/api/health", *port))
		if err == nil {
			var h map[string]string
			json.NewDecoder(resp.Body).Decode(&h)
			resp.Body.Close()
			if h["status"] == "ok" {
				healthy = true
				break
			}
		}
		time.Sleep(time.Second)
	}
	if !healthy {
		return errors.New("panel did not become healthy; check: journalctl -u vaslid-panel -n 50")
	}
	s2, err := openStore(d)
	if err == nil {
		defer s2.DB.Close()
	}
	host := *domain
	if host == "" && s2 != nil {
		host = firstNonEmpty(s2.Setting(ctx, store.SetPanelDomain), ip)
	}
	path := "/"
	if s2 != nil {
		path = s2.Setting(ctx, store.SetPanelPath)
	}
	url := "https://" + host
	if *port != 443 {
		url += fmt.Sprintf(":%d", *port)
	}
	fmt.Println()
	fmt.Println("==================== Vaslid Panel ====================")
	fmt.Println(" Panel URL : " + url + path)
	if user != "" {
		fmt.Println(" Username  : " + user)
		fmt.Println(" Password  : " + pass)
		fmt.Println(" (save this password now; it is not shown again)")
	} else {
		fmt.Println(" Existing admin accounts were kept.")
		fmt.Println(" Forgot the password? vaslid-panel admin reset-password")
	}
	fmt.Println(" The free SSL certificate is issued automatically in")
	fmt.Println(" the background (port 80 must be reachable).")
	fmt.Println("======================================================")
	return nil
}
