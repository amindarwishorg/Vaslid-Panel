// Command vaslid-panel is the Vaslid control plane.
//
//	vaslid-panel run                      start the panel (systemd)
//	vaslid-panel setup --domain D         install/repair on this server (used by install.sh)
//	vaslid-panel admin reset-password     print a new owner password
//	vaslid-panel backup FILE              write a backup archive
//	vaslid-panel version
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/amindarwishorg/vaslid-panel/internal/api"
	"github.com/amindarwishorg/vaslid-panel/internal/auth"
	"github.com/amindarwishorg/vaslid-panel/internal/backup"
	"github.com/amindarwishorg/vaslid-panel/internal/certs"
	"github.com/amindarwishorg/vaslid-panel/internal/db"
	"github.com/amindarwishorg/vaslid-panel/internal/jobs"
	"github.com/amindarwishorg/vaslid-panel/internal/nodes"
	"github.com/amindarwishorg/vaslid-panel/internal/secretbox"
	"github.com/amindarwishorg/vaslid-panel/internal/store"
	"github.com/amindarwishorg/vaslid-panel/internal/telemetry"
	"github.com/amindarwishorg/vaslid-panel/internal/tlsx"
	"github.com/amindarwishorg/vaslid-panel/internal/version"
	"github.com/amindarwishorg/vaslid-panel/internal/webui"
)

// Dirs are the panel's filesystem locations.
type Dirs struct {
	Etc  string // /etc/vaslid
	Data string // /var/lib/vaslid
}

func (d Dirs) paths() backup.Paths {
	return backup.Paths{DBPath: filepath.Join(d.Data, "vaslid.db"), MasterKey: filepath.Join(d.Etc, "master.key"), PKIDir: filepath.Join(d.Etc, "pki"), ACMEDir: filepath.Join(d.Data, "acme")}
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func defaultDirs() Dirs {
	return Dirs{Etc: env("VASLID_ETC", "/etc/vaslid"), Data: env("VASLID_DATA", "/var/lib/vaslid")}
}

func openStore(d Dirs) (*store.Store, error) {
	if err := os.MkdirAll(d.Data, 0o700); err != nil {
		return nil, err
	}
	// a restore that did not finish (crash, power loss) is rolled back
	// before anything reads the database or the key
	if rolled, err := backup.RecoverInterrupted(d.paths()); err != nil {
		return nil, fmt.Errorf("interrupted restore: %w", err)
	} else if rolled {
		fmt.Fprintln(os.Stderr, "vaslid: an interrupted restore was rolled back to the state before it")
	}
	key, err := secretbox.LoadOrCreateKey(filepath.Join(d.Etc, "master.key"))
	if err != nil {
		return nil, err
	}
	box, err := secretbox.New(key)
	if err != nil {
		return nil, err
	}
	dbh, err := db.Open(filepath.Join(d.Data, "vaslid.db"))
	if err != nil {
		return nil, err
	}
	s := store.New(dbh, box)
	if tz := os.Getenv("VASLID_TZ"); tz != "" {
		if loc, err := time.LoadLocation(tz); err == nil {
			s.Loc = loc
		}
	}
	return s, s.EnsureDefaults(context.Background())
}

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	switch os.Args[1] {
	case "version":
		fmt.Printf("vaslid-panel %s (%s) schema v%d contract v%d\n", version.Version, version.Commit, db.LatestVersion(), version.ContractVersion)
	case "run":
		if err := run(); err != nil {
			fmt.Fprintln(os.Stderr, "Vaslid:", err)
			os.Exit(1)
		}
	case "setup":
		if err := setup(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "Vaslid setup failed:", err)
			os.Exit(1)
		}
	case "admin":
		if err := adminCmd(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "Vaslid:", err)
			os.Exit(1)
		}
	case "backup":
		if len(os.Args) < 3 {
			usage()
		}
		if err := backupCmd(os.Args[2]); err != nil {
			fmt.Fprintln(os.Stderr, "Vaslid:", err)
			os.Exit(1)
		}
	case "migrate-db":
		// used by update-panel.sh: apply migrations and exit (non-zero on failure)
		s, err := openStore(defaultDirs())
		if err != nil {
			fmt.Fprintln(os.Stderr, "Vaslid: migration failed:", err)
			os.Exit(1)
		}
		v, _ := db.CurrentVersion(context.Background(), s.DB)
		fmt.Printf("schema v%d\n", v)
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: vaslid-panel run|setup|admin|backup|migrate-db|version")
	os.Exit(2)
}

func run() error {
	level := slog.LevelInfo
	if os.Getenv("VASLID_LOG_LEVEL") == "debug" { // panel.env: timings of lease top-ups etc.
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
	slog.SetDefault(log)
	d := defaultDirs()
	s, err := openStore(d)
	if err != nil {
		return err
	}
	ca, err := certs.LoadOrCreateCA(filepath.Join(d.Etc, "pki"))
	if err != nil {
		return err
	}
	if ip := detectPublicIP(); ip != "" && s.Setting(context.Background(), store.SetPanelPublicIP) == "" {
		s.SetSetting(context.Background(), store.SetPanelPublicIP, ip)
	}
	sampler := telemetry.New()
	sampler.Sample()
	tlsm := tlsx.New(s, filepath.Join(d.Data, "acme"), os.Getenv("VASLID_ACME_DIRECTORY"))
	srv := &api.Server{S: s, CA: ca, Jobs: jobs.NewRegistry(), Sampler: sampler, Paths: d.paths(), TLS: tlsm, Log: log, Web: webui.Handler(), Started: time.Now()}
	exe, _ := os.Executable()
	srv.Executable = exe
	mgr := nodes.NewManager(s, ca, srv.Env, log)
	srv.Nodes = mgr

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	srv.Restart = func() { log.Info("restart requested"); stop() }

	go mgr.Run(ctx)
	go srv.PingLoop(ctx)
	go srv.XrayAutoLoop(ctx)    // v1.6.0: automatic Xray updates (off unless enabled per node)
	srv.UpgradeDomainCerts(ctx) // v1.6.0: self-signed automatic IKEv2/Hysteria2 cores of IPs with a domain
	go func() {
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		day := time.NewTicker(12 * time.Hour)
		defer day.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				sampler.Sample()
			case <-day.C:
				s.PruneHistory(ctx)
				s.PruneAudit(ctx, 90*24*time.Hour)
				if days, _ := strconv.Atoi(s.Setting(ctx, store.SetDeviceExpiryDays)); days > 0 {
					if n := s.PruneDevices(ctx, days); n > 0 {
						s.Audit(ctx, "system", "devices_expired", "", fmt.Sprintf("%d devices not seen for %d days removed", n, days), "")
					}
				}
			}
		}
	}()
	if dom := s.Setting(ctx, store.SetPanelDomain); dom != "" && net.ParseIP(dom) == nil {
		go func() {
			c, cancel := context.WithTimeout(ctx, 3*time.Minute)
			defer cancel()
			if err := tlsm.Obtain(c, dom); err != nil {
				log.Warn("certificate", "domain", dom, "err", err)
			}
		}()
	}

	handler := srv.Handler()
	listen := env("VASLID_LISTEN", ":"+firstNonEmpty(s.Setting(ctx, store.SetPanelPort), "443"))
	httpListen := env("VASLID_HTTP_LISTEN", ":80")
	errc := make(chan error, 2)
	var servers []*http.Server
	if os.Getenv("VASLID_TLS") == "off" {
		// Development / behind a TLS terminating proxy only.
		hs := &http.Server{Addr: listen, Handler: handler, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 120 * time.Second}
		servers = append(servers, hs)
		go func() { errc <- hs.ListenAndServe() }()
	} else {
		hs := &http.Server{Addr: listen, Handler: handler, TLSConfig: tlsm.TLSConfig(), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 120 * time.Second}
		hh := &http.Server{Addr: httpListen, Handler: tlsm.HTTPHandler(), ReadHeaderTimeout: 10 * time.Second}
		servers = append(servers, hs, hh)
		go func() { errc <- hs.ListenAndServeTLS("", "") }()
		go func() { errc <- hh.ListenAndServe() }()
	}
	log.Info("vaslid-panel started", "version", version.Version, "listen", listen)
	select {
	case <-ctx.Done():
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			stop()
			return err
		}
	}
	sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, hs := range servers {
		hs.Shutdown(sctx)
	}
	s.DB.Close()
	return nil
}

func firstNonEmpty(v ...string) string {
	for _, x := range v {
		if x != "" {
			return x
		}
	}
	return ""
}

// detectPublicIP returns the source address used to reach the internet.
func detectPublicIP() string {
	c, err := net.Dial("udp", "1.1.1.1:53")
	if err != nil {
		return ""
	}
	defer c.Close()
	ip := c.LocalAddr().(*net.UDPAddr).IP
	if ip.IsPrivate() || ip.IsLoopback() {
		return ""
	}
	return ip.String()
}

func adminCmd(args []string) error {
	if len(args) < 1 {
		return errors.New("usage: vaslid-panel admin reset-password [username] | create-owner USER | delete USER")
	}
	s, err := openStore(defaultDirs())
	if err != nil {
		return err
	}
	ctx := context.Background()
	switch args[0] {
	case "reset-password":
		name := "admin"
		if len(args) > 1 {
			name = args[1]
		}
		a, err := s.GetAdminByName(ctx, name)
		if err != nil {
			return fmt.Errorf("admin %q not found", name)
		}
		pw := auth.RandomAlnum(16)
		if err := s.SetPassword(ctx, a.ID, pw); err != nil {
			return err
		}
		s.DisableTOTP(ctx, a.ID)
		fmt.Printf("username: %s\npassword: %s\n(two-factor authentication was disabled for recovery)\n", name, pw)
	case "create-owner":
		if len(args) < 2 {
			return errors.New("usage: vaslid-panel admin create-owner USERNAME")
		}
		pw := auth.RandomAlnum(16)
		if os.Getenv("VASLID_OWNER_PASSWORD") != "" {
			pw = os.Getenv("VASLID_OWNER_PASSWORD")
		}
		if _, err := s.CreateAdmin(ctx, args[1], pw, true, nil); err != nil {
			return err
		}
		fmt.Printf("username: %s\npassword: %s\n", args[1], pw)
	case "delete":
		if len(args) < 2 {
			return errors.New("usage: vaslid-panel admin delete USERNAME")
		}
		if err := s.RemoveAdminByName(ctx, args[1]); err != nil {
			return err
		}
		fmt.Printf("admin %s deleted\n", args[1])
	default:
		return errors.New("unknown admin command")
	}
	return nil
}

func backupCmd(path string) error {
	d := defaultDirs()
	s, err := openStore(d)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	return backup.Create(context.Background(), s.DB, d.paths(), f)
}

var _ = flag.CommandLine
