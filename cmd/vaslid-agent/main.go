// Command vaslid-agent runs on every node server.
//
//	VASLID_ENROLL_TOKEN=TOKEN vaslid-agent enroll --panel https://panel.example.com --port 62050
//	(or --token TOKEN; the environment keeps it out of the process list)
//	vaslid-agent run
//	vaslid-agent version
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/amindarwishorg/vaslid-panel/internal/agent"
	"github.com/amindarwishorg/vaslid-panel/internal/version"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	switch os.Args[1] {
	case "version":
		fmt.Printf("vaslid-agent %s (%s) contract v%d\n", version.Version, version.Commit, version.ContractVersion)
	case "features":
		// read by the rollback guard (internal/agent/guard.go)
		for _, f := range agent.Features() {
			fmt.Println(f)
		}
	case "tunframe":
		// framer of a framed wg-reality carrier (v1.7.0), run by its unit:
		//   vaslid-agent tunframe relay PORT | exit LISTEN WGPORT
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		var err error
		args := os.Args[2:]
		num := func(i int) int {
			n := 0
			if i < len(args) {
				fmt.Sscanf(args[i], "%d", &n)
			}
			if n < 1024 || n > 65535 {
				fmt.Fprintln(os.Stderr, "tunframe: bad port")
				os.Exit(2)
			}
			return n
		}
		switch {
		case len(args) == 2 && args[0] == "relay":
			err = agent.FrameRelay(ctx, num(1), log)
		case len(args) == 3 && args[0] == "exit":
			err = agent.FrameExit(ctx, num(1), num(2), log)
		default:
			fmt.Fprintln(os.Stderr, "usage: vaslid-agent tunframe relay PORT | exit LISTEN WGPORT")
			os.Exit(2)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "tunframe:", err)
			os.Exit(1)
		}
	case "enroll":
		fs := flag.NewFlagSet("enroll", flag.ExitOnError)
		panel := fs.String("panel", "", "panel URL (https://...)")
		token := fs.String("token", "", "one-time enrolment token")
		port := fs.Int("port", 62050, "agent listen port")
		pin := fs.String("panel-sha256", "", "optional sha256 pin of the panel TLS certificate")
		etc := fs.String("etc", "/etc/vaslid-agent", "config directory")
		fs.Parse(os.Args[2:])
		if *token == "" {
			// preferred: the installer passes the one-time token in the
			// environment (readable by root only), not on the command line
			// (/proc/<pid>/cmdline is readable by every local user)
			*token = os.Getenv("VASLID_ENROLL_TOKEN")
		}
		if *panel == "" || *token == "" {
			fmt.Fprintln(os.Stderr, "enroll: --panel and --token are required")
			os.Exit(2)
		}
		cfg := agent.DefaultConfig()
		cfg.EtcDir = *etc
		if err := agent.Enroll(context.Background(), cfg, agent.EnrollOptions{PanelURL: *panel, Token: *token, Port: *port, PanelSHA256: *pin}); err != nil {
			fmt.Fprintln(os.Stderr, "Vaslid: enrolment failed:", err)
			os.Exit(1)
		}
		fmt.Println("Vaslid: node enrolled successfully")
	case "run":
		fs := flag.NewFlagSet("run", flag.ExitOnError)
		conf := fs.String("config", "/etc/vaslid-agent/agent.json", "agent config")
		fs.Parse(os.Args[2:])
		cfg, err := agent.LoadConfig(*conf)
		if err != nil {
			fmt.Fprintln(os.Stderr, "Vaslid: cannot read", *conf, "-", err)
			os.Exit(1)
		}
		if cfg.EtcDir == "" {
			cfg.EtcDir = filepath.Dir(*conf)
		}
		a, err := agent.New(cfg, agent.ExecRunner{}, log)
		if err != nil {
			fmt.Fprintln(os.Stderr, "Vaslid:", err)
			os.Exit(1)
		}
		// kernel quota (v1.4.0): off without nftables (the lease alone, as before)
		if !a.EnableKernelQuota() {
			log.Warn("kernel quota off: nft not available (install the nftables package)")
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		go a.Loop(ctx)
		log.Info("vaslid-agent started", "version", version.Version, "port", cfg.ListenPort, "node", cfg.NodeID)
		if err := a.Serve(ctx); err != nil {
			log.Error("server", "err", err)
			os.Exit(1)
		}
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: vaslid-agent enroll|run|version|features")
	os.Exit(2)
}
