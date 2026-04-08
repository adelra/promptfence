package cmd

import (
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"

	"github.com/adelrahimi/promptfence/config"
	"github.com/adelrahimi/promptfence/detect"
	"github.com/adelrahimi/promptfence/proxy"
	"github.com/adelrahimi/promptfence/stats"
)

func runServe() error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	configPath := fs.String("config", "promptfence.yaml", "path to config file")
	listen := fs.String("listen", "", "override listen address (e.g. 127.0.0.1:4100)")
	fs.Parse(os.Args[2:])

	var cfg *config.Config

	if _, err := os.Stat(*configPath); err == nil {
		loaded, err := config.Load(*configPath)
		if err != nil {
			return fmt.Errorf("loading config: %w", err)
		}
		cfg = loaded
		log.Printf("Loaded config from %s", *configPath)
	} else {
		cfg = config.Default()
		log.Println("No config file found, using defaults (block credentials, redact PII)")
	}

	if *listen != "" {
		cfg.Listen = *listen
	}

	engine := detect.NewEngine(cfg)
	collector := stats.NewCollector()

	router, err := proxy.NewRouter(cfg)
	if err != nil {
		return fmt.Errorf("creating router: %w", err)
	}

	handler := proxy.NewHandler(cfg, engine, router, collector)

	log.Printf("PromptFence listening on %s", cfg.Listen)
	log.Printf("  Cloud upstream: %s", cfg.Upstream.Cloud.URL)
	log.Printf("  Rules: %d loaded", len(cfg.Rules))
	if cfg.Stats.Enabled {
		log.Printf("  Stats: %s", cfg.Stats.Endpoint)
	}

	return http.ListenAndServe(cfg.Listen, handler)
}
