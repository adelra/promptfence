package config

import (
	"fmt"
	"os"

	"gopkg.in/yaml.v3"
)

func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading config: %w", err)
	}

	cfg := &Config{}
	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("parsing config: %w", err)
	}

	applyDefaults(cfg)

	if err := validate(cfg); err != nil {
		return nil, fmt.Errorf("invalid config: %w", err)
	}

	return cfg, nil
}

func validate(cfg *Config) error {
	if cfg.Upstream.Cloud.URL == "" {
		return fmt.Errorf("upstream.cloud.url is required")
	}
	for i, r := range cfg.Rules {
		switch r.Action {
		case "block", "redact":
		default:
			return fmt.Errorf("rule[%d] %q: invalid action %q (must be block or redact)", i, r.Name, r.Action)
		}
	}
	return nil
}
