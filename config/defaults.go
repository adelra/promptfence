package config

func applyDefaults(cfg *Config) {
	if cfg.Listen == "" {
		cfg.Listen = "127.0.0.1:4100"
	}
	if cfg.Stats.Endpoint == "" {
		cfg.Stats.Endpoint = "/stats"
	}
}

func Default() *Config {
	return &Config{
		Listen: "127.0.0.1:4100",
		Upstream: UpstreamConfig{
			Cloud: CloudConfig{
				URL:       "https://api.openai.com",
				APIKeyEnv: "OPENAI_API_KEY",
			},
		},
		Rules: []Rule{
			{
				Name:     "credentials",
				Patterns: []string{"aws_access_key", "aws_secret_key", "github_token", "jwt_token", "generic_api_key", "private_key"},
				Action:   "block",
				Message:  "Blocked: prompt contains credentials or secrets",
			},
			{
				Name:     "contact-pii",
				Patterns: []string{"email", "phone_us", "ssn"},
				Action:   "redact",
				Restore:  true,
			},
		},
		Presets: []string{},
		Stats: StatsConfig{
			Enabled:  true,
			Endpoint: "/stats",
		},
	}
}
