package config

type Config struct {
	Listen   string          `yaml:"listen"`
	Upstream UpstreamConfig  `yaml:"upstream"`
	Rules    []Rule          `yaml:"rules"`
	Presets  []string        `yaml:"presets"`
	Stats    StatsConfig     `yaml:"stats"`
}

type UpstreamConfig struct {
	Cloud CloudConfig `yaml:"cloud"`
}

type CloudConfig struct {
	URL       string `yaml:"url"`
	APIKeyEnv string `yaml:"api_key_env"`
}

type Rule struct {
	Name     string   `yaml:"name"`
	Patterns []string `yaml:"patterns"`
	Custom   []string `yaml:"custom"`
	Action   string   `yaml:"action"` // block, redact
	Message  string   `yaml:"message"`
	Restore  bool     `yaml:"restore"`
}

type StatsConfig struct {
	Enabled  bool   `yaml:"enabled"`
	Endpoint string `yaml:"endpoint"`
}
