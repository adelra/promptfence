package detect

import (
	"testing"

	"github.com/adelrahimi/promptfence/config"
)

func TestScanBlocksCredentials(t *testing.T) {
	cfg := &config.Config{
		Upstream: config.UpstreamConfig{
			Cloud: config.CloudConfig{URL: "https://api.openai.com"},
		},
		Rules: []config.Rule{
			{
				Name:     "secrets",
				Patterns: []string{"aws_access_key", "private_key"},
				Action:   "block",
				Message:  "blocked",
			},
		},
	}

	engine := NewEngine(cfg)

	tests := []struct {
		name   string
		input  string
		action string
	}{
		{"aws key", "my key is AKIAIOSFODNN7EXAMPLE", "block"},
		{"private key", "-----BEGIN RSA PRIVATE KEY-----", "block"},
		{"clean text", "hello world, how are you?", ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := engine.Scan(tt.input)
			if result.Action != tt.action {
				t.Errorf("expected action %q, got %q", tt.action, result.Action)
			}
		})
	}
}

func TestScanRedactsPII(t *testing.T) {
	cfg := &config.Config{
		Upstream: config.UpstreamConfig{
			Cloud: config.CloudConfig{URL: "https://api.openai.com"},
		},
		Rules: []config.Rule{
			{
				Name:     "pii",
				Patterns: []string{"email", "ssn"},
				Action:   "redact",
				Restore:  true,
			},
		},
	}

	engine := NewEngine(cfg)

	result := engine.Scan("Contact john@example.com or SSN 123-45-6789")
	if result.Action != "redact" {
		t.Fatalf("expected redact, got %q", result.Action)
	}
	if len(result.Matches) < 2 {
		t.Fatalf("expected at least 2 matches, got %d", len(result.Matches))
	}
}

func TestScanCustomPatterns(t *testing.T) {
	cfg := &config.Config{
		Upstream: config.UpstreamConfig{
			Cloud: config.CloudConfig{URL: "https://api.openai.com"},
		},
		Rules: []config.Rule{
			{
				Name:    "internal",
				Custom:  []string{`ACME-\d{4}`},
				Action:  "redact",
				Restore: true,
			},
		},
	}

	engine := NewEngine(cfg)
	result := engine.Scan("Working on ticket ACME-1234")
	if result.Action != "redact" {
		t.Errorf("expected redact, got %q", result.Action)
	}
}

func TestActionPriority(t *testing.T) {
	cfg := &config.Config{
		Upstream: config.UpstreamConfig{
			Cloud: config.CloudConfig{URL: "https://api.openai.com"},
		},
		Rules: []config.Rule{
			{
				Name:     "pii",
				Patterns: []string{"email"},
				Action:   "redact",
			},
			{
				Name:     "secrets",
				Patterns: []string{"aws_access_key"},
				Action:   "block",
				Message:  "blocked",
			},
		},
	}

	engine := NewEngine(cfg)
	result := engine.Scan("email john@example.com key AKIAIOSFODNN7EXAMPLE")
	if result.Action != "block" {
		t.Errorf("expected block (highest priority), got %q", result.Action)
	}
}

func TestRedactAndRestore(t *testing.T) {
	cfg := &config.Config{
		Upstream: config.UpstreamConfig{
			Cloud: config.CloudConfig{URL: "https://api.openai.com"},
		},
		Rules: []config.Rule{
			{
				Name:     "pii",
				Patterns: []string{"email"},
				Action:   "redact",
				Restore:  true,
			},
		},
	}

	engine := NewEngine(cfg)
	text := "Contact john@example.com for details"

	result := engine.Scan(text)
	tokenizer := NewTokenizer()
	redacted := engine.Redact(text, result.Matches, tokenizer)

	if redacted == text {
		t.Fatal("redacted text should differ from original")
	}
	if indexOf(redacted, "john@example.com") >= 0 {
		t.Fatal("email should be redacted")
	}

	restored := tokenizer.Restore(redacted)
	if restored != text {
		t.Errorf("restored text should match original\ngot:  %q\nwant: %q", restored, text)
	}
}
