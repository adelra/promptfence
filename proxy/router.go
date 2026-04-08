package proxy

import (
	"fmt"
	"net/http"
	"net/url"
	"os"

	"github.com/adelrahimi/promptfence/config"
)

type Router struct {
	cloudURL *url.URL
	apiKey   string
}

func NewRouter(cfg *config.Config) (*Router, error) {
	cloudURL, err := url.Parse(cfg.Upstream.Cloud.URL)
	if err != nil {
		return nil, fmt.Errorf("parsing cloud URL: %w", err)
	}

	r := &Router{
		cloudURL: cloudURL,
	}

	if cfg.Upstream.Cloud.APIKeyEnv != "" {
		r.apiKey = os.Getenv(cfg.Upstream.Cloud.APIKeyEnv)
	}

	return r, nil
}

func (r *Router) CloudURL() *url.URL { return r.cloudURL }
func (r *Router) APIKey() string     { return r.apiKey }

func (r *Router) SetCloudHeaders(req *http.Request) {
	if r.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+r.apiKey)
	}
}
