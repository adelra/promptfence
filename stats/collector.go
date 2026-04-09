package stats

import (
	"encoding/json"
	"net/http"
	"sync"
	"time"
)

type Collector struct {
	mu        sync.Mutex
	startTime time.Time
	total     int64
	blocked   int64
	redacted  int64
	passed    int64
	matches   int64
}

type Stats struct {
	Uptime     string `json:"uptime"`
	Total      int64  `json:"total_requests"`
	Blocked    int64  `json:"blocked"`
	Redacted   int64  `json:"redacted"`
	Passed     int64  `json:"passed"`
	MatchCount int64  `json:"total_matches"`
}

func NewCollector() *Collector {
	return &Collector{
		startTime: time.Now(),
	}
}

func (c *Collector) Record(action string, matchCount int) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.total++
	c.matches += int64(matchCount)

	switch action {
	case "block":
		c.blocked++
	case "redact":
		c.redacted++
	default:
		c.passed++
	}
}

func (c *Collector) Get() Stats {
	c.mu.Lock()
	defer c.mu.Unlock()

	return Stats{
		Uptime:     time.Since(c.startTime).Round(time.Second).String(),
		Total:      c.total,
		Blocked:    c.blocked,
		Redacted:   c.redacted,
		Passed:     c.passed,
		MatchCount: c.matches,
	}
}

func (c *Collector) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(c.Get())
}
