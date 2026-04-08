package detect

import (
	"regexp"
	"sort"

	"github.com/adelrahimi/promptfence/config"
)

type Match struct {
	RuleName string
	Pattern  string
	Action   string
	Value    string
	Start    int
	End      int
}

type Engine struct {
	rules         []compiledRule
}

type compiledRule struct {
	name     string
	action   string
	message  string
	restore  bool
	patterns []compiledPattern
}

type compiledPattern struct {
	name  string
	regex *regexp.Regexp
}

func NewEngine(cfg *config.Config) *Engine {
	e := &Engine{}

	// Expand presets into patterns
	presetPatterns := map[string]bool{}
	for _, preset := range cfg.Presets {
		if names, ok := Presets[preset]; ok {
			for _, n := range names {
				presetPatterns[n] = true
			}
		}
	}

	for _, r := range cfg.Rules {
		cr := compiledRule{
			name:    r.Name,
			action:  r.Action,
			message: r.Message,
			restore: r.Restore,
		}

		for _, pName := range r.Patterns {
			if p, ok := BuiltinPatterns[pName]; ok {
				cr.patterns = append(cr.patterns, compiledPattern{
					name:  p.Name,
					regex: p.Regex,
				})
			}
		}

		for _, custom := range r.Custom {
			re, err := regexp.Compile(custom)
			if err == nil {
				cr.patterns = append(cr.patterns, compiledPattern{
					name:  "custom:" + custom,
					regex: re,
				})
			}
		}

		e.rules = append(e.rules, cr)
	}

	// Add preset patterns as a catch-all redact rule if not already covered
	if len(presetPatterns) > 0 {
		cr := compiledRule{
			name:    "preset",
			action:  "redact",
			restore: true,
		}
		for pName := range presetPatterns {
			if p, ok := BuiltinPatterns[pName]; ok {
				cr.patterns = append(cr.patterns, compiledPattern{
					name:  p.Name,
					regex: p.Regex,
				})
			}
		}
		if len(cr.patterns) > 0 {
			e.rules = append(e.rules, cr)
		}
	}

	return e
}

type ScanResult struct {
	Action   string // highest-priority action: block > redact
	Message  string
	Matches  []Match
}

func (e *Engine) Scan(text string) ScanResult {
	var result ScanResult
	seen := map[string]bool{}

	for _, rule := range e.rules {
		for _, pat := range rule.patterns {
			locs := pat.regex.FindAllStringIndex(text, -1)
			for _, loc := range locs {
				val := text[loc[0]:loc[1]]
				key := val + ":" + pat.name
				if seen[key] {
					continue
				}
				seen[key] = true

				result.Matches = append(result.Matches, Match{
					RuleName: rule.name,
					Pattern:  pat.name,
					Action:   rule.action,
					Value:    val,
					Start:    loc[0],
					End:      loc[1],
				})

				if actionPriority(rule.action) > actionPriority(result.Action) {
					result.Action = rule.action
					result.Message = rule.message
				}
			}
		}
	}

	return result
}

func (e *Engine) Redact(text string, matches []Match, tokenizer *Tokenizer) string {
	// Filter to redact-only matches
	var redacts []Match
	for _, m := range matches {
		if m.Action == "redact" {
			redacts = append(redacts, m)
		}
	}
	if len(redacts) == 0 {
		return text
	}

	// Sort by start position ascending, longer matches first for ties
	sort.Slice(redacts, func(i, j int) bool {
		if redacts[i].Start == redacts[j].Start {
			return redacts[i].End > redacts[j].End
		}
		return redacts[i].Start < redacts[j].Start
	})

	// Remove overlapping matches — keep the first (longest at each position)
	filtered := redacts[:1]
	for _, m := range redacts[1:] {
		last := filtered[len(filtered)-1]
		if m.Start >= last.End {
			filtered = append(filtered, m)
		}
	}

	// Apply replacements in reverse order to preserve indices
	result := text
	for i := len(filtered) - 1; i >= 0; i-- {
		m := filtered[i]
		token := tokenizer.Tokenize(m.Value, m.Pattern)
		result = result[:m.Start] + token + result[m.End:]
	}
	return result
}

func actionPriority(action string) int {
	switch action {
	case "block":
		return 2
	case "redact":
		return 1
	default:
		return 0
	}
}
