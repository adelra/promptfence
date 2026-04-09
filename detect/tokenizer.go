package detect

import (
	"fmt"
	"sync"
)

type Tokenizer struct {
	mu       sync.Mutex
	forward  map[string]string // original -> token
	reverse  map[string]string // token -> original
	counters map[string]int    // category -> next counter
}

func NewTokenizer() *Tokenizer {
	return &Tokenizer{
		forward:  make(map[string]string),
		reverse:  make(map[string]string),
		counters: make(map[string]int),
	}
}

func (t *Tokenizer) Tokenize(original string, category string) string {
	t.mu.Lock()
	defer t.mu.Unlock()

	if token, ok := t.forward[original]; ok {
		return token
	}

	t.counters[category]++
	token := fmt.Sprintf("<%s_%d>", category, t.counters[category])

	t.forward[original] = token
	t.reverse[token] = original

	return token
}

func (t *Tokenizer) Restore(text string) string {
	t.mu.Lock()
	defer t.mu.Unlock()

	result := text
	for token, original := range t.reverse {
		for {
			idx := indexOf(result, token)
			if idx < 0 {
				break
			}
			result = result[:idx] + original + result[idx+len(token):]
		}
	}
	return result
}

func (t *Tokenizer) ReverseMap() map[string]string {
	t.mu.Lock()
	defer t.mu.Unlock()

	m := make(map[string]string, len(t.reverse))
	for k, v := range t.reverse {
		m[k] = v
	}
	return m
}

func indexOf(s, substr string) int {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return i
		}
	}
	return -1
}
