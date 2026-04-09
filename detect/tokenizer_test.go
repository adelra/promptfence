package detect

import "testing"

func TestTokenizerDeterministic(t *testing.T) {
	tok := NewTokenizer()

	t1 := tok.Tokenize("john@example.com", "EMAIL")
	t2 := tok.Tokenize("john@example.com", "EMAIL")

	if t1 != t2 {
		t.Errorf("same input should produce same token: %q vs %q", t1, t2)
	}

	t3 := tok.Tokenize("jane@example.com", "EMAIL")
	if t1 == t3 {
		t.Error("different inputs should produce different tokens")
	}
}

func TestTokenizerRestore(t *testing.T) {
	tok := NewTokenizer()

	token := tok.Tokenize("john@example.com", "EMAIL")
	text := "Send to " + token + " please"
	restored := tok.Restore(text)

	expected := "Send to john@example.com please"
	if restored != expected {
		t.Errorf("expected %q, got %q", expected, restored)
	}
}

func TestTokenizerMultiple(t *testing.T) {
	tok := NewTokenizer()

	t1 := tok.Tokenize("john@example.com", "EMAIL")
	t2 := tok.Tokenize("555-123-4567", "PHONE")

	text := "Contact " + t1 + " or call " + t2
	restored := tok.Restore(text)

	expected := "Contact john@example.com or call 555-123-4567"
	if restored != expected {
		t.Errorf("expected %q, got %q", expected, restored)
	}
}
