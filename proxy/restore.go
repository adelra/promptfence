package proxy

import (
	"github.com/adelrahimi/promptfence/detect"
)

func RestoreResponse(body string, tokenizer *detect.Tokenizer) string {
	return tokenizer.Restore(body)
}
