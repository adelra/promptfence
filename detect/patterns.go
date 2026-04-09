package detect

import "regexp"

type PatternDef struct {
	Name     string
	Category string
	Regex    *regexp.Regexp
}

var BuiltinPatterns = map[string]PatternDef{}

func init() {
	for _, p := range builtinPatternList {
		BuiltinPatterns[p.Name] = p
	}
}

var builtinPatternList = []PatternDef{
	// === Email & Phone ===
	{Name: "email", Category: "pii", Regex: regexp.MustCompile(`[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}`)},
	{Name: "phone_us", Category: "pii", Regex: regexp.MustCompile(`(\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}`)},
	{Name: "phone_intl", Category: "pii", Regex: regexp.MustCompile(`\+\d{1,3}[-.\s]?\d{1,4}[-.\s]?\d{1,4}[-.\s]?\d{1,9}`)},

	// === Government IDs ===
	{Name: "ssn", Category: "pii", Regex: regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`)},
	{Name: "uk_nino", Category: "pii", Regex: regexp.MustCompile(`\b[A-CEGHJ-PR-TW-Z]{2}\d{6}[A-D]\b`)},
	{Name: "canadian_sin", Category: "pii", Regex: regexp.MustCompile(`\b\d{3}[-\s]?\d{3}[-\s]?\d{3}\b`)},
	{Name: "passport", Category: "pii", Regex: regexp.MustCompile(`\b[A-Z]{1,2}\d{6,9}\b`)},

	// === Financial ===
	{Name: "credit_card", Category: "financial", Regex: regexp.MustCompile(`\b(?:\d[ -]*?){13,19}\b`)},
	{Name: "credit_card_visa", Category: "financial", Regex: regexp.MustCompile(`\b4\d{3}[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{4}\b`)},
	{Name: "credit_card_mc", Category: "financial", Regex: regexp.MustCompile(`\b5[1-5]\d{2}[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{4}\b`)},
	{Name: "credit_card_amex", Category: "financial", Regex: regexp.MustCompile(`\b3[47]\d{2}[-\s]?\d{6}[-\s]?\d{5}\b`)},
	{Name: "iban", Category: "financial", Regex: regexp.MustCompile(`\b[A-Z]{2}\d{2}[A-Z0-9]{4}\d{7}([A-Z0-9]?){0,16}\b`)},
	{Name: "swift_bic", Category: "financial", Regex: regexp.MustCompile(`\b[A-Z]{6}[A-Z0-9]{2}([A-Z0-9]{3})?\b`)},
	{Name: "bank_account_us", Category: "financial", Regex: regexp.MustCompile(`\b\d{8,17}\b`)},
	{Name: "routing_number", Category: "financial", Regex: regexp.MustCompile(`\b\d{9}\b`)},

	// === Healthcare ===
	{Name: "dea_number", Category: "healthcare", Regex: regexp.MustCompile(`\b[ABCDEFGHJKLMNPRSTUabcdefghjklmnprstu]\d{7}\b`)},
	{Name: "npi", Category: "healthcare", Regex: regexp.MustCompile(`\b\d{10}\b`)},
	{Name: "mrn", Category: "healthcare", Regex: regexp.MustCompile(`\bMRN[-:\s]?\d{6,10}\b`)},
	{Name: "icd10", Category: "healthcare", Regex: regexp.MustCompile(`\b[A-Z]\d{2}(\.\d{1,4})?\b`)},

	// === Network ===
	{Name: "ipv4", Category: "network", Regex: regexp.MustCompile(`\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b`)},
	{Name: "ipv6", Category: "network", Regex: regexp.MustCompile(`\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b`)},
	{Name: "mac_address", Category: "network", Regex: regexp.MustCompile(`\b([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b`)},

	// === Secrets & API Keys ===
	{Name: "aws_access_key", Category: "secrets", Regex: regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)},
	{Name: "aws_secret_key", Category: "secrets", Regex: regexp.MustCompile(`\b[0-9a-zA-Z/+]{40}\b`)},
	{Name: "github_token", Category: "secrets", Regex: regexp.MustCompile(`\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36,255}\b`)},
	{Name: "github_fine_grained", Category: "secrets", Regex: regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{82}\b`)},
	{Name: "gitlab_token", Category: "secrets", Regex: regexp.MustCompile(`\bglpat-[A-Za-z0-9\-]{20,}\b`)},
	{Name: "slack_token", Category: "secrets", Regex: regexp.MustCompile(`\bxox[baprs]-[0-9A-Za-z\-]{10,}\b`)},
	{Name: "slack_webhook", Category: "secrets", Regex: regexp.MustCompile(`https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+`)},
	{Name: "jwt_token", Category: "secrets", Regex: regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`)},
	{Name: "generic_api_key", Category: "secrets", Regex: regexp.MustCompile(`(?i)(api[_-]?key|apikey|api[_-]?secret)\s*[:=]\s*['"]?[A-Za-z0-9_\-]{20,}['"]?`)},
	{Name: "private_key", Category: "secrets", Regex: regexp.MustCompile(`-----BEGIN\s+(RSA|EC|DSA|OPENSSH|PGP)?\s*PRIVATE KEY-----`)},
	{Name: "heroku_api_key", Category: "secrets", Regex: regexp.MustCompile(`\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)},
	{Name: "sendgrid_key", Category: "secrets", Regex: regexp.MustCompile(`\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b`)},
	{Name: "stripe_key", Category: "secrets", Regex: regexp.MustCompile(`\b[sr]k_(live|test)_[A-Za-z0-9]{24,}\b`)},
	{Name: "twilio_key", Category: "secrets", Regex: regexp.MustCompile(`\bSK[0-9a-fA-F]{32}\b`)},
	{Name: "gcp_service_account", Category: "secrets", Regex: regexp.MustCompile(`"type"\s*:\s*"service_account"`)},
	{Name: "gcp_api_key", Category: "secrets", Regex: regexp.MustCompile(`\bAIza[0-9A-Za-z_\-]{35}\b`)},
	{Name: "azure_connection_string", Category: "secrets", Regex: regexp.MustCompile(`(?i)DefaultEndpointsProtocol=https?;AccountName=[^;]+;AccountKey=[^;]+`)},

	// === Address & Location ===
	{Name: "us_zip", Category: "pii", Regex: regexp.MustCompile(`\b\d{5}(-\d{4})?\b`)},
	{Name: "uk_postcode", Category: "pii", Regex: regexp.MustCompile(`\b[A-Z]{1,2}\d[A-Z\d]?\s?\d[A-Z]{2}\b`)},
	{Name: "coordinates", Category: "pii", Regex: regexp.MustCompile(`-?\d{1,3}\.\d{4,},\s?-?\d{1,3}\.\d{4,}`)},

	// === Dates & DOB ===
	{Name: "date_of_birth", Category: "pii", Regex: regexp.MustCompile(`(?i)\b(?:dob|date\s*of\s*birth|born)\s*[:=]?\s*\d{1,2}[/\-]\d{1,2}[/\-]\d{2,4}\b`)},
	{Name: "date_iso", Category: "pii", Regex: regexp.MustCompile(`\b\d{4}-\d{2}-\d{2}\b`)},

	// === Database ===
	{Name: "connection_string", Category: "secrets", Regex: regexp.MustCompile(`(?i)(mongodb|postgres|mysql|redis|amqp)://[^\s'"]+`)},
}
