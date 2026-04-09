package detect

var Presets = map[string][]string{
	"gdpr": {
		"email", "phone_us", "phone_intl", "ssn", "uk_nino",
		"passport", "date_of_birth", "coordinates",
		"uk_postcode", "us_zip", "ipv4", "ipv6",
		"iban", "credit_card", "credit_card_visa", "credit_card_mc", "credit_card_amex",
	},
	"hipaa": {
		"email", "phone_us", "ssn", "date_of_birth", "date_iso",
		"mrn", "npi", "dea_number", "icd10",
		"us_zip", "ipv4", "credit_card",
	},
	"pci": {
		"credit_card", "credit_card_visa", "credit_card_mc", "credit_card_amex",
		"iban", "swift_bic", "bank_account_us", "routing_number",
		"stripe_key",
	},
	"soc2": {
		"aws_access_key", "aws_secret_key", "github_token", "github_fine_grained",
		"gitlab_token", "slack_token", "jwt_token", "generic_api_key",
		"private_key", "stripe_key", "sendgrid_key", "gcp_api_key",
		"azure_connection_string", "connection_string",
		"email", "ssn", "credit_card",
	},
	"secrets": {
		"aws_access_key", "aws_secret_key", "github_token", "github_fine_grained",
		"gitlab_token", "slack_token", "slack_webhook", "jwt_token",
		"generic_api_key", "private_key", "heroku_api_key", "sendgrid_key",
		"stripe_key", "twilio_key", "gcp_service_account", "gcp_api_key",
		"azure_connection_string", "connection_string",
	},
}
