package sozu.policies.classification_security

# Confidential or higher data flows (sensitivity >= 2) must require authentication.
deny contains violation if {
	some flow in input.diagram.flows
	flow.effective_classification.sensitivity >= 2
	not flow.auth_required
	violation := {
		"rule_id": "classification_security.unauthenticated_sensitive_flow",
		"entity_id": flow.id,
		"severity": "critical",
		"message": sprintf(
			"Flow '%s' carries sensitive data (sensitivity=%d) without authentication.",
			[flow.id, flow.effective_classification.sensitivity],
		),
	}
}

# Flows carrying regulated caveats (PII, SPI/PHI, PCI, AuthSecret) must require authentication.
regulated_caveats := {"pii", "spi_phi", "financial_pci", "auth_secret"}

deny contains violation if {
	some flow in input.diagram.flows
	some flag in flow.effective_classification.caveat_flags
	flag in regulated_caveats
	not flow.auth_required
	violation := {
		"rule_id": "classification_security.unauthenticated_regulated_caveat",
		"entity_id": flow.id,
		"severity": "critical",
		"message": sprintf(
			"Flow '%s' carries regulated caveat '%s' without authentication.",
			[flow.id, flag],
		),
	}
}
