package policies.classification_security

# Confidential or higher data flows (sensitivity_rank >= 3) must require authentication.
deny contains violation if {
	some flow in input.diagram.flows
	flow.effective_classification.sensitivity_rank >= 3
	not flow.auth_required
	violation := {
		"rule_id": "classification_security.unauthenticated_sensitive_flow",
		"entity_id": flow.id,
		"crossed_boundary_ids": flow.crossed_boundaries,
		"severity": "critical",
		"message": sprintf(
			"Flow '%s' carries sensitive data (sensitivity=%s) without authentication.",
			[flow.id, flow.effective_classification.sensitivity],
		),
		"metadata": {
			"application": {
				"stride": ["spoofing", "information_disclosure"],
				"cwe": ["CWE-306"],
				"remediation": "Enable mutual authentication (mTLS / OIDC / IAM auth) on flows carrying Confidential or higher data.",
			},
			"privacy": {
				"linddun": ["data_disclosure"],
				"jurisdictions": flow.effective_classification.jurisdictions,
			},
			"governance_risk": {
				"pasta_stage": "weakness_analysis",
				"domain": "data_protection",
			},
			"compliance": {
				"controls": ["SOC2:CC6.1", "ISO27001:A.8.24"],
			},
		},
	}
}

# Flows carrying regulated caveats (PII, SPI/PHI, PCI, AuthSecret, GDPR) must require authentication.
regulated_caveats := {"pii", "spi_phi", "financial_pci", "auth_secret", "gdpr"}

deny contains violation if {
	some flow in input.diagram.flows
	some flag in flow.effective_classification.caveats
	flag in regulated_caveats
	not flow.auth_required
	violation := {
		"rule_id": "classification_security.unauthenticated_regulated_caveat",
		"entity_id": flow.id,
		"crossed_boundary_ids": flow.crossed_boundaries,
		"severity": "critical",
		"message": sprintf(
			"Flow '%s' carries regulated caveat '%s' without authentication.",
			[flow.id, flag],
		),
		"metadata": {
			"application": {
				"stride": ["spoofing", "information_disclosure"],
				"cwe": ["CWE-306", "CWE-319"],
				"remediation": "Require strong authentication and transport verification for regulated data caveats.",
			},
			"privacy": {
				"linddun": ["identifying", "data_disclosure", "non_compliance"],
				"jurisdictions": flow.effective_classification.jurisdictions,
			},
			"governance_risk": {
				"pasta_stage": "weakness_analysis",
				"domain": "regulated_data",
			},
			"compliance": {
				"controls": ["PCI-DSS:4.2.1", "GDPR:Art.32", "HIPAA:164.312(e)", "SOC2:CC6.1"],
			},
		},
	}
}
