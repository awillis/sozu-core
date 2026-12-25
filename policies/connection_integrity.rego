package policies.connection_integrity

# Every flow must specify a non-empty source endpoint ID.
deny contains violation if {
	some flow in input.diagram.flows
	trim_space(flow.source) == ""
	violation := {
		"rule_id": "connection_integrity.missing_source",
		"entity_id": flow.id,
		"severity": "error",
		"message": sprintf("Flow '%s' is missing a source endpoint.", [flow.id]),
		"metadata": {
			"application": {
				"stride": ["tampering"],
				"remediation": "Connect the flow source to an existing node or container stencil.",
			},
			"governance_risk": {
				"pasta_stage": "application_decomposition",
				"domain": "architecture_hygiene",
			},
		},
	}
}

# Every flow must specify a non-empty target endpoint ID.
deny contains violation if {
	some flow in input.diagram.flows
	trim_space(flow.target) == ""
	violation := {
		"rule_id": "connection_integrity.missing_target",
		"entity_id": flow.id,
		"severity": "error",
		"message": sprintf("Flow '%s' is missing a target endpoint.", [flow.id]),
		"metadata": {
			"application": {
				"stride": ["tampering"],
				"remediation": "Connect the flow target to an existing node or container stencil.",
			},
			"governance_risk": {
				"pasta_stage": "application_decomposition",
				"domain": "architecture_hygiene",
			},
		},
	}
}

# Non-empty flow source must resolve to an existing node or container stencil in the diagram.
deny contains violation if {
	some flow in input.diagram.flows
	trim_space(flow.source) != ""
	not valid_endpoint(flow.source)
	violation := {
		"rule_id": "connection_integrity.dangling_source",
		"entity_id": flow.id,
		"severity": "error",
		"message": sprintf("Flow '%s' references unknown source endpoint '%s'.", [flow.id, flow.source]),
		"metadata": {
			"application": {
				"stride": ["spoofing"],
				"remediation": "Ensure the source ID resolves to a declared node or container stencil.",
			},
			"governance_risk": {
				"pasta_stage": "application_decomposition",
				"domain": "architecture_hygiene",
			},
		},
	}
}

# Non-empty flow target must resolve to an existing node or container stencil in the diagram.
deny contains violation if {
	some flow in input.diagram.flows
	trim_space(flow.target) != ""
	not valid_endpoint(flow.target)
	violation := {
		"rule_id": "connection_integrity.dangling_target",
		"entity_id": flow.id,
		"severity": "error",
		"message": sprintf("Flow '%s' references unknown target endpoint '%s'.", [flow.id, flow.target]),
		"metadata": {
			"application": {
				"stride": ["tampering"],
				"remediation": "Ensure the target ID resolves to a declared node or container stencil.",
			},
			"governance_risk": {
				"pasta_stage": "application_decomposition",
				"domain": "architecture_hygiene",
			},
		},
	}
}

valid_endpoint(id) if {
	input.nodes_by_id[id]
}

valid_endpoint(id) if {
	input.containers_by_id[id]
}
