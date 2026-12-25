package policies.boundary_integrity

# A diagram defining a perimeter boundary must host at least one node or container stencil.
deny contains violation if {
	some boundary in input.diagram.boundaries
	boundary.boundary_type == "perimeter"
	count(input.diagram.nodes) == 0
	count(input.diagram.container_stencils) == 0
	violation := {
		"rule_id": "boundary_integrity.empty_perimeter",
		"entity_id": boundary.id,
		"severity": "warning",
		"message": sprintf(
			"Perimeter boundary '%s' exists in a diagram with no workload nodes or containers.",
			[boundary.id],
		),
		"metadata": {
			"governance_risk": {
				"pasta_stage": "define_technical_scope",
				"domain": "boundary_governance",
			},
		},
	}
}

# Flows touching external_service or client nodes with non-public sensitivity (Internal+, rank >= 2) must require auth.
external_node_types := {"client", "external_service"}

deny contains violation if {
	some flow in input.diagram.flows
	not flow.auth_required
	flow.effective_classification.sensitivity_rank >= 2
	touches_external(flow)
	violation := {
		"rule_id": "boundary_integrity.unauthenticated_external_flow",
		"entity_id": flow.id,
		"crossed_boundary_ids": flow.crossed_boundaries,
		"severity": "error",
		"message": sprintf(
			"Flow '%s' crosses an external endpoint with non-public data (sensitivity=%s) without authentication.",
			[flow.id, flow.effective_classification.sensitivity],
		),
		"metadata": {
			"application": {
				"stride": ["spoofing", "elevation_of_privilege"],
				"cwe": ["CWE-306"],
				"mitre_attack": ["T1190"],
				"remediation": "Enforce authentication at perimeter/external service ingress and egress.",
			},
			"governance_risk": {
				"pasta_stage": "threat_analysis",
				"domain": "perimeter_security",
			},
			"compliance": {
				"controls": ["SOC2:CC6.6", "PCI-DSS:1.3"],
			},
		},
	}
}

touches_external(flow) if {
	source := input.nodes_by_id[flow.source]
	source.node_type in external_node_types
}

touches_external(flow) if {
	target := input.nodes_by_id[flow.target]
	target.node_type in external_node_types
}
