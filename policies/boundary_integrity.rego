package sozu.policies.boundary_integrity

# A diagram defining a perimeter boundary must host at least one node.
deny contains violation if {
	some boundary in input.diagram.boundaries
	boundary.boundary_type == "perimeter"
	count(input.diagram.nodes) == 0
	violation := {
		"rule_id": "boundary_integrity.empty_perimeter",
		"entity_id": boundary.id,
		"severity": "warning",
		"message": sprintf(
			"Perimeter boundary '%s' exists in a diagram with no workload nodes.",
			[boundary.id],
		),
	}
}

# Flows touching external_service or client nodes with non-public sensitivity must require auth.
external_node_types := {"client", "external_service"}

deny contains violation if {
	some flow in input.diagram.flows
	not flow.auth_required
	flow.effective_classification.sensitivity >= 1
	touches_external(flow)
	violation := {
		"rule_id": "boundary_integrity.unauthenticated_external_flow",
		"entity_id": flow.id,
		"severity": "error",
		"message": sprintf(
			"Flow '%s' crosses an external endpoint with non-public data without authentication.",
			[flow.id],
		),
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
