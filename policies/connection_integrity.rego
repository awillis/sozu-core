package sozu.policies.connection_integrity

# Every flow must specify a non-empty source node ID.
deny contains violation if {
	some flow in input.diagram.flows
	trim_space(flow.source) == ""
	violation := {
		"rule_id": "connection_integrity.missing_source",
		"entity_id": flow.id,
		"severity": "error",
		"message": sprintf("Flow '%s' is missing a source node.", [flow.id]),
	}
}

# Every flow must specify a non-empty target node ID.
deny contains violation if {
	some flow in input.diagram.flows
	trim_space(flow.target) == ""
	violation := {
		"rule_id": "connection_integrity.missing_target",
		"entity_id": flow.id,
		"severity": "error",
		"message": sprintf("Flow '%s' is missing a target node.", [flow.id]),
	}
}

# Non-empty flow source must resolve to an existing node in the diagram.
deny contains violation if {
	some flow in input.diagram.flows
	trim_space(flow.source) != ""
	not input.nodes_by_id[flow.source]
	violation := {
		"rule_id": "connection_integrity.dangling_source",
		"entity_id": flow.id,
		"severity": "error",
		"message": sprintf("Flow '%s' references unknown source node '%s'.", [flow.id, flow.source]),
	}
}

# Non-empty flow target must resolve to an existing node in the diagram.
deny contains violation if {
	some flow in input.diagram.flows
	trim_space(flow.target) != ""
	not input.nodes_by_id[flow.target]
	violation := {
		"rule_id": "connection_integrity.dangling_target",
		"entity_id": flow.id,
		"severity": "error",
		"message": sprintf("Flow '%s' references unknown target node '%s'.", [flow.id, flow.target]),
	}
}
