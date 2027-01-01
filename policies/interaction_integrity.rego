package sozu.interaction_integrity

import rego.v1

# Generic starter rule 1: Shared node carrying unmediated taint across interactions.
# Strictly LGPL-3.0-only structural/lattice check — no vendor-specific heuristics.
deny contains violation if {
  some ix in input.interactions
  some nid in ix.node_ids
  some node in input.nodes
  node.id == nid
  node.hwm_isolation_mode == "isolated"
  not node.hwm_isolation_verified
  violation := {
    "rule": "unmediated_shared_node_taint",
    "severity": "warning",
    "entity_id": node.id,
    "message": sprintf("Shared node '%s' requests HWM isolation without verified mediating capabilities", [node.id]),
    "interaction_ids": [ix.id],
  }
}

# Generic starter rule 2: Structural flows present inside an Interaction that are not covered by any IntendedPath step.
deny contains violation if {
  some ix in input.interactions
  count(ix.intended_paths) > 0
  covered := {step.flow_id |
    some path in ix.intended_paths
    some step in path.steps
  }
  some fid in ix.flow_ids
  not fid in covered
  violation := {
    "rule": "intended_path_drift",
    "severity": "info",
    "entity_id": fid,
    "message": sprintf("Flow '%s' in interaction '%s' is not covered by any declared IntendedPath", [fid, ix.id]),
    "interaction_ids": [ix.id],
  }
}
