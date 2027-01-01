//! Graph integrity, DAG cycle detection, single-source boundary containment,
//! cross-diagram port continuity, textbook BFS/DFS traversal, and bounded
//! join-semilattice classification propagation.

pub mod dag;
pub mod integrity;
pub mod propagate;

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use dag::{
    compute_diagram_reachability, compute_model_reachability, topological_order, validate_dag,
};
pub use integrity::{
    compute_boundary_ancestors, crossed_boundaries, enclosing_boundaries_for_ids,
    validate_diagram_integrity, validate_model,
};
#[cfg(feature = "policy")]
pub(crate) use propagate::propagate_model_classifications_full;
pub use propagate::{
    effective_flow_classification, propagate_classifications, propagate_model_classifications,
    ModelClassifications,
};

/// Three-color textbook DFS visitation state shared across DAG and containment validators.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum VisitState {
    #[default]
    Unvisited,
    Visiting,
    Visited,
}

/// Stable machine-readable issue codes suitable for UI diagnostics and CI gates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IssueCode {
    DagCycleDetected,
    MissingTargetDiagram,
    InvalidEntryPoint,
    DuplicateNodeId,
    DuplicateFlowId,
    DuplicateBoundaryId,
    DuplicateContainerId,
    MissingFlowSource,
    MissingFlowTarget,
    DanglingFlowSource,
    DanglingFlowTarget,
    SelfLoopFlow,
    EmptyContainerTarget,
    DanglingPortNode,
    MissingTargetPort,
    PortDirectionMismatch,
    MissingParentBoundary,
    BoundaryCycleDetected,
    DuplicatePortId,
    UnboundContainerFlow,
    DanglingPortFlow,
    MissingEnclosingBoundary,
    EntityIdCollision,
    InteractionCycleDetected,
    DuplicateInteractionFlowSet,
    MissingInteractionNode,
    MissingInteractionFlow,
    InvalidIntendedPathStep,
}

/// Structured integrity finding returned by model and diagram validators.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct GraphIssue {
    pub code: IssueCode,
    pub diagram_id: Option<String>,
    pub entity_id: Option<String>,
    pub message: String,
}

impl GraphIssue {
    pub fn new(
        code: IssueCode,
        diagram_id: Option<String>,
        entity_id: Option<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            code,
            diagram_id,
            entity_id,
            message: message.into(),
        }
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum GraphError {
    #[error("diagram DAG contains a cycle: {}", .0.join(" -> "))]
    CycleDetected(Vec<String>),
    #[error("container stencil '{container_id}' in diagram '{diagram_id}' targets missing diagram '{target_diagram_id}'")]
    MissingTargetDiagram {
        diagram_id: String,
        container_id: String,
        target_diagram_id: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::boundary::Boundary;
    use crate::core::classification::{Caveat, Classification, Integrity, Origin, Sensitivity};
    use crate::core::flow::Flow;
    use crate::core::node::Node;
    use crate::model::{ContainerStencil, Diagram, DiagramPort, Model};

    #[test]
    fn valid_dag_and_topological_order() {
        let mut root = Diagram::new("root", "Root");
        root.add_container_stencil(ContainerStencil::new("c1", "App", "app"));
        root.add_container_stencil(ContainerStencil::new("c2", "Data", "data"));

        let mut app = Diagram::new("app", "App");
        app.add_container_stencil(ContainerStencil::new("c3", "Data Link", "data"));

        let data = Diagram::new("data", "Data");

        let mut model = Model::new("m1", "Valid DAG");
        model.add_diagram(root);
        model.add_diagram(app);
        model.add_diagram(data);
        model.set_entry_point("default", "root");

        assert!(validate_dag(&model).is_ok());
        let order = topological_order(&model).expect("valid topo sort");
        let pos = |id: &str| order.iter().position(|x| x == id).unwrap();
        assert!(pos("root") < pos("app"));
        assert!(pos("app") < pos("data"));
    }

    #[test]
    fn detects_dag_cycle() {
        let mut d1 = Diagram::new("d1", "D1");
        d1.add_container_stencil(ContainerStencil::new("c1", "To D2", "d2"));
        let mut d2 = Diagram::new("d2", "D2");
        d2.add_container_stencil(ContainerStencil::new("c2", "Back to D1", "d1"));

        let mut model = Model::new("m-cycle", "Cyclic");
        model.add_diagram(d1);
        model.add_diagram(d2);

        let issues = validate_dag(&model).expect_err("cycle should fail");
        assert!(issues.iter().any(|i| i.code == IssueCode::DagCycleDetected));
        assert!(matches!(
            topological_order(&model),
            Err(GraphError::CycleDetected(_))
        ));
    }

    #[test]
    fn detects_dangling_and_missing_flows() {
        let mut d = Diagram::new("d1", "Broken Diagram");
        d.add_node(Node::server("n1", "Web"));
        d.add_flow(Flow::data("f1", "Missing source", "", "n1"));
        d.add_flow(Flow::data("f2", "Dangling target", "n1", "n-missing"));
        d.add_flow(Flow::data("f3", "Self loop", "n1", "n1"));

        let issues = validate_diagram_integrity(&d);
        assert!(issues
            .iter()
            .any(|i| i.code == IssueCode::MissingFlowSource));
        assert!(issues
            .iter()
            .any(|i| i.code == IssueCode::DanglingFlowTarget));
        assert!(issues.iter().any(|i| i.code == IssueCode::SelfLoopFlow));
    }

    #[test]
    fn boundary_hierarchy_validation_and_crossed_boundaries() {
        let mut d = Diagram::new("d1", "Boundaries");
        d.add_boundary(Boundary::perimeter("vpc", "VPC"));
        d.add_boundary(Boundary::perimeter("app-sub", "App Subnet").with_parent_boundary("vpc"));
        d.add_boundary(Boundary::perimeter("pci-sub", "PCI CDE").with_parent_boundary("vpc"));

        d.add_node(Node::service("api", "API").with_boundary_id("app-sub"));
        d.add_node(Node::database("db", "Card DB").with_boundary_id("pci-sub"));
        d.add_flow(Flow::data("f1", "Charge", "api", "db"));

        assert!(validate_diagram_integrity(&d).is_empty());

        let ancestors = compute_boundary_ancestors(&d);
        let src_enc = enclosing_boundaries_for_ids(&d.nodes[0].boundary_ids, &ancestors);
        let dst_enc = enclosing_boundaries_for_ids(&d.nodes[1].boundary_ids, &ancestors);
        assert!(src_enc.contains("vpc") && src_enc.contains("app-sub"));
        assert!(dst_enc.contains("vpc") && dst_enc.contains("pci-sub"));

        let crossed = crossed_boundaries(&src_enc, &dst_enc);
        assert_eq!(crossed, vec!["app-sub".to_string(), "pci-sub".to_string()]);

        let mut broken = Diagram::new("d-broken", "Broken Boundaries");
        broken.add_boundary(Boundary::perimeter("b1", "B1").with_parent_boundary("b2"));
        broken.add_boundary(Boundary::perimeter("b2", "B2").with_parent_boundary("b1"));
        broken.add_boundary(Boundary::perimeter("b3", "B3").with_parent_boundary("missing"));
        let issues = validate_diagram_integrity(&broken);
        assert!(issues
            .iter()
            .any(|i| i.code == IssueCode::BoundaryCycleDetected));
        assert!(issues
            .iter()
            .any(|i| i.code == IssueCode::MissingParentBoundary));
    }

    #[test]
    fn cross_diagram_ports_validate_and_propagate_hwm_classifications() {
        let pii = Classification::new()
            .with_sensitivity(Sensitivity::Restricted)
            .with_integrity(Integrity::HardwareSealed)
            .with_origin(Origin::InternalUser)
            .with_caveat(Caveat::Pii)
            .with_jurisdiction("eu");
        let pci = Classification::new()
            .with_caveat(Caveat::FinancialPci)
            .with_integrity(Integrity::TransportVerified);

        let mut root = Diagram::new("root", "System Context");
        root.add_node(Node::client("client", "EU User").with_classification(pii));
        root.add_node(Node::service("audit-sink", "Audit Sink"));
        root.add_flow(Flow::data("f-in", "Checkout", "client", "pay-box").with_auth_required(true));
        root.add_flow(
            Flow::data("f-out", "Audit Event", "pay-box", "audit-sink").with_auth_required(true),
        );
        root.add_container_stencil(
            ContainerStencil::new("pay-box", "Payment Service", "payments")
                .with_port_binding("port-ingress", "f-in")
                .with_port_binding("port-egress", "f-out"),
        );

        let mut payments = Diagram::new("payments", "Payment Internals");
        payments.add_node(Node::service("handler", "Checkout Handler"));
        payments.add_node(Node::database("ledger", "Card Vault").with_classification(pci));
        payments.add_flow(Flow::data("f-internal", "Tokenize", "handler", "ledger"));
        payments.add_port(DiagramPort::ingress("port-ingress", "API In", "handler"));
        payments.add_port(DiagramPort::egress("port-egress", "Events Out", "ledger"));

        let mut model = Model::new("m-ports", "Cross-Diagram Model");
        model.add_diagram(root);
        model.add_diagram(payments);
        model.set_entry_point("default", "root");

        let issues = validate_model(&model);
        assert!(
            issues.is_empty(),
            "expected valid port model, got {issues:?}"
        );

        let propagated = propagate_model_classifications(&model);
        let ledger_cls = &propagated["payments"]["ledger"];
        assert_eq!(ledger_cls.sensitivity(), Sensitivity::Restricted);
        assert_eq!(ledger_cls.integrity(), Integrity::TransportVerified);
        assert!(ledger_cls.has_caveat(Caveat::Pii));
        assert!(ledger_cls.has_caveat(Caveat::FinancialPci));
        assert!(ledger_cls.has_jurisdiction("eu"));

        let sink_cls = &propagated["root"]["audit-sink"];
        assert_eq!(sink_cls.sensitivity(), Sensitivity::Restricted);
        assert!(sink_cls.has_caveat(Caveat::Pii));
        assert!(sink_cls.has_caveat(Caveat::FinancialPci));
        assert!(sink_cls.has_jurisdiction("eu"));

        let reach = compute_model_reachability(&model);
        assert!(reach["root/client"].contains(&"payments/ledger".to_string()));
        assert!(reach["root/client"].contains(&"root/audit-sink".to_string()));
    }

    #[test]
    fn propagates_hwm_without_unspecified_flow_degrading_integrity_or_origin() {
        let sealed_source = Classification::new()
            .with_sensitivity(Sensitivity::Confidential)
            .with_integrity(Integrity::HardwareSealed)
            .with_origin(Origin::HardwareAttested)
            .with_caveat(Caveat::AuthSecret);

        let mut d = Diagram::new("d1", "Pass-Through");
        d.add_node(Node::service("hsm", "HSM").with_classification(sealed_source));
        d.add_node(Node::service("enclave", "Enclave"));
        d.add_flow(Flow::data("f1", "Attested Channel", "hsm", "enclave"));

        let propagated = propagate_classifications(&d);
        let enclave_cls = &propagated["enclave"];
        assert_eq!(enclave_cls.sensitivity(), Sensitivity::Confidential);
        assert_eq!(enclave_cls.integrity(), Integrity::HardwareSealed);
        assert_eq!(enclave_cls.origin(), Origin::HardwareAttested);
        assert!(enclave_cls.has_caveat(Caveat::AuthSecret));
    }

    #[test]
    fn propagate_classifications_terminates_on_internal_flow_cycles() {
        let high = Classification::new()
            .with_sensitivity(Sensitivity::TopSecret)
            .with_caveat(Caveat::AuthSecret);
        let pci = Classification::new().with_caveat(Caveat::FinancialPci);

        let mut d = Diagram::new("d-loop", "Bidirectional Service Loop");
        d.add_node(Node::service("a", "Service A").with_classification(high));
        d.add_node(Node::service("b", "Service B").with_classification(pci));
        d.add_flow(Flow::data("f1", "A->B", "a", "b"));
        d.add_flow(Flow::data("f2", "B->A", "b", "a"));

        let propagated = propagate_classifications(&d);
        assert_eq!(propagated["a"], propagated["b"]);
        assert_eq!(propagated["a"].sensitivity(), Sensitivity::TopSecret);
        assert!(propagated["a"].has_caveat(Caveat::AuthSecret));
        assert!(propagated["a"].has_caveat(Caveat::FinancialPci));
    }

    #[test]
    fn validate_model_aggregates_dag_diagram_and_port_issues_and_sorts_via_ord() {
        let mut d1 = Diagram::new("d1", "Main");
        d1.add_node(Node::server("dup", "First"));
        d1.add_node(Node::server("dup", "Duplicate"));
        d1.add_container_stencil(ContainerStencil::new(
            "c1",
            "Broken Link",
            "missing-diagram",
        ));
        d1.add_container_stencil(
            ContainerStencil::new("c2", "Bad Port", "d2").with_port_binding("no-such-port", "f1"),
        );
        d1.add_flow(Flow::data("f1", "To C2", "dup", "c2"));

        let mut d2 = Diagram::new("d2", "Child");
        d2.add_port(DiagramPort::ingress(
            "p-orphan",
            "Orphan Port",
            "missing-node",
        ));

        let mut model = Model::new("m-err", "Broken Model");
        model.add_diagram(d1);
        model.add_diagram(d2);
        model.set_entry_point("ops", "nonexistent");

        let mut issues = validate_model(&model);
        let mut reversed = issues.clone();
        reversed.reverse();
        issues.sort();
        reversed.sort();
        assert_eq!(issues, reversed);

        assert!(issues
            .iter()
            .any(|i| i.code == IssueCode::InvalidEntryPoint));
        assert!(issues
            .iter()
            .any(|i| i.code == IssueCode::MissingTargetDiagram));
        assert!(issues.iter().any(|i| i.code == IssueCode::DuplicateNodeId));
        assert!(issues
            .iter()
            .any(|i| i.code == IssueCode::MissingTargetPort));
        assert!(issues.iter().any(|i| i.code == IssueCode::DanglingPortNode));
    }
}
