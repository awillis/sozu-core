// A flow describes a communication path from a source to a target.
// If data is bidirectional, two separate flows should be instantiated to model this behavior
trait Flow {
    fn expression(&self) -> &String;
}

/// Control flows allow source nodes to influence the behavior of the target node
struct ControlFlow {
    expression: String,
}

impl ControlFlow {
    fn new() -> Self {
        Self {
            expression: String::new(),
        }
    }

    fn expression(&self) -> &String {
        &self.expression
    }
}

struct DataFlow {
    expression: String,
}

impl DataFlow {
    fn new() -> Self {
        Self {
            expression: String::new(),
        }
    }

    fn expression(&self) -> &String {
        &self.expression
    }
}
