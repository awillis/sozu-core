trait Node {
    //    confidentiality: Confidentiality
    //    provenance: Provenance
    //    context: Context
    //    role: Role
}

pub enum Role {
    Compute, // operates on data. What kinds of operations?
    Data,    // stores data
}
