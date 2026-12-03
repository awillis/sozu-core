pub enum Confidentiality {
    Unknown,
    Public,
    Controlled,
    Confidential,
    Secret(u8),
    Compartmented(u16),
}

// What is the origin of this data? Did we create it or get it from somewhere else?
pub enum Provenance {
    Unknown,
    OwnerOperator, // Created by the owner or operator of the system being modeled
    ThirdParty,    // Created by a third party, not the system owner
    Public,        // Created in the public domain or legal equivalent
    User,          // Created by legitimate users of the system
}

// Context describes the significance of the data
pub enum Context {
    Unknown,
    Configuration, // Defines the behavior of some aspect of the system
    Credential,    // Used to gain access to the system
    Content,       // Intended for consumption by authorized users of the system
    Metadata,      // Describes attributes about an information asset, is not an asset itself
    Log,           // Produced during the course of system operation
}
