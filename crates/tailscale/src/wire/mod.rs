//! What the control server and the node exchange, as JSON.

pub(crate) mod derp;
pub(crate) mod dns;
pub(crate) mod filter;
pub(crate) mod hostinfo;
pub(crate) mod keys;
pub(crate) mod lock;
pub(crate) mod map;
pub(crate) mod node;
pub(crate) mod nullable;
pub(crate) mod register;

pub(crate) use node::Prefix;
