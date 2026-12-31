#![deny(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod bridge;
mod cache;
mod check;
mod deps;
mod error;
mod first_write;
mod group;
pub mod health;
mod members;
mod node;
mod outbounds;
mod priority;
mod provider;
mod public_suffix;
mod resource;
mod selection;
mod shared;
mod smart;
mod state_dirs;
mod strategy;
mod urltest;
mod views;

#[cfg(test)]
mod tests;

pub use bridge::ProxyFactory;
pub use cache::{
    CacheGate, PROVIDER_TIMEOUT, Payload, Response, ask_unless, confine_source, is_stale,
    read_response,
};
pub use check::Check;
pub use concord_common::{DEFAULT_TEST_URL, TestUrl};
pub use concord_config::builtin::Builtin;
pub use deps::{EnvFactory, GroupDeps, NoDefaults, NodeFactory, RouteMoved, TestDefaults};
pub use error::{GroupError, ProviderError};
pub use group::{Group, Members, Policy, Touch};
pub use health::{DelayRecord, HealthSnapshot, NodeHealth, Outcome, StatusRanges, UrlHealth};
pub use node::{Leaf, Node};
pub use outbounds::{
    Before, DialFailure, Outbounds, Prepared, Resolved, Route, SelectError, SmartAttempt,
    SmartDial, Staged, node_exit,
};
pub use provider::{ProviderNodes, ProxyProvider, SubscriptionInfo, VehicleType};
pub use public_suffix::registrable_domain;
pub use resource::{Claim, Contents, Context, Fault, Loaded, Resource};
pub use selection::SelectionStore;
pub use smart::{Budget, Cut, FlowEnd, SmartFlow, SmartMemory, Traffic};
pub use strategy::Strategy;
pub use urltest::{DelayTarget, DelayTest};
pub use views::{GroupView, NodeStateView, NodeView, ProxyView, ProxyViews};
