//! Composition root: lifecycle, apply, and the state that outlives a config.

pub use concord_common::VERSION;

mod accepted;
mod apply;
mod dns_server;
mod engine;
mod error;
mod fake_ip_store;
mod faults;
mod host;
mod inbounds;
mod lan;
#[cfg_attr(
    not(test),
    allow(dead_code, reason = "the engine hands it to the network it starts")
)]
mod mesh_state;
pub mod mitm_types;
mod ntp;
mod oom;
pub mod ops;
pub mod probe;
mod probe_env;
mod proxy_tasks;
mod references;
mod resources;
mod route;
mod smart_store;
mod trust;
mod tun;
mod usage;
mod views;

pub use concord_config::general::{ControllerCors, Credential, General};
pub use concord_config::group::GroupKind;
pub use concord_config::mesh::inbound_table;
pub use concord_config::net::IpCidr;
pub use concord_dns::{QueryError, QueryView, QuestionView, RecordView};
pub use concord_group::{
    DelayRecord, DelayTarget, GroupView, HealthSnapshot, NodeStateView, NodeView, ProxyView,
    ProxyViews, SelectError, StatusRanges, UrlHealth,
};
pub use concord_net::file_server::ServedDir;
pub use concord_platform::{CallerScope, HomeDir};
pub use concord_rules::Need;
pub use concord_tunnel::{MatchedRule, RouteMatch};
pub use engine::ListedProxyProvider;
pub use engine::{
    ControllerPatch, Engine, EngineConfig, GeneralPatch, GeoPatch, Installed, Legacy, LifeTicket,
    MitmService, OnCommitted, Outcome, PeerAdmission, ProfileFile, ProfileSource, Providers,
    SavedController, SelectFailure, SetupRequest, Standing, TunPatch, UpdateRequest,
};
pub use error::Failure;
pub use faults::{Service, ServiceFault};
pub use host::{
    EventCapacities, H2WindowLimit, HostProfile, MemoryBudget, Platform, QuicWindowLimit,
    ResourceProfile, TcpBufferCeilings,
};
pub use oom::WatchdogConfig;
pub use probe::{OutboundIpResult, ServiceItem};
pub use route::RouteWatch;
pub use tun::TunStartError;
#[cfg(unix)]
pub use tun::{InheritedTun, InheritedTunError};
pub use usage::{UsageBatch, UsageEntry, UsageMeasure};
pub use views::*;
