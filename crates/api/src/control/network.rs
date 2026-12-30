use std::sync::Arc;

use concord_common::ConnRecord;
use concord_engine::{UsageMeasure, ops};
use concord_proto::ApiError;
use concord_proto::types::*;
use futures_util::StreamExt;

use super::{Control, core_error};
use crate::convert;
use crate::stream::Subscription;
use crate::watch as streams;

impl Control {
    pub fn connection_records(&self) -> Vec<Arc<ConnRecord>> {
        self.engine.connections()
    }

    pub fn traffic_totals(&self) -> (i64, i64) {
        self.engine.traffic_total(false)
    }

    pub(super) async fn traffic_watch(
        &self,
        params: TrafficWatchParams,
    ) -> Result<Subscription<Traffic, Traffic>, ApiError> {
        Ok(streams::traffic(
            self.engine.clone(),
            params.interval_ms,
            params.only_proxy,
            params.changes_only,
        ))
    }

    pub(super) async fn traffic_reset(&self, _params: Empty) -> Result<Empty, ApiError> {
        self.engine.traffic_reset();
        Ok(Empty {})
    }

    pub(super) async fn usage_take(
        &self,
        _params: Empty,
        room: usize,
    ) -> Result<UsageBatch, ApiError> {
        let wire = convert::UsageWire;
        // Refused before the engine is asked, which would start a recording.
        let taken = (room >= wire.empty_batch(0))
            .then(|| self.engine.usage_take(room, &wire))
            .flatten();
        let Some(batch) = taken else {
            return Err(ApiError::payload_too_large(room as u64));
        };
        Ok(convert::usage_batch(&batch))
    }

    pub(super) async fn usage_ack(&self, params: UsageAckParams) -> Result<Empty, ApiError> {
        self.engine.usage_ack(params.id);
        Ok(Empty {})
    }

    pub(super) async fn usage_stop(&self, _params: Empty) -> Result<Empty, ApiError> {
        self.engine.usage_stop();
        Ok(Empty {})
    }

    pub(super) async fn connection_watch(
        &self,
        params: ConnectionWatchParams,
    ) -> Result<Subscription<ConnectionSnapshot, ConnectionDelta>, ApiError> {
        Ok(streams::connections(
            &self.engine,
            &self.bus,
            params.counters.unwrap_or(true),
            params.limit,
        ))
    }

    pub(super) async fn connection_close(
        &self,
        params: ConnectionCloseParams,
    ) -> Result<Empty, ApiError> {
        if params.all {
            self.engine.close_all_connections();
        } else if let Some(ids) = params.ids {
            self.engine.close_connections_by_seq(&ids);
        } else {
            return Err(ApiError::invalid_params("name ids or set all"));
        }
        Ok(Empty {})
    }

    pub(super) async fn network_reset(&self, _params: Empty) -> Result<Empty, ApiError> {
        self.engine.reset_resolver_connections();
        Ok(Empty {})
    }

    pub(super) async fn network_update(
        &self,
        params: NetworkUpdateParams,
    ) -> Result<Empty, ApiError> {
        if let Some(network) = params.network {
            self.engine.set_network_identity(network_identity(network)?);
        }
        let gateway = match params.gateway.as_deref() {
            None => None,
            Some("") => Some(None),
            Some(gateway) => match gateway.parse() {
                Ok(gateway) => Some(Some(gateway)),
                Err(_) => return Err(ApiError::invalid_params("gateway is no IPv4 address")),
            },
        };
        if let Some(servers) = params.dns_servers {
            self.engine.update_system_dns(servers.join(","));
        }
        if let Some(gateway) = gateway {
            self.engine.set_gateway(gateway);
        }
        self.engine
            .network_updated(params.interface_changed, params.default_interface.is_some());
        Ok(Empty {})
    }

    pub(super) async fn network_close_idle(&self, _params: Empty) -> Result<Empty, ApiError> {
        self.engine.close_idle();
        Ok(Empty {})
    }

    pub(super) async fn dns_clear_cache(&self, _params: Empty) -> Result<Empty, ApiError> {
        self.engine.clear_dns_cache();
        Ok(Empty {})
    }

    pub(super) async fn dns_flush_fake_ip(&self, _params: Empty) -> Result<Empty, ApiError> {
        self.engine.flush_fake_ip();
        Ok(Empty {})
    }

    pub(super) async fn dns_query(
        &self,
        params: DnsQueryParams,
    ) -> Result<DnsQueryResult, ApiError> {
        self.require_configured()?;
        let qtype = params.qtype.unwrap_or_else(|| "A".to_string());
        // The query encodes a label itself, but takes only an ASCII dot between two.
        let name = match params.name {
            name if name.is_ascii() => name,
            name => ops::ascii_host(&name)
                .ok_or_else(|| ApiError::invalid_field("name", "invalid name"))?,
        };
        self.engine
            .dns_query(&name, &qtype)
            .await
            .map(convert::dns_query)
            .map_err(core_error)
    }

    pub(super) async fn dns_watch(
        &self,
        _params: DnsWatchParams,
    ) -> Result<Subscription<Empty, DnsEntry>, ApiError> {
        let events = self.bus.watch_dns().boxed();
        Ok(Subscription::new(None, events))
    }

    pub(super) async fn route_watch(
        &self,
        _params: RouteWatchParams,
    ) -> Result<Subscription<RouteStamp, RouteStamp>, ApiError> {
        let events = self.bus.watch_route().boxed();
        let stamp = convert::route_stamp(self.engine.route_view());
        Ok(Subscription::new(Some(stamp), events))
    }
}

/// A host's network report, checked before it can route anything: a kind or
/// a router the core cannot read is refused, not silently dropped.
fn network_identity(
    params: NetworkIdentityParams,
) -> Result<concord_common::NetworkIdentity, ApiError> {
    let kind = match params.kind.as_deref() {
        None => None,
        Some(text) => Some(concord_common::NetworkType::parse(text).ok_or_else(|| {
            ApiError::invalid_params(format!(
                "network.kind {text} is not wifi, wired or cellular"
            ))
        })?),
    };
    let mut routers = Vec::with_capacity(params.routers.len());
    for router in &params.routers {
        routers.push(router.trim().parse::<std::net::IpAddr>().map_err(|_| {
            ApiError::invalid_params(format!("network.routers {router} is not an IP address"))
        })?);
    }
    if let Some(code) = params.mcc_mnc.as_deref()
        && !code.trim().bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(ApiError::invalid_params(format!(
            "network.mcc_mnc {code} is not digits"
        )));
    }
    let text = |value: Option<String>| value.map(|value| value.into_boxed_str());
    Ok(concord_common::NetworkIdentity {
        kind,
        ssid: text(params.ssid),
        bssid: text(params.bssid),
        routers: routers.into_boxed_slice(),
        radio: text(params.radio),
        mcc_mnc: text(params.mcc_mnc),
    }
    .normalized())
}
