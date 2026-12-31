use concord_engine::mitm_types::{BodyPart, ExchangeFilter, ExchangeQuery};
use concord_engine::{Engine, Failure};
use concord_proto::ApiError;
use concord_proto::types::*;

use super::{Control, core_error};
use crate::convert;

impl Control {
    async fn blocking<T: Send + 'static>(
        &self,
        work: impl FnOnce(&Engine) -> Result<T, Failure> + Send + 'static,
    ) -> Result<T, ApiError> {
        let engine = self.engine.clone();
        tokio::task::spawn_blocking(move || work(&engine))
            .await
            .map_err(|err| ApiError::internal(err.to_string()))?
            .map_err(core_error)
    }

    pub(super) async fn mitm_certificate(
        &self,
        _params: Empty,
    ) -> Result<MitmCertificate, ApiError> {
        let certificate = self.blocking(|engine| engine.mitm().certificate()).await?;
        Ok(MitmCertificate {
            certificate: certificate.map(convert::mitm_certificate),
        })
    }

    pub(super) async fn mitm_generate_certificate(
        &self,
        _params: Empty,
    ) -> Result<MitmCertificate, ApiError> {
        let certificate = self
            .blocking(|engine| engine.mitm().generate_certificate())
            .await?;
        Ok(MitmCertificate {
            certificate: Some(convert::mitm_certificate(certificate)),
        })
    }

    pub(super) async fn mitm_validate(
        &self,
        params: MitmValidateParams,
    ) -> Result<MitmValidateResult, ApiError> {
        self.blocking(move |engine| engine.mitm().validate(params.config))
            .await
    }

    pub(super) async fn mitm_read_module(
        &self,
        params: MitmModuleReadParams,
    ) -> Result<MitmModuleView, ApiError> {
        let view = self
            .blocking(move |engine| {
                engine.mitm().read_module(
                    &params.text,
                    &params.arguments,
                    &params.attachments,
                    params.language,
                    params.system_version,
                )
            })
            .await?;
        Ok(convert::module_view(view))
    }

    pub(super) async fn mitm_module_status(
        &self,
        _params: Empty,
    ) -> Result<MitmModuleStatusList, ApiError> {
        let modules = self.engine.mitm().module_status().map_err(core_error)?;
        Ok(convert::module_status(modules))
    }

    pub(super) async fn mitm_fetch_module(
        &self,
        params: MitmFetchModuleParams,
    ) -> Result<Empty, ApiError> {
        self.engine
            .mitm()
            .fetch_module(params.name, params.url)
            .map_err(core_error)?;
        Ok(Empty {})
    }

    pub(super) async fn mitm_issue_certificate(
        &self,
        params: MitmIssueParams,
    ) -> Result<MitmPem, ApiError> {
        if params.host.is_empty() {
            return Err(ApiError::invalid_field("host", "host must not be empty"));
        }
        let pem = self
            .blocking(move |engine| engine.mitm().issue_certificate(&params.host))
            .await?;
        Ok(MitmPem { pem })
    }

    pub(super) async fn mitm_run_script(
        &self,
        params: MitmScriptParams,
    ) -> Result<MitmScriptResult, ApiError> {
        let result = self
            .engine
            .mitm()
            .run_script(&params.name)
            .await
            .map_err(core_error)?;
        Ok(MitmScriptResult { result })
    }

    pub(super) async fn mitm_exchanges(
        &self,
        params: MitmExchangesParams,
    ) -> Result<MitmExchangesResult, ApiError> {
        let id = self
            .engine
            .connection_id(params.connection)
            .ok_or_else(|| ApiError::not_found("connection", params.connection.to_string()))?;
        let exchanges = self.engine.mitm().exchanges(&id).map_err(core_error)?;
        Ok(MitmExchangesResult {
            result: convert::exchange_list(exchanges),
        })
    }

    pub(super) async fn mitm_query(
        &self,
        params: MitmQueryParams,
    ) -> Result<MitmQueryAnswer, ApiError> {
        let query = exchange_query(params)?;
        let answer = self.engine.mitm().query(&query).map_err(core_error)?;
        Ok(convert::query_answer(answer))
    }

    pub(super) async fn mitm_exchange(
        &self,
        params: MitmExchangeParams,
    ) -> Result<MitmExchangeResult, ApiError> {
        let exchange = self.engine.mitm().exchange(params.id).map_err(core_error)?;
        Ok(MitmExchangeResult {
            result: exchange.map(convert::exchange),
        })
    }

    pub(super) async fn mitm_body(
        &self,
        params: MitmBodyParams,
    ) -> Result<MitmBodyResult, ApiError> {
        let bytes = |given: u64| usize::try_from(given).unwrap_or(usize::MAX);
        let part = BodyPart {
            offset: params.offset.map_or(BodyPart::WHOLE.offset, bytes),
            length: params.length.map_or(BodyPart::WHOLE.length, bytes),
        };
        let body = self
            .engine
            .mitm()
            .body(params.id, params.response, part)
            .map_err(core_error)?;
        Ok(MitmBodyResult {
            result: body.map(convert::body),
        })
    }
}

/// A page of `mitm.query` holds at most this many summaries, and this many when the
/// host names no `limit`.
const PAGE_LIMIT: u32 = 64;
/// Longer than any URL the capture can hold, so a longer `text` would match nothing.
const TEXT_LIMIT: usize = 8192 + 4096 * 100;

fn exchange_query(params: MitmQueryParams) -> Result<ExchangeQuery, ApiError> {
    let filter = params.filter;
    let limit = params.limit.unwrap_or(PAGE_LIMIT);
    if !(1..=PAGE_LIMIT).contains(&limit) {
        return Err(ApiError::invalid_params(format!(
            "limit must be from 1 to {PAGE_LIMIT}"
        )));
    }
    if params.before.is_some_and(|before| before < 0) {
        return Err(ApiError::invalid_params("before must not be negative"));
    }
    if filter.hosts.iter().any(|host| host.len() > TEXT_LIMIT) {
        return Err(ApiError::invalid_params(format!(
            "hosts values hold at most {TEXT_LIMIT} bytes"
        )));
    }
    if filter
        .text
        .as_ref()
        .is_some_and(|text| text.len() > TEXT_LIMIT)
    {
        return Err(ApiError::invalid_params(format!(
            "text holds at most {TEXT_LIMIT} bytes"
        )));
    }
    Ok(ExchangeQuery {
        filter: ExchangeFilter {
            hosts: filter.hosts,
            text: filter.text,
        },
        before: params.before,
        limit: Some(limit as usize),
        since: params.since,
    })
}

#[cfg(test)]
mod tests {
    use concord_proto::ErrorData;

    use super::*;

    fn refused(params: MitmQueryParams) -> String {
        match exchange_query(params) {
            Err(ApiError {
                data: ErrorData::InvalidParams { .. },
                message,
                ..
            }) => message,
            other => panic!("not refused as invalid params: {other:?}"),
        }
    }

    fn with_filter(filter: MitmFilter) -> MitmQueryParams {
        MitmQueryParams {
            filter,
            ..MitmQueryParams::default()
        }
    }

    #[test]
    fn every_part_of_the_params_reaches_the_query() {
        let query = exchange_query(MitmQueryParams {
            filter: MitmFilter {
                hosts: vec!["a.test".into()],
                text: Some("搜索".into()),
            },
            before: Some(9),
            limit: Some(3),
            since: Some(4),
        })
        .unwrap();
        assert_eq!(query.filter.hosts, ["a.test"]);
        assert_eq!(query.filter.text.as_deref(), Some("搜索"));
        assert_eq!(
            (query.before, query.limit, query.since),
            (Some(9), Some(3), Some(4))
        );
    }

    #[test]
    fn a_page_without_a_limit_holds_the_page_limit_and_one_outside_it_is_refused() {
        let query = exchange_query(MitmQueryParams::default()).unwrap();
        assert_eq!(query.limit, Some(PAGE_LIMIT as usize));
        for limit in [0, PAGE_LIMIT + 1] {
            let message = refused(MitmQueryParams {
                limit: Some(limit),
                ..MitmQueryParams::default()
            });
            assert!(message.contains("limit"), "{message}");
        }
    }

    #[test]
    fn filter_lengths_are_per_item_in_bytes() {
        let exact = "é".repeat(TEXT_LIMIT / 2);
        let mut filter = MitmFilter {
            hosts: vec![exact.clone(), exact.clone()],
            text: Some(exact.clone()),
        };
        assert!(exchange_query(with_filter(filter.clone())).is_ok());
        filter.hosts.push(format!("{exact}a"));
        refused(with_filter(filter));
    }

    #[test]
    fn a_negative_before_and_an_oversized_text_are_refused() {
        refused(MitmQueryParams {
            before: Some(-1),
            ..MitmQueryParams::default()
        });
        refused(with_filter(MitmFilter {
            text: Some("a".repeat(TEXT_LIMIT + 1)),
            ..MitmFilter::default()
        }));
        assert!(
            exchange_query(with_filter(MitmFilter {
                hosts: vec!["a.test".into(); 100],
                ..MitmFilter::default()
            }))
            .is_ok()
        );
    }
}
