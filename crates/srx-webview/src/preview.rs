//! SSRF-guarded link preview validator (`FF-008`) wrapping pure `netrh::preview` with `PreviewProxy`.

#[cfg(not(feature = "worker"))]
pub use netrh::preview::*;

#[cfg(feature = "worker")]
pub use netrh::preview::{
    DEFAULT_MAX_REDIRECTS, LinkPreviewCard, MAX_PREVIEW_DESC_BYTES, MAX_PREVIEW_TITLE_BYTES,
    MAX_RESOLVED_IPS, MAX_URL_BYTES, PinnedPreviewTarget, PreviewRedirectHop, extract_url_host,
    extract_url_origin, extract_url_port, is_loopback_host_or_ip, sanitize_link_preview_card,
    sanitize_link_preview_card_with_redactor,
};

#[cfg(feature = "worker")]
mod worker_adapter {
    use super::{
        DEFAULT_MAX_REDIRECTS, MAX_RESOLVED_IPS, PinnedPreviewTarget, PreviewRedirectHop,
        extract_url_host, extract_url_origin, is_loopback_host_or_ip,
    };
    use crate::EgressTier;
    use crate::hooks::{EgressGuard, to_browser_egress_tier};
    use crate::types::WebviewError;
    use core::net::IpAddr;
    use serde::{Deserialize, Serialize};
    use srx_sandbox::{LoopbackPreviewProxy, PreviewProxy, check_ip_allowed};

    /// Request descriptor validated before routing a link preview through `srx-proxy`.
    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct LinkPreviewRequest {
        pub url: String,
        pub resolved_ips: Vec<IpAddr>,
        pub egress_tier: EgressTier,
        #[serde(default)]
        pub allow_lan_rfc1918: bool,
        #[serde(default)]
        pub redirect_hops: Vec<PreviewRedirectHop>,
    }

    fn validate_single_hop(
        url: &str,
        resolved_ips: &[IpAddr],
        egress_tier: EgressTier,
        allow_lan_rfc1918: bool,
        preview_proxy: Option<&LoopbackPreviewProxy>,
        now_ns: i64,
    ) -> Result<(String, Option<IpAddr>, bool), WebviewError> {
        let origin = extract_url_origin(url)?;
        let host = extract_url_host(url)?;
        let lower_host = host.trim_end_matches('.').to_ascii_lowercase();

        if lower_host.ends_with(".localhost")
            || lower_host.ends_with(".localdomain")
            || is_loopback_host_or_ip(&lower_host)
        {
            if !LoopbackPreviewProxy::is_valid_flat_localhost(&lower_host) {
                return Err(WebviewError::PreviewProxyRequired(url.to_owned()));
            }
            let Some(proxy) = preview_proxy else {
                return Err(WebviewError::PreviewProxyRequired(url.to_owned()));
            };
            let routes = proxy
                .list_routes(now_ns)
                .map_err(|e| WebviewError::Storage(e.to_string()))?;
            if !routes
                .iter()
                .any(|r| r.loopback_host.eq_ignore_ascii_case(&lower_host))
            {
                return Err(WebviewError::PreviewProxyRequired(url.to_owned()));
            }
            return Ok((origin, None, true));
        }

        if egress_tier == EgressTier::AirgapLocal {
            return Err(WebviewError::SsrfDenied {
                target: url.to_owned(),
                rule: "airgap_local_denied".to_owned(),
            });
        }
        if resolved_ips.len() > MAX_RESOLVED_IPS {
            return Err(WebviewError::SsrfDenied {
                target: url.to_owned(),
                rule: format!("resolved_ips_exceeded_max_{MAX_RESOLVED_IPS}"),
            });
        }
        if resolved_ips.is_empty() {
            return Err(WebviewError::SsrfDenied {
                target: url.to_owned(),
                rule: "missing_pinned_dns_ips".to_owned(),
            });
        }
        if let Ok(literal_ip) = lower_host.parse::<IpAddr>() {
            check_ip_allowed(literal_ip, egress_tier, allow_lan_rfc1918).map_err(|e| {
                WebviewError::SsrfDenied {
                    target: literal_ip.to_string(),
                    rule: e.to_string(),
                }
            })?;
            if !resolved_ips.iter().all(|ip| *ip == literal_ip) {
                return Err(WebviewError::SsrfDenied {
                    target: url.to_owned(),
                    rule: "literal_ip_resolved_mismatch".to_owned(),
                });
            }
        }
        for ip in resolved_ips {
            check_ip_allowed(*ip, egress_tier, allow_lan_rfc1918).map_err(|e| {
                WebviewError::SsrfDenied {
                    target: ip.to_string(),
                    rule: e.to_string(),
                }
            })?;
        }
        Ok((origin, Some(resolved_ips[0]), false))
    }

    /// Validates initial target and all redirect hops before pinning an IP for `srx-proxy`.
    pub fn validate_link_preview_request(
        req: &LinkPreviewRequest,
        preview_proxy: Option<&LoopbackPreviewProxy>,
        now_ns: i64,
    ) -> Result<PinnedPreviewTarget, WebviewError> {
        if req.redirect_hops.len() > usize::from(DEFAULT_MAX_REDIRECTS) {
            return Err(WebviewError::SsrfDenied {
                target: req.url.clone(),
                rule: format!("redirect_limit_exceeded_max_{DEFAULT_MAX_REDIRECTS}"),
            });
        }
        let (mut origin, mut pinned_ip, mut via_proxy) = validate_single_hop(
            &req.url,
            &req.resolved_ips,
            req.egress_tier,
            req.allow_lan_rfc1918,
            preview_proxy,
            now_ns,
        )?;
        let mut final_url = req.url.clone();
        for hop in &req.redirect_hops {
            let (hop_origin, hop_ip, hop_proxy) = validate_single_hop(
                &hop.url,
                &hop.resolved_ips,
                req.egress_tier,
                req.allow_lan_rfc1918,
                preview_proxy,
                now_ns,
            )?;
            final_url = hop.url.clone();
            origin = hop_origin;
            pinned_ip = hop_ip;
            via_proxy = hop_proxy;
        }
        Ok(PinnedPreviewTarget {
            final_url,
            origin,
            pinned_ip,
            redirect_count: req.redirect_hops.len(),
            via_preview_proxy: via_proxy,
        })
    }

    /// Pure Layer 0 SSRF validator parameterized by an injected [`EgressGuard`].
    pub fn validate_link_preview_core(
        req: &LinkPreviewRequest,
        guard: &dyn EgressGuard,
    ) -> Result<PinnedPreviewTarget, WebviewError> {
        let pure_req = netrh::preview::LinkPreviewRequest {
            url: req.url.clone(),
            resolved_ips: req.resolved_ips.clone(),
            egress_tier: to_browser_egress_tier(req.egress_tier),
            allow_lan_rfc1918: req.allow_lan_rfc1918,
            redirect_hops: req.redirect_hops.clone(),
        };
        netrh::preview::validate_link_preview_core(&pure_req, guard)
    }
}

#[cfg(feature = "worker")]
pub use worker_adapter::{
    LinkPreviewRequest, validate_link_preview_core, validate_link_preview_request,
};
