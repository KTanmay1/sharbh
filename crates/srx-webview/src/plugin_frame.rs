//! Isolated optional third-party plugin `ui://` frame mount policy (`v0.2.0`, `FF-095`).

#[cfg(not(feature = "worker"))]
pub use netrh::plugin_frame::*;

#[cfg(feature = "worker")]
pub use netrh::plugin_frame::{
    MAX_PLUGIN_UI_TITLE_BYTES, MAX_PLUGIN_UI_URI_BYTES, MAX_WIDGET_FRAME_BYTES,
    PLUGIN_UI_FRAME_CSP, PLUGIN_UI_IFRAME_SANDBOX, PluginUiFrameGrant,
};

#[cfg(feature = "worker")]
mod worker_adapter {
    use crate::TrustRank;
    use crate::hooks::to_browser_trust_rank;
    use crate::types::WebviewError;
    use serde::{Deserialize, Serialize};

    /// Mount request metadata for an optional third-party plugin `ui://` frame.
    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct PluginUiFrameSpec {
        pub plugin_id: String,
        pub widget_uri: String,
        pub title: String,
        pub max_payload_bytes: usize,
        pub plugin_active: bool,
        pub plugin_revoked: bool,
        pub trust_rank: TrustRank,
    }

    /// Validates a plugin `ui://` frame mount request using pure `netrh::plugin_frame`.
    pub fn validate_plugin_ui_frame_mount(
        spec: &PluginUiFrameSpec,
    ) -> Result<super::PluginUiFrameGrant, WebviewError> {
        let pure_spec = netrh::plugin_frame::PluginUiFrameSpec {
            plugin_id: spec.plugin_id.clone(),
            widget_uri: spec.widget_uri.clone(),
            title: spec.title.clone(),
            max_payload_bytes: spec.max_payload_bytes,
            plugin_active: spec.plugin_active,
            plugin_revoked: spec.plugin_revoked,
            trust_rank: to_browser_trust_rank(spec.trust_rank),
        };
        netrh::plugin_frame::validate_plugin_ui_frame_mount(&pure_spec)
    }
}

#[cfg(feature = "worker")]
pub use worker_adapter::{PluginUiFrameSpec, validate_plugin_ui_frame_mount};
