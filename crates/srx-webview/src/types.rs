//! Normative `srx-webview` contracts re-exported from `netrh` plus `worker` traits/actions.

pub use netrh::types::*;

#[cfg(feature = "worker")]
use async_trait::async_trait;
#[cfg(feature = "worker")]
use serde::{Deserialize, Serialize};
#[cfg(feature = "worker")]
use srx_policy::WebviewApprovalReceipt;

/// Typed agent-browser action dispatched against a validated [`ElementRef`].
#[cfg(feature = "worker")]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
pub enum WebviewAction {
    Click,
    TypeText {
        text: String,
    },
    SubmitForm {
        target_origin: String,
        #[serde(default)]
        form_payload_sha256: Option<[u8; 32]>,
        #[serde(default)]
        approval_receipt: Option<WebviewApprovalReceipt>,
    },
    FileUpload {
        file_name: String,
        target_origin: String,
        #[serde(default)]
        file_sha256: Option<[u8; 32]>,
        #[serde(default)]
        approval_receipt: Option<WebviewApprovalReceipt>,
    },
    Navigate {
        url: String,
    },
}

/// Normative out-of-process browser engine trait (`specs/surfaces.md` §6.1).
///
/// Intentionally exposes zero password-vault read, list, or export methods to agents.
#[cfg(feature = "worker")]
#[async_trait]
pub trait WebviewHost: Send + Sync {
    async fn open_profile(&self, policy: WebviewPolicy) -> Result<(), WebviewError>;
    async fn snapshot_refs(
        &self,
        profile: &BrowserProfileId,
        max_tokens: u32,
    ) -> Result<Vec<ElementRef>, WebviewError>;
    async fn invoke_ref(
        &self,
        profile: &BrowserProfileId,
        target: &ElementRef,
        action_json: &str,
    ) -> Result<(), WebviewError>;
}
