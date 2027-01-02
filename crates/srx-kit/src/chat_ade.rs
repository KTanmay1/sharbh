//! ADE protocol and layout adapters for `sutrh::chat_dag` types (`kit-shell` only).

use crate::chat_dag::{ChatLayoutBudget, TrustLevel};

/// Converts an `srx_proto::TrustRank` into a Layer 0 [`TrustLevel`] without violating Rust's
/// orphan rule across the `sutrh` crate boundary.
#[must_use]
pub const fn trust_level_from_proto(rank: srx_proto::TrustRank) -> TrustLevel {
    match rank {
        srx_proto::TrustRank::UntrustedExternal | srx_proto::TrustRank::ToolOutput => {
            TrustLevel::UntrustedExternal
        }
        srx_proto::TrustRank::RepoUnverified => TrustLevel::WorkspaceAuthored,
        srx_proto::TrustRank::VerifiedArtifact | srx_proto::TrustRank::OperatorSigned => {
            TrustLevel::VerifiedLocal
        }
    }
}

/// Converts a [`crate::types::StreamLayoutBudget`] into a Layer 0 [`ChatLayoutBudget`].
#[must_use]
pub fn chat_layout_budget_from_stream(
    budget: crate::types::StreamLayoutBudget,
) -> ChatLayoutBudget {
    ChatLayoutBudget {
        max_nodes_per_frame: budget.max_nodes_per_frame.max(1),
        max_frame_us: budget.max_frame_us.max(1),
    }
}
