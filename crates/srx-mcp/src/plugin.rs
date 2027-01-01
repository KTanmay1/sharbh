//! Thin `McpError` re-export adapter over pure `srx_kernel::plugin::manifest` (`ADR-0034`).

use crate::customizations::PluginBundleManifest;
use crate::policy::McpError;
use serde_json::Value;
use std::collections::BTreeSet;
use std::path::Path;

pub use srx_kernel::plugin::manifest::{
    DEFAULT_AGE_GATE_SECS, DeclarativePluginAssetsSummary, ForeignImportBucket, ForeignImportItem,
    ForeignImportReport, ForeignVendor, MAX_ARCHIVE_COMPRESSION_RATIO, MAX_BUNDLE_DEPTH,
    MAX_BUNDLE_FILES, MAX_BUNDLE_TOTAL_BYTES, MAX_LANGUAGE_QUERY_BYTES, MAX_LSP_ARG_BYTES,
    MAX_LSP_ARGS, MAX_LSP_PROFILE_BYTES, MAX_LSP_STDIO_RSS_BYTES, MAX_OCI_REF_BYTES,
    MAX_PLUGIN_JCS_DEPTH, MAX_PLUGIN_MANIFEST_BYTES, MAX_THEME_FILE_BYTES,
    MIN_THEME_WCAG_CONTRAST_RATIO, OciPluginRef, PLUGIN_MANIFEST_SCHEMA_VERSION,
    ParsedPluginManifest, PluginLockEntry, PluginLockfile, PluginLspProfile, PluginManifestToml,
    RepoPluginPin, RepoPluginsConfig, SAFETY_CAPSULE_LOCKED_KEYS, TranspilerLockTuple,
    WitnessAgeGateInput, WitnessAgeGateOutcome, WitnessSource, evaluate_witness_age_gate,
};

fn map_err(err: srx_kernel::KernelError) -> McpError {
    McpError::PolicyDenied {
        reason: err.to_string(),
    }
}

pub fn validate_plugin_id(id: &str, allow_builtin: bool) -> Result<(), McpError> {
    srx_kernel::plugin::manifest::validate_plugin_id(id, allow_builtin).map_err(map_err)
}

pub fn canonical_jcs_json(value: &Value) -> Result<String, McpError> {
    srx_kernel::plugin::manifest::canonical_jcs_json(value).map_err(map_err)
}

pub fn parse_plugin_toml(
    raw: &str,
    known_features: &BTreeSet<&str>,
    allow_builtin: bool,
) -> Result<ParsedPluginManifest, McpError> {
    srx_kernel::plugin::manifest::parse_plugin_toml(raw, known_features, allow_builtin)
        .map_err(map_err)
}

pub fn from_legacy_plugin_json(
    legacy: &PluginBundleManifest,
    default_namespace: &str,
    default_spdx_license: &str,
    known_features: &BTreeSet<&str>,
) -> Result<ParsedPluginManifest, McpError> {
    srx_kernel::plugin::manifest::from_legacy_plugin_json(
        legacy,
        default_namespace,
        default_spdx_license,
        known_features,
    )
    .map_err(map_err)
}

pub fn compute_bundle_merkle_blake3(root: &Path) -> Result<String, McpError> {
    srx_kernel::plugin::manifest::compute_bundle_merkle_blake3(root).map_err(map_err)
}

pub fn import_foreign_bundle(
    vendor: ForeignVendor,
    bundle_root: &Path,
    dry_run: bool,
) -> Result<ForeignImportReport, McpError> {
    srx_kernel::plugin::manifest::import_foreign_bundle(vendor, bundle_root, dry_run)
        .map_err(map_err)
}

pub fn parse_repo_plugins_toml(raw: &str) -> Result<RepoPluginsConfig, McpError> {
    srx_kernel::plugin::manifest::parse_repo_plugins_toml(raw).map_err(map_err)
}

pub fn build_plugin_lock_entry(
    parsed: &ParsedPluginManifest,
    bundle_merkle_blake3: &str,
) -> Result<PluginLockEntry, McpError> {
    srx_kernel::plugin::manifest::build_plugin_lock_entry(parsed, bundle_merkle_blake3)
        .map_err(map_err)
}

pub fn validate_plugins_lock(lock: &PluginLockfile) -> Result<(), McpError> {
    srx_kernel::plugin::manifest::validate_plugins_lock(lock).map_err(map_err)
}

pub fn parse_plugins_lock(raw: &str) -> Result<PluginLockfile, McpError> {
    srx_kernel::plugin::manifest::parse_plugins_lock(raw).map_err(map_err)
}

pub fn serialize_plugins_lock(lock: &PluginLockfile) -> Result<String, McpError> {
    srx_kernel::plugin::manifest::serialize_plugins_lock(lock).map_err(map_err)
}

pub fn wcag_contrast_ratio_hex(fg_hex: &str, bg_hex: &str) -> Result<f64, McpError> {
    srx_kernel::plugin::manifest::wcag_contrast_ratio_hex(fg_hex, bg_hex).map_err(map_err)
}

pub fn validate_theme_token_document(file_name: &str, raw: &str) -> Result<f64, McpError> {
    srx_kernel::plugin::manifest::validate_theme_token_document(file_name, raw).map_err(map_err)
}

pub fn validate_wasm_components_bundle(
    bundle_root: &Path,
    parsed: &ParsedPluginManifest,
) -> Result<(), McpError> {
    srx_kernel::plugin::manifest::validate_wasm_components_bundle(bundle_root, parsed)
        .map_err(map_err)
}

pub fn validate_theme_plugin_bundle(
    bundle_root: &Path,
    parsed: &ParsedPluginManifest,
) -> Result<(), McpError> {
    srx_kernel::plugin::manifest::validate_theme_plugin_bundle(bundle_root, parsed).map_err(map_err)
}

pub fn validate_theme_plugin_manifest(parsed: &ParsedPluginManifest) -> Result<(), McpError> {
    srx_kernel::plugin::manifest::validate_theme_plugin_manifest(parsed).map_err(map_err)
}

pub fn repo_plugin_forbids_theme_activation(parsed: &ParsedPluginManifest) -> Result<(), McpError> {
    srx_kernel::plugin::manifest::repo_plugin_forbids_theme_activation(parsed).map_err(map_err)
}

pub fn safe_git_fetch_args(url: &str, commit_oid: &str) -> Result<Vec<String>, McpError> {
    srx_kernel::plugin::manifest::safe_git_fetch_args(url, commit_oid).map_err(map_err)
}

pub fn parse_oci_plugin_ref(raw: &str) -> Result<OciPluginRef, McpError> {
    srx_kernel::plugin::manifest::parse_oci_plugin_ref(raw).map_err(map_err)
}

pub fn validate_declarative_plugin_assets_bundle(
    bundle_root: &Path,
    parsed: &ParsedPluginManifest,
) -> Result<DeclarativePluginAssetsSummary, McpError> {
    srx_kernel::plugin::manifest::validate_declarative_plugin_assets_bundle(bundle_root, parsed)
        .map_err(map_err)
}

pub fn validate_language_plugin_bundle(
    bundle_root: &Path,
    parsed: &ParsedPluginManifest,
) -> Result<Vec<PluginLspProfile>, McpError> {
    srx_kernel::plugin::manifest::validate_language_plugin_bundle(bundle_root, parsed)
        .map_err(map_err)
}

pub fn validate_language_plugin_manifest(parsed: &ParsedPluginManifest) -> Result<(), McpError> {
    srx_kernel::plugin::manifest::validate_language_plugin_manifest(parsed).map_err(map_err)
}

pub fn parse_plugin_lsp_profile(raw: &str) -> Result<PluginLspProfile, McpError> {
    srx_kernel::plugin::manifest::parse_plugin_lsp_profile(raw).map_err(map_err)
}

pub fn validate_archive_expansion_bounds(
    compressed_bytes: u64,
    uncompressed_bytes: u64,
    entry_count: usize,
    max_depth: usize,
) -> Result<(), McpError> {
    srx_kernel::plugin::manifest::validate_archive_expansion_bounds(
        compressed_bytes,
        uncompressed_bytes,
        entry_count,
        max_depth,
    )
    .map_err(map_err)
}

#[cfg(test)]
mod tests {
    use super::PluginManifestToml;

    #[test]
    fn plugin_manifest_toml_rejects_surface_graphics_and_shader_tables() {
        for table in ["surface", "graphics", "shader"] {
            let raw = format!(
                "schema_version = 1\n\
                 id = \"acme.demo\"\n\
                 name = \"Demo\"\n\
                 version = \"0.1.0\"\n\
                 spdx_license = \"Apache-2.0\"\n\
                 [{table}]\n\
                 enabled = true\n"
            );
            let parsed: Result<PluginManifestToml, _> = toml::from_str(&raw);
            assert!(
                parsed.is_err(),
                "PluginManifestToml must reject top-level [{table}]"
            );
        }
    }
}
