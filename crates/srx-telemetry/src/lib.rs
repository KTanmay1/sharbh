#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Local-first Two-Class telemetry ring, rotating JSONL rollups, opt-in `OTLP`
//! (`semconv-genai-dev`), and scrubbed SARIF `2.1.0` diagnostics (`FF-115`).

pub mod checkers;
pub mod distill;
pub mod envelopes;
pub mod error;
pub mod evolution;
pub mod otlp;
pub mod ring;
pub mod sarif;
pub mod scrub;
pub mod speculate;
pub mod twin;

pub(crate) use srx_proto::is_invisible_format;

pub use checkers::{CheckerTelemetryCounters, CheckerTelemetrySnapshot};
pub use distill::{
    DISTILLATION_ALLOWED_LICENSES, MAX_DISTILL_EVIDENCE, MAX_DISTILL_FIELD_BYTES,
    MAX_DISTILL_SPAN_IDS, MAX_DISTILL_TAINT_LABELS, export_clean_distillation_jsonl,
    filter_clean_distillation_records, is_allowed_distillation_license,
    validate_distillation_record, validate_lora_training_source,
};
pub use envelopes::{EnvelopeMetricsSnapshot, EnvelopeTelemetryCounters};
pub use error::TelemetryError;
pub use evolution::{EvolutionTelemetryCounters, EvolutionTelemetrySnapshot};
pub use otlp::{
    MAX_OTLP_BATCH_SPANS, MAX_OTLP_ENDPOINT_BYTES, MAX_OTLP_HTTP_RESPONSE_BYTES, OtlpExportConfig,
    export_otlp_batch, map_span_to_otlp_json, map_span_to_otlp_json_with_havo,
    send_otlp_batch_http, validate_otlp_endpoint,
};
pub use ring::{
    DEFAULT_MAX_FILE_BYTES, DEFAULT_MAX_FILES, DiagTopReport, LocalTelemetryStore, MinuteRollup,
    RING_CAPACITY, RotatingSinkConfig, TelemetrySink,
};
pub use sarif::{
    MAX_SARIF_FINDINGS, MAX_SARIF_MESSAGE_BYTES, SarifFinding, SarifSeverity, build_sarif_log,
};
pub use scrub::{
    HAVO_SPAN_ATTR_COUNT, HavoSpanMetrics, MAX_SPAN_ATTRS, MAX_SPAN_KEY_BYTES, MAX_SPAN_OP_BYTES,
    MAX_SPAN_VAL_BYTES, scrub_span_event, scrub_span_event_with_havo, scrub_text_value,
    validate_active_span_buckets,
};
pub use speculate::{SpeculateMetricsSnapshot, SpeculateTelemetryCounters};
pub use srx_proto::{
    ActiveSpanBuckets, AdeSpanEvent, DistillationRecord, ScrubStatus, SourceModelMeta, SpanBucket,
};
pub use twin::{MAX_TWIN_SKELETON_BYTES, ScrubbedOtlpSkeleton, ingest_otlp_error_skeleton};
