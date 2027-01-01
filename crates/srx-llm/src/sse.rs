//! Bounded HTTP/1.1 chunked decoder and incremental OpenAI/Anthropic SSE parser.

use crate::{GrammarConstraint, LlmError, LlmRequest, LlmUsage};

/// Maximum buffered bytes allowed for one Server-Sent Event (`1 MiB`).
pub const MAX_SSE_EVENT_BYTES: usize = 1024 * 1024;
/// Maximum `data:` lines allowed in one Server-Sent Event.
pub const MAX_SSE_DATA_LINES: usize = 16_384;
/// Maximum hex digits accepted in one chunk-size header line.
const MAX_CHUNK_SIZE_LINE_BYTES: usize = 64;

/// Wire protocol dialect canonicalized in [`srx_proto::WireProtocol`] (`ADR-0035`).
pub use srx_proto::WireProtocol;

/// One decoded Server-Sent Event frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SseEvent {
    pub event: Option<String>,
    pub data: String,
}

/// Incremental delta extracted from one SSE event payload.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ParsedSseDelta {
    pub text_delta: String,
    pub reasoning_delta: String,
    pub thinking_signature: Option<String>,
    pub tool_call_delta: Option<String>,
    pub usage: Option<LlmUsage>,
    pub done: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ChunkState {
    SizeLine,
    Data(usize),
    DataCr,
    DataLf,
    Done,
}

/// Bounded incremental HTTP/1.1 `Transfer-Encoding: chunked` decoder.
#[derive(Debug)]
pub struct ChunkedDecoder {
    state: ChunkState,
    line_buf: Vec<u8>,
    max_total_bytes: u64,
    total_decoded: u64,
}

impl ChunkedDecoder {
    /// Creates a decoder capped at `max_total_bytes`.
    pub fn new(max_total_bytes: u64) -> Self {
        Self {
            state: ChunkState::SizeLine,
            line_buf: Vec::new(),
            max_total_bytes,
            total_decoded: 0,
        }
    }

    /// Returns `true` when the terminating zero-length chunk arrived.
    pub fn is_done(&self) -> bool {
        self.state == ChunkState::Done
    }

    /// Decodes `input` bytes and appends payload bytes to `out`.
    pub fn feed(&mut self, input: &[u8], out: &mut Vec<u8>) -> Result<(), LlmError> {
        let mut idx = 0usize;
        while idx < input.len() {
            match self.state {
                ChunkState::Done => return Ok(()),
                ChunkState::SizeLine => {
                    let b = input[idx];
                    idx += 1;
                    if b == b'\n' {
                        let line = if self.line_buf.last() == Some(&b'\r') {
                            &self.line_buf[..self.line_buf.len() - 1]
                        } else {
                            &self.line_buf[..]
                        };
                        let text =
                            std::str::from_utf8(line).map_err(|_| LlmError::TransportFailed {
                                detail: "invalid UTF-8 in chunk size line".to_owned(),
                            })?;
                        let size_hex = text.split(';').next().unwrap_or_default().trim();
                        if size_hex.is_empty() || !size_hex.bytes().all(|c| c.is_ascii_hexdigit()) {
                            return Err(LlmError::TransportFailed {
                                detail: "invalid hex chunk size".to_owned(),
                            });
                        }
                        let size = usize::from_str_radix(size_hex, 16).map_err(|_| {
                            LlmError::TransportFailed {
                                detail: "chunk size overflow".to_owned(),
                            }
                        })?;
                        self.line_buf.clear();
                        if size == 0 {
                            self.state = ChunkState::Done;
                        } else if (size as u64) > self.max_total_bytes
                            || self.total_decoded.saturating_add(size as u64) > self.max_total_bytes
                        {
                            return Err(LlmError::TransportFailed {
                                detail: "chunked response exceeded maximum size".to_owned(),
                            });
                        } else {
                            self.state = ChunkState::Data(size);
                        }
                    } else {
                        if self.line_buf.len() >= MAX_CHUNK_SIZE_LINE_BYTES {
                            return Err(LlmError::TransportFailed {
                                detail: "chunk size line exceeded limit".to_owned(),
                            });
                        }
                        self.line_buf.push(b);
                    }
                }
                ChunkState::Data(remaining) => {
                    let take = remaining.min(input.len() - idx);
                    let next_total = self.total_decoded.saturating_add(take as u64);
                    if next_total > self.max_total_bytes {
                        return Err(LlmError::TransportFailed {
                            detail: "chunked response exceeded maximum size".to_owned(),
                        });
                    }
                    out.extend_from_slice(&input[idx..idx + take]);
                    self.total_decoded = next_total;
                    idx += take;
                    if take == remaining {
                        self.state = ChunkState::DataCr;
                    } else {
                        self.state = ChunkState::Data(remaining - take);
                    }
                }
                ChunkState::DataCr => {
                    let b = input[idx];
                    idx += 1;
                    if b == b'\r' {
                        self.state = ChunkState::DataLf;
                    } else if b == b'\n' {
                        self.state = ChunkState::SizeLine;
                    } else {
                        return Err(LlmError::TransportFailed {
                            detail: "expected CRLF after chunk payload".to_owned(),
                        });
                    }
                }
                ChunkState::DataLf => {
                    let b = input[idx];
                    idx += 1;
                    if b != b'\n' {
                        return Err(LlmError::TransportFailed {
                            detail: "expected LF after chunk CR".to_owned(),
                        });
                    }
                    self.state = ChunkState::SizeLine;
                }
            }
        }
        Ok(())
    }
}

/// Bounded incremental Server-Sent Events parser.
#[derive(Debug, Default)]
pub struct SseParser {
    line_buf: Vec<u8>,
    current_event: Option<String>,
    data_lines: Vec<String>,
    buffered_bytes: usize,
}

impl SseParser {
    /// Creates an empty SSE parser.
    pub fn new() -> Self {
        Self::default()
    }

    /// Feeds raw UTF-8 stream bytes and returns complete SSE events.
    pub fn feed(&mut self, input: &[u8]) -> Result<Vec<SseEvent>, LlmError> {
        let mut events = Vec::new();
        for &b in input {
            if b == b'\n' {
                let res = {
                    let raw_line = if self.line_buf.last() == Some(&b'\r') {
                        &self.line_buf[..self.line_buf.len() - 1]
                    } else {
                        &self.line_buf[..]
                    };
                    let line =
                        std::str::from_utf8(raw_line).map_err(|_| LlmError::TransportFailed {
                            detail: "SSE line is not valid UTF-8".to_owned(),
                        })?;
                    if line.is_empty() {
                        Ok(true)
                    } else if !line.starts_with(':') {
                        process_sse_field_line(
                            &mut self.current_event,
                            &mut self.data_lines,
                            &mut self.buffered_bytes,
                            line,
                        )
                        .map(|()| false)
                    } else {
                        Ok(false)
                    }
                };
                self.line_buf.clear();
                if self.line_buf.capacity() > crate::http::STREAM_BUF_KEEP_BYTES {
                    self.line_buf.shrink_to(crate::http::STREAM_BUF_KEEP_BYTES);
                }
                if res? && let Some(ev) = self.flush_event() {
                    events.push(ev);
                }
            } else {
                if self.line_buf.len() >= MAX_SSE_EVENT_BYTES {
                    return Err(LlmError::TransportFailed {
                        detail: "SSE line exceeded maximum size".to_owned(),
                    });
                }
                self.line_buf.push(b);
            }
        }
        Ok(events)
    }

    /// Flushes any trailing buffered event at end-of-stream.
    pub fn finish(&mut self) -> Result<Option<SseEvent>, LlmError> {
        if !self.line_buf.is_empty() {
            let res = {
                let raw_line = if self.line_buf.last() == Some(&b'\r') {
                    &self.line_buf[..self.line_buf.len() - 1]
                } else {
                    &self.line_buf[..]
                };
                let line =
                    std::str::from_utf8(raw_line).map_err(|_| LlmError::TransportFailed {
                        detail: "trailing SSE line is not valid UTF-8".to_owned(),
                    })?;
                if !line.is_empty() && !line.starts_with(':') {
                    process_sse_field_line(
                        &mut self.current_event,
                        &mut self.data_lines,
                        &mut self.buffered_bytes,
                        line,
                    )
                } else {
                    Ok(())
                }
            };
            self.line_buf.clear();
            if self.line_buf.capacity() > crate::http::STREAM_BUF_KEEP_BYTES {
                self.line_buf.shrink_to(crate::http::STREAM_BUF_KEEP_BYTES);
            }
            res?;
        }
        Ok(self.flush_event())
    }

    fn flush_event(&mut self) -> Option<SseEvent> {
        if self.data_lines.is_empty() && self.current_event.is_none() {
            return None;
        }
        let data = self.data_lines.join("\n");
        let event = self.current_event.take();
        self.data_lines.clear();
        self.buffered_bytes = 0;
        Some(SseEvent { event, data })
    }
}

fn process_sse_field_line(
    current_event: &mut Option<String>,
    data_lines: &mut Vec<String>,
    buffered_bytes: &mut usize,
    line: &str,
) -> Result<(), LlmError> {
    let (field, raw_val) = match line.split_once(':') {
        Some((f, v)) => (f, v.strip_prefix(' ').unwrap_or(v)),
        None => (line, ""),
    };
    let next_bytes = buffered_bytes.saturating_add(raw_val.len().saturating_add(1));
    if next_bytes > MAX_SSE_EVENT_BYTES {
        return Err(LlmError::TransportFailed {
            detail: "SSE event exceeded maximum size".to_owned(),
        });
    }
    match field {
        "event" => {
            *buffered_bytes = next_bytes;
            *current_event = Some(raw_val.to_owned());
        }
        "data" => {
            if data_lines.len() >= MAX_SSE_DATA_LINES {
                return Err(LlmError::TransportFailed {
                    detail: "SSE event exceeded maximum data lines".to_owned(),
                });
            }
            *buffered_bytes = next_bytes;
            data_lines.push(raw_val.to_owned());
        }
        _ => {}
    }
    Ok(())
}

/// Merges a streaming [`LlmUsage`] delta into an accumulator without clobbering prior counts.
///
/// Anthropic emits `input_tokens` and cache counts in `message_start` and only `output_tokens`
/// in `message_delta`. Preserving non-zero counts avoids zeroing cache telemetry on streams.
pub fn merge_stream_usage(acc: &mut LlmUsage, delta: &LlmUsage) {
    if delta.input_tokens > 0 {
        acc.input_tokens = delta.input_tokens;
    }
    if delta.cached_input_tokens > 0 {
        acc.cached_input_tokens = delta.cached_input_tokens;
    }
    if delta.cache_creation_input_tokens > 0 {
        acc.cache_creation_input_tokens = delta.cache_creation_input_tokens;
    }
    acc.output_tokens = acc.output_tokens.max(delta.output_tokens);
    if delta.cache_miss_reason.is_some() {
        acc.cache_miss_reason = delta.cache_miss_reason;
    }
    if delta.estimated_usd_micros > 0 {
        acc.estimated_usd_micros = delta.estimated_usd_micros;
    }
}

fn hex_32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn content_to_ephemeral_blocks(content: serde_json::Value) -> serde_json::Value {
    match content {
        serde_json::Value::String(s) => serde_json::json!([{
            "type": "text",
            "text": s,
            "cache_control": { "type": "ephemeral" },
        }]),
        serde_json::Value::Array(mut blocks) => {
            if let Some(last) = blocks.last_mut().and_then(serde_json::Value::as_object_mut) {
                last.insert(
                    "cache_control".to_owned(),
                    serde_json::json!({ "type": "ephemeral" }),
                );
            }
            serde_json::Value::Array(blocks)
        }
        other => other,
    }
}

/// Builds the JSON HTTP request body for the selected [`WireProtocol`].
pub fn build_provider_request_body(
    protocol: WireProtocol,
    req: &LlmRequest,
    stream: bool,
) -> Result<String, LlmError> {
    build_provider_request_body_ext(protocol, req, &crate::LlmRequestExtras::default(), stream)
}

/// Builds the JSON HTTP request body with optional native tools, reasoning, and vision attachments.
pub fn build_provider_request_body_ext(
    protocol: WireProtocol,
    req: &LlmRequest,
    extras: &crate::LlmRequestExtras,
    stream: bool,
) -> Result<String, LlmError> {
    for att in &extras.attachments {
        att.validate()?;
    }
    let raw_tools = validate_tools_raw(extras.tools_json.as_deref())?;
    let use_cache = req.cache_retention != crate::CacheRetention::None;
    match protocol {
        WireProtocol::SrxLoopback => {
            serde_json::to_string(req).map_err(|e| LlmError::TransportFailed {
                detail: e.to_string(),
            })
        }
        WireProtocol::OpenAiChat => {
            validate_provider_model_id(&req.model_id)?;
            let raw_messages = if extras.attachments.is_empty() {
                validated_raw_json_array(&req.messages_json)
            } else {
                None
            };
            let messages_val = if raw_messages.is_some() {
                serde_json::Value::Null
            } else {
                let mut messages = parse_messages_value(&req.messages_json);
                if !extras.attachments.is_empty()
                    && let Some(arr) = messages.as_array_mut()
                    && let Some(last_obj) = find_last_user_obj_mut(arr)
                {
                    let mut parts = content_to_parts_vec(last_obj.get("content"), "text");
                    for att in &extras.attachments {
                        parts.push(serde_json::json!({
                            "type": "image_url",
                            "image_url": {
                                "url": format!("data:{};base64,{}", att.media_type, att.base64_data)
                            }
                        }));
                    }
                    last_obj.insert("content".to_owned(), serde_json::Value::Array(parts));
                }
                messages
            };
            let mut body = serde_json::json!({
                "model": req.model_id,
                "messages": messages_val,
                "max_tokens": req.max_output_tokens,
                "stream": stream,
            });
            if let Some(obj) = body.as_object_mut() {
                if stream {
                    obj.insert(
                        "stream_options".to_owned(),
                        serde_json::json!({ "include_usage": true }),
                    );
                }
                if use_cache && req.prefix_hash.0.0 != [0u8; 32] {
                    obj.insert(
                        "prompt_cache_key".to_owned(),
                        serde_json::Value::String(hex_32(&req.prefix_hash.0.0)),
                    );
                }
                if raw_tools.is_some() {
                    obj.insert("tools".to_owned(), serde_json::Value::Null);
                }
                if let Some(tc) = &extras.tool_choice {
                    obj.insert("tool_choice".to_owned(), serde_json::json!(tc));
                }
                if let Some(effort) = &extras.reasoning_effort {
                    obj.insert("reasoning_effort".to_owned(), serde_json::json!(effort));
                }
                match &req.grammar {
                    GrammarConstraint::None => {}
                    GrammarConstraint::JsonObject => {
                        obj.insert(
                            "response_format".to_owned(),
                            serde_json::json!({ "type": "json_object" }),
                        );
                    }
                    GrammarConstraint::JsonSchema(s) => {
                        let schema = parse_validated_json_schema(s)?;
                        obj.insert(
                            "response_format".to_owned(),
                            serde_json::json!({
                                "type": "json_schema",
                                "json_schema": {
                                    "name": "srx_structured_output",
                                    "strict": true,
                                    "schema": schema,
                                },
                            }),
                        );
                    }
                    GrammarConstraint::Ebnf(_) => return Err(LlmError::GrammarRejected),
                }
            }
            let control_json =
                serde_json::to_string(&body).map_err(|e| LlmError::TransportFailed {
                    detail: e.to_string(),
                })?;
            let mut splices: Vec<(&str, &str)> = Vec::with_capacity(2);
            if let Some(m) = raw_messages {
                splices.push(("messages", m));
            }
            if let Some(t) = raw_tools {
                splices.push(("tools", t));
            }
            if splices.is_empty() {
                Ok(control_json)
            } else {
                splice_json_object_fields(&control_json, &splices)
            }
        }
        WireProtocol::OpenAiResponses => {
            let parsed_tools = parse_tools_value(raw_tools)?;
            validate_provider_model_id(&req.model_id)?;
            let raw_messages = parse_messages_value(&req.messages_json);
            let mut instructions: Vec<String> = Vec::new();
            let mut input: Vec<serde_json::Value> = Vec::new();
            if let serde_json::Value::Array(items) = raw_messages {
                for item in items {
                    let is_system = item
                        .get("role")
                        .and_then(serde_json::Value::as_str)
                        .is_some_and(|r| r == "system");
                    if is_system {
                        let text = extract_message_text(&item);
                        if !text.is_empty() {
                            instructions.push(text);
                        }
                    } else {
                        input.push(item);
                    }
                }
            }
            if !extras.attachments.is_empty()
                && let Some(last_obj) = find_last_user_obj_mut(&mut input)
            {
                let mut parts = content_to_parts_vec(last_obj.get("content"), "input_text");
                for att in &extras.attachments {
                    parts.push(serde_json::json!({
                        "type": "input_image",
                        "image_url": format!("data:{};base64,{}", att.media_type, att.base64_data),
                    }));
                }
                last_obj.insert("content".to_owned(), serde_json::Value::Array(parts));
            }
            let mut body = serde_json::Map::new();
            body.insert("model".to_owned(), serde_json::json!(req.model_id));
            if !instructions.is_empty() {
                body.insert(
                    "instructions".to_owned(),
                    serde_json::Value::String(instructions.join("\n\n")),
                );
            }
            body.insert("input".to_owned(), serde_json::Value::Array(input));
            body.insert(
                "max_output_tokens".to_owned(),
                serde_json::json!(req.max_output_tokens),
            );
            body.insert("stream".to_owned(), serde_json::json!(stream));
            body.insert("store".to_owned(), serde_json::json!(false));
            if use_cache && req.prefix_hash.0.0 != [0u8; 32] {
                body.insert(
                    "prompt_cache_key".to_owned(),
                    serde_json::Value::String(hex_32(&req.prefix_hash.0.0)),
                );
            }
            if let Some(tools) = parsed_tools {
                body.insert("tools".to_owned(), tools);
            }
            if let Some(effort) = &extras.reasoning_effort {
                body.insert(
                    "reasoning".to_owned(),
                    serde_json::json!({ "effort": effort }),
                );
            }
            match &req.grammar {
                GrammarConstraint::None => {}
                GrammarConstraint::JsonObject => {
                    body.insert(
                        "text".to_owned(),
                        serde_json::json!({ "format": { "type": "json_object" } }),
                    );
                }
                GrammarConstraint::JsonSchema(s) => {
                    let schema = parse_validated_json_schema(s)?;
                    body.insert(
                        "text".to_owned(),
                        serde_json::json!({
                            "format": {
                                "type": "json_schema",
                                "name": "srx_structured_output",
                                "strict": true,
                                "schema": schema,
                            }
                        }),
                    );
                }
                GrammarConstraint::Ebnf(_) => return Err(LlmError::GrammarRejected),
            }
            serde_json::to_string(&serde_json::Value::Object(body)).map_err(|e| {
                LlmError::TransportFailed {
                    detail: e.to_string(),
                }
            })
        }
        WireProtocol::AnthropicMessages => {
            let parsed_tools = parse_tools_value(raw_tools)?;
            validate_provider_model_id(&req.model_id)?;
            let raw_messages = parse_messages_value(&req.messages_json);
            let mut system_blocks: Vec<serde_json::Value> = Vec::new();
            let mut messages: Vec<serde_json::Value> = Vec::new();
            if let serde_json::Value::Array(items) = raw_messages {
                for item in items {
                    let is_system = item
                        .get("role")
                        .and_then(serde_json::Value::as_str)
                        .is_some_and(|r| r == "system");
                    if is_system {
                        if let Some(content) = item.get("content") {
                            match content {
                                serde_json::Value::String(s) => {
                                    system_blocks.push(serde_json::json!({
                                        "type": "text",
                                        "text": s,
                                    }));
                                }
                                serde_json::Value::Array(arr) => {
                                    system_blocks.extend(arr.iter().cloned());
                                }
                                _ => {}
                            }
                        }
                    } else {
                        messages.push(item);
                    }
                }
            }
            if !extras.attachments.is_empty()
                && let Some(last_obj) = find_last_user_obj_mut(&mut messages)
            {
                let mut blocks = content_to_parts_vec(last_obj.get("content"), "text");
                for att in &extras.attachments {
                    blocks.push(serde_json::json!({
                        "type": "image",
                        "source": {
                            "type": "base64",
                            "media_type": att.media_type,
                            "data": att.base64_data,
                        }
                    }));
                }
                last_obj.insert("content".to_owned(), serde_json::Value::Array(blocks));
            }
            let mut parsed_tools = parsed_tools;
            let mut breakpoints_used = 0usize;
            if use_cache
                && let Some(serde_json::Value::Array(ref mut tools_arr)) = parsed_tools
                && let Some(last_tool) = tools_arr
                    .last_mut()
                    .and_then(serde_json::Value::as_object_mut)
            {
                last_tool.insert(
                    "cache_control".to_owned(),
                    serde_json::json!({ "type": "ephemeral" }),
                );
                breakpoints_used += 1;
            }
            if use_cache
                && breakpoints_used < 4
                && let Some(last) = system_blocks
                    .last_mut()
                    .and_then(serde_json::Value::as_object_mut)
            {
                last.insert(
                    "cache_control".to_owned(),
                    serde_json::json!({ "type": "ephemeral" }),
                );
                breakpoints_used += 1;
            }
            if use_cache && breakpoints_used < 4 && messages.len() >= 2 {
                let target_idx = messages.len() - 2;
                if let Some(obj) = messages[target_idx].as_object_mut()
                    && let Some(content) = obj.remove("content")
                {
                    obj.insert("content".to_owned(), content_to_ephemeral_blocks(content));
                }
            }
            let mut body = serde_json::Map::new();
            body.insert("model".to_owned(), serde_json::json!(req.model_id));
            if !system_blocks.is_empty() {
                body.insert("system".to_owned(), serde_json::Value::Array(system_blocks));
            }
            body.insert("messages".to_owned(), serde_json::Value::Array(messages));
            body.insert(
                "max_tokens".to_owned(),
                serde_json::json!(req.max_output_tokens),
            );
            body.insert("stream".to_owned(), serde_json::json!(stream));
            if let Some(tools) = parsed_tools {
                body.insert("tools".to_owned(), tools);
            }
            if let Some(effort) = &extras.reasoning_effort {
                let budget = match effort.as_str() {
                    "high" => 8192u32,
                    "medium" => 4096,
                    _ => 1024,
                };
                body.insert(
                    "thinking".to_owned(),
                    serde_json::json!({ "type": "enabled", "budget_tokens": budget }),
                );
            }
            match &req.grammar {
                GrammarConstraint::None | GrammarConstraint::JsonObject => {}
                GrammarConstraint::JsonSchema(s) => {
                    let _ = parse_validated_json_schema(s)?;
                }
                GrammarConstraint::Ebnf(_) => return Err(LlmError::GrammarRejected),
            }
            serde_json::to_string(&serde_json::Value::Object(body)).map_err(|e| {
                LlmError::TransportFailed {
                    detail: e.to_string(),
                }
            })
        }
        WireProtocol::GoogleGemini => {
            let parsed_tools = parse_tools_value(raw_tools)?;
            validate_provider_model_id(&req.model_id)?;
            let mut system_parts = Vec::new();
            let mut contents = Vec::new();
            if let serde_json::Value::Array(items) = parse_messages_value(&req.messages_json) {
                for item in items {
                    let raw_role = item
                        .get("role")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("user");
                    let text = extract_message_text(&item);
                    if raw_role == "system" {
                        system_parts.push(serde_json::json!({ "text": text }));
                        continue;
                    }
                    let role = if raw_role == "assistant" {
                        "model"
                    } else {
                        "user"
                    };
                    let parts = vec![serde_json::json!({ "text": text })];
                    contents.push(serde_json::json!({ "role": role, "parts": parts }));
                }
            }
            if !extras.attachments.is_empty()
                && let Some(parts) = contents
                    .iter_mut()
                    .rev()
                    .find(|c| c.get("role").and_then(serde_json::Value::as_str) == Some("user"))
                    .and_then(|c| c.get_mut("parts"))
                    .and_then(serde_json::Value::as_array_mut)
            {
                for att in &extras.attachments {
                    parts.push(serde_json::json!({
                        "inlineData": {
                            "mimeType": att.media_type,
                            "data": att.base64_data,
                        }
                    }));
                }
            }
            let mut body = serde_json::Map::new();
            if !system_parts.is_empty() {
                body.insert(
                    "systemInstruction".to_owned(),
                    serde_json::json!({ "parts": system_parts }),
                );
            }
            body.insert("contents".to_owned(), serde_json::Value::Array(contents));
            let mut gen_cfg = serde_json::Map::new();
            gen_cfg.insert(
                "maxOutputTokens".to_owned(),
                serde_json::json!(req.max_output_tokens),
            );
            match &req.grammar {
                GrammarConstraint::None => {}
                GrammarConstraint::JsonObject => {
                    gen_cfg.insert(
                        "responseMimeType".to_owned(),
                        serde_json::json!("application/json"),
                    );
                }
                GrammarConstraint::JsonSchema(s) => {
                    let schema = parse_validated_json_schema(s)?;
                    gen_cfg.insert(
                        "responseMimeType".to_owned(),
                        serde_json::json!("application/json"),
                    );
                    gen_cfg.insert("responseSchema".to_owned(), schema);
                }
                GrammarConstraint::Ebnf(_) => return Err(LlmError::GrammarRejected),
            }
            body.insert(
                "generationConfig".to_owned(),
                serde_json::Value::Object(gen_cfg),
            );
            if let Some(tools) = parsed_tools {
                body.insert(
                    "tools".to_owned(),
                    serde_json::json!([{ "functionDeclarations": tools }]),
                );
            }
            serde_json::to_string(&serde_json::Value::Object(body)).map_err(|e| {
                LlmError::TransportFailed {
                    detail: e.to_string(),
                }
            })
        }
        WireProtocol::AwsBedrockConverse => {
            let parsed_tools = parse_tools_value(raw_tools)?;
            validate_provider_model_id(&req.model_id)?;
            let mut system_blocks = Vec::new();
            let mut messages = Vec::new();
            if let serde_json::Value::Array(items) = parse_messages_value(&req.messages_json) {
                for item in items {
                    let raw_role = item
                        .get("role")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("user");
                    let text = extract_message_text(&item);
                    if raw_role == "system" {
                        system_blocks.push(serde_json::json!({ "text": text }));
                        continue;
                    }
                    let role = if raw_role == "assistant" {
                        "assistant"
                    } else {
                        "user"
                    };
                    messages.push(serde_json::json!({
                        "role": role,
                        "content": [{ "text": text }],
                    }));
                }
            }
            if use_cache && messages.len() >= 2 {
                let prev_idx = messages.len() - 2;
                if let Some(content) = messages
                    .get_mut(prev_idx)
                    .and_then(serde_json::Value::as_object_mut)
                    .and_then(|obj| obj.get_mut("content"))
                    .and_then(serde_json::Value::as_array_mut)
                {
                    content.push(serde_json::json!({ "cachePoint": { "type": "default" } }));
                }
            }
            if !extras.attachments.is_empty()
                && let Some(last_obj) = find_last_user_obj_mut(&mut messages)
                && let Some(content) = last_obj
                    .get_mut("content")
                    .and_then(serde_json::Value::as_array_mut)
            {
                for att in &extras.attachments {
                    let block = match att.media_type.to_ascii_lowercase().as_str() {
                        "image/png" => serde_json::json!({
                            "image": { "format": "png", "source": { "bytes": att.base64_data } }
                        }),
                        "image/jpeg" | "image/jpg" => serde_json::json!({
                            "image": { "format": "jpeg", "source": { "bytes": att.base64_data } }
                        }),
                        "image/gif" => serde_json::json!({
                            "image": { "format": "gif", "source": { "bytes": att.base64_data } }
                        }),
                        "image/webp" => serde_json::json!({
                            "image": { "format": "webp", "source": { "bytes": att.base64_data } }
                        }),
                        "application/pdf" => serde_json::json!({
                            "document": {
                                "format": "pdf",
                                "name": "attachment",
                                "source": { "bytes": att.base64_data },
                            }
                        }),
                        other => {
                            return Err(LlmError::TransportFailed {
                                detail: format!(
                                    "unsupported Bedrock attachment media_type: {other}"
                                ),
                            });
                        }
                    };
                    content.push(block);
                }
            }
            let mut body = serde_json::Map::new();
            if !system_blocks.is_empty() {
                if use_cache {
                    system_blocks.push(serde_json::json!({ "cachePoint": { "type": "default" } }));
                }
                body.insert("system".to_owned(), serde_json::Value::Array(system_blocks));
            }
            body.insert("messages".to_owned(), serde_json::Value::Array(messages));
            body.insert(
                "inferenceConfig".to_owned(),
                serde_json::json!({ "maxTokens": req.max_output_tokens }),
            );
            if let Some(mut tools) = parsed_tools {
                if use_cache
                    && let Some(arr) = tools.as_array_mut()
                    && !arr.is_empty()
                {
                    arr.push(serde_json::json!({ "cachePoint": { "type": "default" } }));
                }
                body.insert(
                    "toolConfig".to_owned(),
                    serde_json::json!({ "tools": tools }),
                );
            }
            match &req.grammar {
                GrammarConstraint::None | GrammarConstraint::JsonObject => {}
                GrammarConstraint::JsonSchema(s) => {
                    let _ = parse_validated_json_schema(s)?;
                }
                GrammarConstraint::Ebnf(_) => return Err(LlmError::GrammarRejected),
            }
            serde_json::to_string(&serde_json::Value::Object(body)).map_err(|e| {
                LlmError::TransportFailed {
                    detail: e.to_string(),
                }
            })
        }
    }
}

fn find_last_user_obj_mut(
    items: &mut [serde_json::Value],
) -> Option<&mut serde_json::Map<String, serde_json::Value>> {
    let idx = items
        .iter()
        .rposition(|item| item.get("role").and_then(serde_json::Value::as_str) == Some("user"))
        .or_else(|| (!items.is_empty()).then_some(items.len() - 1))?;
    items[idx].as_object_mut()
}

fn content_to_parts_vec(
    content: Option<&serde_json::Value>,
    text_block_type: &str,
) -> Vec<serde_json::Value> {
    match content {
        Some(serde_json::Value::Array(arr)) => arr.clone(),
        Some(serde_json::Value::String(s)) => {
            vec![serde_json::json!({ "type": text_block_type, "text": s })]
        }
        _ => Vec::new(),
    }
}

fn extract_message_text(item: &serde_json::Value) -> String {
    match item.get("content") {
        Some(serde_json::Value::String(s)) => s.clone(),
        Some(serde_json::Value::Array(blocks)) => blocks
            .iter()
            .filter_map(|b| b.get("text").and_then(serde_json::Value::as_str))
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join("\n"),
        _ => String::new(),
    }
}

fn parse_messages_value(messages_json: &str) -> serde_json::Value {
    match serde_json::from_str::<serde_json::Value>(messages_json) {
        Ok(serde_json::Value::Array(arr)) => serde_json::Value::Array(arr),
        _ => serde_json::json!([{ "role": "user", "content": messages_json }]),
    }
}

fn validate_tools_raw(tools_json: Option<&str>) -> Result<Option<&str>, LlmError> {
    let Some(trimmed) = tools_json
        .map(|s| s.trim_matches(|c: char| matches!(c, ' ' | '\t' | '\r' | '\n')))
        .filter(|s| !s.is_empty())
    else {
        return Ok(None);
    };
    serde_json::from_str::<serde::de::IgnoredAny>(trimmed).map_err(|e| {
        LlmError::TransportFailed {
            detail: format!("invalid tools_json: {e}"),
        }
    })?;
    Ok(Some(trimmed))
}

fn parse_tools_value(raw_tools: Option<&str>) -> Result<Option<serde_json::Value>, LlmError> {
    raw_tools
        .map(|s| {
            serde_json::from_str::<serde_json::Value>(s).map_err(|e| LlmError::TransportFailed {
                detail: format!("invalid tools_json: {e}"),
            })
        })
        .transpose()
}

fn validated_raw_json_array(raw: &str) -> Option<&str> {
    let trimmed = raw.trim_matches(|c: char| matches!(c, ' ' | '\t' | '\r' | '\n'));
    if !trimmed.starts_with('[') {
        return None;
    }
    serde_json::from_str::<serde::de::IgnoredAny>(trimmed)
        .ok()
        .map(|_| trimmed)
}

fn validate_provider_model_id(model_id: &str) -> Result<(), LlmError> {
    if model_id.trim().is_empty()
        || model_id.len() > 256
        || model_id
            .chars()
            .any(|c| c.is_control() || crate::http::is_bidi_override(c))
    {
        return Err(LlmError::TransportFailed {
            detail: "invalid provider model_id".to_owned(),
        });
    }
    Ok(())
}

/// Parses one decoded SSE event into text delta, usage, and completion state.
pub fn parse_sse_event(
    protocol: WireProtocol,
    event_name: Option<&str>,
    data: &str,
) -> Result<ParsedSseDelta, LlmError> {
    if data.len() > MAX_SSE_EVENT_BYTES || event_name.is_some_and(|e| e.len() > MAX_SSE_EVENT_BYTES)
    {
        return Err(LlmError::TransportFailed {
            detail: "SSE event exceeded maximum size".to_owned(),
        });
    }
    let trimmed = data.trim();
    if trimmed.is_empty() {
        return Ok(ParsedSseDelta::default());
    }
    if trimmed == "[DONE]" {
        return Ok(ParsedSseDelta {
            done: true,
            ..ParsedSseDelta::default()
        });
    }
    let val: serde_json::Value =
        serde_json::from_str(trimmed).map_err(|e| LlmError::TransportFailed {
            detail: format!("invalid SSE JSON payload: {e}"),
        })?;

    match protocol {
        WireProtocol::SrxLoopback => {
            let text_delta = val
                .get("text_delta")
                .or_else(|| val.get("text"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let done = val
                .get("done")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            Ok(ParsedSseDelta {
                text_delta,
                reasoning_delta: String::new(),
                thinking_signature: None,
                tool_call_delta: None,
                usage: None,
                done,
            })
        }
        WireProtocol::OpenAiChat => {
            if let Some(err_obj) = val.get("error").filter(|v| !v.is_null()) {
                let code = sanitize_stream_error_code(
                    err_obj
                        .get("type")
                        .or_else(|| err_obj.get("code"))
                        .and_then(serde_json::Value::as_str),
                );
                return Err(LlmError::TransportFailed {
                    detail: format!("OpenAI stream error: {code}"),
                });
            }
            let mut delta = ParsedSseDelta::default();
            if let Some(choice) = val
                .get("choices")
                .and_then(serde_json::Value::as_array)
                .and_then(|arr| arr.first())
            {
                if let Some(d) = choice.get("delta") {
                    if let Some(content) = d.get("content").and_then(serde_json::Value::as_str) {
                        delta.text_delta.push_str(content);
                    }
                    if let Some(reasoning) = d
                        .get("reasoning_content")
                        .and_then(serde_json::Value::as_str)
                    {
                        delta.reasoning_delta.push_str(reasoning);
                    }
                    if let Some(tc) = d.get("tool_calls")
                        && !tc.is_null()
                        && let Ok(serialized) = serde_json::to_string(tc)
                    {
                        delta.tool_call_delta = Some(serialized);
                    }
                }
                if choice.get("finish_reason").is_some_and(|v| !v.is_null()) {
                    delta.done = true;
                }
            }
            if let Some(u) = val.get("usage").filter(|v| !v.is_null()) {
                let cached_input_tokens = extract_openai_cached_tokens(u, &val);
                let input_tokens = json_u32(u, "prompt_tokens");
                let output_tokens = json_u32(u, "completion_tokens");
                delta.usage = Some(LlmUsage {
                    input_tokens,
                    cached_input_tokens,
                    cache_creation_input_tokens: 0,
                    output_tokens,
                    cache_miss_reason: None,
                    estimated_usd_micros: 0,
                });
            } else if let Some(t) = val.get("timings").filter(|v| !v.is_null()) {
                let cache_n = json_u32(t, "cache_n");
                let prompt_n = json_u32(t, "prompt_n");
                let predicted_n = json_u32(t, "predicted_n");
                delta.usage = Some(LlmUsage {
                    input_tokens: cache_n.saturating_add(prompt_n),
                    cached_input_tokens: cache_n,
                    cache_creation_input_tokens: 0,
                    output_tokens: predicted_n,
                    cache_miss_reason: None,
                    estimated_usd_micros: 0,
                });
            }
            Ok(delta)
        }
        WireProtocol::OpenAiResponses => {
            let mut delta = ParsedSseDelta::default();
            let ev_type = event_name
                .or_else(|| val.get("type").and_then(serde_json::Value::as_str))
                .unwrap_or_default();
            match ev_type {
                "response.output_text.delta" => {
                    if let Some(t) = val.get("delta").and_then(serde_json::Value::as_str) {
                        delta.text_delta.push_str(t);
                    }
                }
                "response.reasoning_summary_text.delta" => {
                    if let Some(t) = val.get("delta").and_then(serde_json::Value::as_str) {
                        delta.reasoning_delta.push_str(t);
                    }
                }
                "response.output_item.added" | "response.output_item.done" => {
                    if let Some(item) = val.get("item")
                        && item.get("type").and_then(serde_json::Value::as_str)
                            == Some("function_call")
                        && let Ok(serialized) = serde_json::to_string(item)
                    {
                        delta.tool_call_delta = Some(serialized);
                    }
                }
                "response.function_call_arguments.delta" => {
                    if let Some(t) = val.get("delta").and_then(serde_json::Value::as_str) {
                        delta.tool_call_delta = Some(t.to_owned());
                    }
                }
                "response.completed" | "response.incomplete" => {
                    delta.done = true;
                    if let Some(u) = val
                        .get("response")
                        .and_then(|r| r.get("usage"))
                        .filter(|v| !v.is_null())
                    {
                        delta.usage = Some(parse_responses_usage(u));
                    }
                }
                "response.failed" => {
                    return Err(LlmError::TransportFailed {
                        detail: "OpenAI Responses stream failed".to_owned(),
                    });
                }
                _ => {}
            }
            Ok(delta)
        }
        WireProtocol::AnthropicMessages => {
            let mut delta = ParsedSseDelta::default();
            let ev_type = event_name
                .or_else(|| val.get("type").and_then(serde_json::Value::as_str))
                .unwrap_or_default();
            match ev_type {
                "content_block_start" => {
                    if let Some(cb) = val.get("content_block")
                        && cb.get("type").and_then(serde_json::Value::as_str) == Some("tool_use")
                        && let Ok(serialized) = serde_json::to_string(cb)
                    {
                        delta.tool_call_delta = Some(serialized);
                    }
                }
                "content_block_delta" => {
                    if let Some(d) = val.get("delta") {
                        if let Some(text) = d.get("text").and_then(serde_json::Value::as_str) {
                            delta.text_delta.push_str(text);
                        }
                        if let Some(thinking) =
                            d.get("thinking").and_then(serde_json::Value::as_str)
                        {
                            delta.reasoning_delta.push_str(thinking);
                        }
                        if let Some(sig) = d.get("signature").and_then(serde_json::Value::as_str) {
                            delta.thinking_signature = Some(sig.to_owned());
                        }
                        if let Some(partial) =
                            d.get("partial_json").and_then(serde_json::Value::as_str)
                        {
                            delta.tool_call_delta = Some(partial.to_owned());
                        }
                    }
                }
                "message_start" => {
                    if let Some(u) = val.get("message").and_then(|m| m.get("usage")) {
                        delta.usage = Some(LlmUsage {
                            input_tokens: json_u32(u, "input_tokens"),
                            cached_input_tokens: json_u32(u, "cache_read_input_tokens"),
                            cache_creation_input_tokens: json_u32(u, "cache_creation_input_tokens"),
                            output_tokens: json_u32(u, "output_tokens"),
                            cache_miss_reason: None,
                            estimated_usd_micros: 0,
                        });
                    }
                }
                "message_delta" => {
                    if let Some(u) = val.get("usage") {
                        delta.usage = Some(LlmUsage {
                            input_tokens: json_u32(u, "input_tokens"),
                            cached_input_tokens: json_u32(u, "cache_read_input_tokens"),
                            cache_creation_input_tokens: json_u32(u, "cache_creation_input_tokens"),
                            output_tokens: json_u32(u, "output_tokens"),
                            cache_miss_reason: None,
                            estimated_usd_micros: 0,
                        });
                    }
                }
                "message_stop" => {
                    delta.done = true;
                }
                "error" => {
                    let err_type = sanitize_stream_error_code(
                        val.get("error")
                            .and_then(|e| e.get("type"))
                            .and_then(serde_json::Value::as_str),
                    );
                    return Err(LlmError::TransportFailed {
                        detail: format!("Anthropic stream error: {err_type}"),
                    });
                }
                _ => {}
            }
            Ok(delta)
        }
        WireProtocol::GoogleGemini => {
            if let Some(err_obj) = val.get("error").filter(|v| !v.is_null()) {
                let code = sanitize_stream_error_code(
                    err_obj.get("status").and_then(serde_json::Value::as_str),
                );
                return Err(LlmError::TransportFailed {
                    detail: format!("Gemini stream error: {code}"),
                });
            }
            let mut delta = ParsedSseDelta::default();
            if let Some(parts) = val
                .get("candidates")
                .and_then(serde_json::Value::as_array)
                .and_then(|a| a.first())
                .and_then(|c| c.get("content"))
                .and_then(|c| c.get("parts"))
                .and_then(serde_json::Value::as_array)
            {
                for part in parts {
                    let is_thought = part
                        .get("thought")
                        .and_then(serde_json::Value::as_bool)
                        .unwrap_or(false);
                    if let Some(t) = part.get("text").and_then(serde_json::Value::as_str) {
                        if is_thought {
                            delta.reasoning_delta.push_str(t);
                        } else {
                            delta.text_delta.push_str(t);
                        }
                    }
                    if let Some(fc) = part.get("functionCall")
                        && let Ok(s) = serde_json::to_string(fc)
                    {
                        delta.tool_call_delta = Some(s);
                    }
                }
            }
            if let Some(u) = val.get("usageMetadata") {
                delta.usage = Some(LlmUsage {
                    input_tokens: json_u32(u, "promptTokenCount"),
                    cached_input_tokens: json_u32(u, "cachedContentTokenCount"),
                    cache_creation_input_tokens: 0,
                    output_tokens: json_u32(u, "candidatesTokenCount")
                        .saturating_add(json_u32(u, "thoughtsTokenCount")),
                    cache_miss_reason: None,
                    estimated_usd_micros: 0,
                });
            }
            if val
                .pointer("/candidates/0/finishReason")
                .is_some_and(|v| !v.is_null())
            {
                delta.done = true;
            }
            Ok(delta)
        }
        WireProtocol::AwsBedrockConverse => {
            for exc_key in [
                "internalServerException",
                "modelStreamErrorException",
                "throttlingException",
                "validationException",
                "serviceUnavailableException",
            ] {
                if val.get(exc_key).is_some_and(|v| !v.is_null()) {
                    return Err(LlmError::TransportFailed {
                        detail: format!("Bedrock stream error: {exc_key}"),
                    });
                }
            }
            let mut delta = ParsedSseDelta::default();
            if let Some(d) = val.get("contentBlockDelta").and_then(|b| b.get("delta")) {
                if let Some(t) = d.get("text").and_then(serde_json::Value::as_str) {
                    delta.text_delta.push_str(t);
                }
                if let Some(tu) = d.get("toolUse")
                    && let Ok(s) = serde_json::to_string(tu)
                {
                    delta.tool_call_delta = Some(s);
                }
            }
            if let Some(u) = val
                .get("metadata")
                .and_then(|m| m.get("usage"))
                .or_else(|| val.get("usage"))
                .filter(|v| !v.is_null())
            {
                delta.usage = Some(LlmUsage {
                    input_tokens: json_u32(u, "inputTokens"),
                    cached_input_tokens: json_u32(u, "cacheReadInputTokens"),
                    cache_creation_input_tokens: json_u32(u, "cacheWriteInputTokens"),
                    output_tokens: json_u32(u, "outputTokens"),
                    cache_miss_reason: None,
                    estimated_usd_micros: 0,
                });
            }
            if val.get("messageStop").is_some() {
                delta.done = true;
            }
            Ok(delta)
        }
    }
}

fn parse_responses_usage(u: &serde_json::Value) -> LlmUsage {
    LlmUsage {
        input_tokens: json_u32(u, "input_tokens"),
        cached_input_tokens: u
            .get("input_tokens_details")
            .map(|d| json_u32(d, "cached_tokens"))
            .unwrap_or(0),
        cache_creation_input_tokens: 0,
        output_tokens: json_u32(u, "output_tokens"),
        cache_miss_reason: None,
        estimated_usd_micros: 0,
    }
}

/// Parses a non-streaming JSON HTTP response for the given [`WireProtocol`].
pub fn parse_non_stream_response(
    protocol: WireProtocol,
    raw: &str,
) -> Result<(String, Option<LlmUsage>), LlmError> {
    if (raw.len() as u64) > crate::MAX_HTTP_RESPONSE_BYTES {
        return Err(LlmError::TransportFailed {
            detail: "provider JSON response exceeded 16 MiB cap".to_owned(),
        });
    }
    if protocol == WireProtocol::SrxLoopback {
        return Ok((raw.to_owned(), None));
    }
    let val: serde_json::Value =
        serde_json::from_str(raw).map_err(|e| LlmError::TransportFailed {
            detail: format!("invalid provider JSON response: {e}"),
        })?;
    match protocol {
        WireProtocol::SrxLoopback => Ok((raw.to_owned(), None)),
        WireProtocol::OpenAiChat => {
            let msg = val
                .get("choices")
                .and_then(serde_json::Value::as_array)
                .and_then(|a| a.first())
                .and_then(|c| c.get("message"));
            let mut text = msg
                .and_then(|m| m.get("content"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default()
                .to_owned();
            if text.is_empty()
                && let Some(tc) = msg
                    .and_then(|m| m.get("tool_calls"))
                    .filter(|v| !v.is_null())
            {
                text = serde_json::to_string(&serde_json::json!({ "tool_calls": tc }))
                    .unwrap_or_default();
            }
            let usage = if let Some(u) = val.get("usage").filter(|v| !v.is_null()) {
                Some(LlmUsage {
                    input_tokens: json_u32(u, "prompt_tokens"),
                    cached_input_tokens: extract_openai_cached_tokens(u, &val),
                    output_tokens: json_u32(u, "completion_tokens"),
                    cache_creation_input_tokens: 0,
                    cache_miss_reason: None,
                    estimated_usd_micros: 0,
                })
            } else {
                val.get("timings").filter(|v| !v.is_null()).map(|t| {
                    let cache_n = json_u32(t, "cache_n");
                    let prompt_n = json_u32(t, "prompt_n");
                    let predicted_n = json_u32(t, "predicted_n");
                    LlmUsage {
                        input_tokens: cache_n.saturating_add(prompt_n),
                        cached_input_tokens: cache_n,
                        cache_creation_input_tokens: 0,
                        output_tokens: predicted_n,
                        cache_miss_reason: None,
                        estimated_usd_micros: 0,
                    }
                })
            };
            Ok((text, usage))
        }
        WireProtocol::AnthropicMessages => {
            let mut text = String::new();
            if let Some(blocks) = val.get("content").and_then(serde_json::Value::as_array) {
                for block in blocks {
                    if let Some(t) = block.get("text").and_then(serde_json::Value::as_str) {
                        text.push_str(t);
                    } else if block.get("type").and_then(serde_json::Value::as_str)
                        == Some("tool_use")
                        && let Ok(s) = serde_json::to_string(block)
                    {
                        text.push_str(&s);
                    }
                }
            }
            let usage = val.get("usage").filter(|v| !v.is_null()).map(|u| LlmUsage {
                input_tokens: json_u32(u, "input_tokens"),
                cached_input_tokens: json_u32(u, "cache_read_input_tokens"),
                cache_creation_input_tokens: json_u32(u, "cache_creation_input_tokens"),
                output_tokens: json_u32(u, "output_tokens"),
                cache_miss_reason: None,
                estimated_usd_micros: 0,
            });
            Ok((text, usage))
        }
        WireProtocol::OpenAiResponses => {
            let mut text = val
                .get("output_text")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default()
                .to_owned();
            if text.is_empty()
                && let Some(items) = val.get("output").and_then(serde_json::Value::as_array)
            {
                for item in items {
                    if let Some(contents) =
                        item.get("content").and_then(serde_json::Value::as_array)
                    {
                        for part in contents {
                            let kind = part
                                .get("type")
                                .and_then(serde_json::Value::as_str)
                                .unwrap_or_default();
                            if (kind == "output_text" || kind == "text")
                                && let Some(t) =
                                    part.get("text").and_then(serde_json::Value::as_str)
                            {
                                text.push_str(t);
                            }
                        }
                    }
                }
            }
            let usage = val
                .get("usage")
                .filter(|v| !v.is_null())
                .map(parse_responses_usage);
            Ok((text, usage))
        }
        WireProtocol::GoogleGemini => {
            let mut text = String::new();
            if let Some(parts) = val
                .get("candidates")
                .and_then(serde_json::Value::as_array)
                .and_then(|a| a.first())
                .and_then(|c| c.get("content"))
                .and_then(|c| c.get("parts"))
                .and_then(serde_json::Value::as_array)
            {
                for part in parts {
                    if !part
                        .get("thought")
                        .and_then(serde_json::Value::as_bool)
                        .unwrap_or(false)
                        && let Some(t) = part.get("text").and_then(serde_json::Value::as_str)
                    {
                        text.push_str(t);
                    }
                    if let Some(fc) = part.get("functionCall")
                        && let Ok(s) = serde_json::to_string(fc)
                    {
                        text.push_str(&s);
                    }
                }
            }
            let usage = val.get("usageMetadata").map(|u| LlmUsage {
                input_tokens: json_u32(u, "promptTokenCount"),
                cached_input_tokens: json_u32(u, "cachedContentTokenCount"),
                cache_creation_input_tokens: 0,
                output_tokens: json_u32(u, "candidatesTokenCount")
                    .saturating_add(json_u32(u, "thoughtsTokenCount")),
                cache_miss_reason: None,
                estimated_usd_micros: 0,
            });
            Ok((text, usage))
        }
        WireProtocol::AwsBedrockConverse => {
            let mut text = String::new();
            if let Some(blocks) = val
                .get("output")
                .and_then(|o| o.get("message"))
                .and_then(|m| m.get("content"))
                .and_then(serde_json::Value::as_array)
            {
                for block in blocks {
                    if let Some(t) = block.get("text").and_then(serde_json::Value::as_str) {
                        text.push_str(t);
                    } else if let Some(tu) = block.get("toolUse")
                        && let Ok(s) = serde_json::to_string(tu)
                    {
                        text.push_str(&s);
                    }
                }
            }
            let usage = val
                .get("usage")
                .or_else(|| val.get("metadata").and_then(|m| m.get("usage")))
                .filter(|v| !v.is_null())
                .map(|u| LlmUsage {
                    input_tokens: json_u32(u, "inputTokens"),
                    cached_input_tokens: json_u32(u, "cacheReadInputTokens"),
                    cache_creation_input_tokens: json_u32(u, "cacheWriteInputTokens"),
                    output_tokens: json_u32(u, "outputTokens"),
                    cache_miss_reason: None,
                    estimated_usd_micros: 0,
                });
            Ok((text, usage))
        }
    }
}

fn extract_openai_cached_tokens(u: &serde_json::Value, root: &serde_json::Value) -> u32 {
    u.get("prompt_tokens_details")
        .map(|d| json_u32(d, "cached_tokens"))
        .filter(|&v| v > 0)
        .or_else(|| Some(json_u32(u, "prompt_cache_hit_tokens")).filter(|&v| v > 0))
        .or_else(|| {
            root.get("timings")
                .map(|t| json_u32(t, "cache_n"))
                .filter(|&v| v > 0)
        })
        .unwrap_or(0)
}

fn parse_validated_json_schema(raw: &str) -> Result<serde_json::Value, LlmError> {
    let val: serde_json::Value =
        serde_json::from_str(raw).map_err(|_| LlmError::GrammarRejected)?;
    if !val.is_object() {
        return Err(LlmError::GrammarRejected);
    }
    Ok(val)
}

fn sanitize_stream_error_code(raw: Option<&str>) -> &str {
    raw.filter(|s| {
        !s.is_empty()
            && s.len() <= 64
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    })
    .unwrap_or("unknown")
}

fn json_u32(val: &serde_json::Value, key: &str) -> u32 {
    val.get(key)
        .and_then(serde_json::Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())
        .unwrap_or(0)
}

fn is_json_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n')
}

fn skip_json_ws(bytes: &[u8], mut pos: usize) -> usize {
    while let Some(&b) = bytes.get(pos) {
        if !is_json_ws(b) {
            break;
        }
        pos += 1;
    }
    pos
}

fn scan_json_string_end(bytes: &[u8], start: usize) -> Result<usize, LlmError> {
    if bytes.get(start) != Some(&b'"') {
        return Err(LlmError::TransportFailed {
            detail: "expected JSON string opening quote".to_owned(),
        });
    }
    let mut pos = start + 1;
    let mut escaped = false;
    while let Some(&b) = bytes.get(pos) {
        pos += 1;
        if escaped {
            escaped = false;
            continue;
        }
        if b == b'\\' {
            escaped = true;
        } else if b == b'"' {
            return Ok(pos);
        }
    }
    Err(LlmError::TransportFailed {
        detail: "unterminated JSON string".to_owned(),
    })
}

fn scan_json_value_end(bytes: &[u8], start: usize) -> Result<usize, LlmError> {
    match bytes.get(start).copied() {
        Some(b'"') => scan_json_string_end(bytes, start),
        Some(b'{') | Some(b'[') => {
            let mut pos = start;
            let mut depth = 0usize;
            while let Some(&b) = bytes.get(pos) {
                match b {
                    b'"' => {
                        pos = scan_json_string_end(bytes, pos)?;
                        continue;
                    }
                    b'{' | b'[' => {
                        depth = depth
                            .checked_add(1)
                            .ok_or_else(|| LlmError::TransportFailed {
                                detail: "JSON nesting depth overflow".to_owned(),
                            })?;
                    }
                    b'}' | b']' => {
                        depth = depth
                            .checked_sub(1)
                            .ok_or_else(|| LlmError::TransportFailed {
                                detail: "unbalanced JSON closing delimiter".to_owned(),
                            })?;
                        if depth == 0 {
                            return Ok(pos + 1);
                        }
                    }
                    _ => {}
                }
                pos += 1;
            }
            Err(LlmError::TransportFailed {
                detail: "unterminated JSON composite value".to_owned(),
            })
        }
        Some(_) => {
            let mut pos = start;
            while let Some(&b) = bytes.get(pos) {
                if is_json_ws(b) || matches!(b, b',' | b'}' | b']') {
                    break;
                }
                pos += 1;
            }
            Ok(pos)
        }
        None => Err(LlmError::TransportFailed {
            detail: "unexpected end of JSON value".to_owned(),
        }),
    }
}

/// Surgically replaces or inserts top-level JSON object fields without DOM allocation.
///
/// Untouched sibling fields (such as `messages` and `tools`) remain byte-for-byte identical,
/// preserving whitespace, key order, float formatting, and Unicode escapes for KV prefix caches.
pub fn splice_json_object_fields(
    raw: &str,
    overrides: &[(&str, &str)],
) -> Result<String, LlmError> {
    serde_json::from_str::<serde::de::IgnoredAny>(raw).map_err(|e| LlmError::TransportFailed {
        detail: format!("invalid passthrough JSON: {e}"),
    })?;

    let mut validated: Vec<(&str, &str)> = Vec::with_capacity(overrides.len());
    for &(key, raw_val) in overrides {
        if key.is_empty() || key.len() > 128 || key.chars().any(srx_proto::is_invisible_or_control)
        {
            return Err(LlmError::TransportFailed {
                detail: "invalid override key for passthrough splice".to_owned(),
            });
        }
        if validated.iter().any(|&(k, _)| k == key) {
            return Err(LlmError::TransportFailed {
                detail: format!("duplicate override key `{key}`"),
            });
        }
        let trimmed = raw_val.trim_matches(|c: char| matches!(c, ' ' | '\t' | '\r' | '\n'));
        serde_json::from_str::<serde::de::IgnoredAny>(trimmed).map_err(|e| {
            LlmError::TransportFailed {
                detail: format!("invalid JSON value for override `{key}`: {e}"),
            }
        })?;
        validated.push((key, trimmed));
    }

    let bytes = raw.as_bytes();
    let open_idx = skip_json_ws(bytes, 0);
    if bytes.get(open_idx) != Some(&b'{') {
        return Err(LlmError::TransportFailed {
            detail: "passthrough JSON root must be an object".to_owned(),
        });
    }

    let mut pos = skip_json_ws(bytes, open_idx + 1);
    let mut seen = vec![false; validated.len()];
    let mut replacements: Vec<(usize, usize, &str)> = Vec::new();
    let mut has_fields = false;
    let close_brace_idx: usize;

    loop {
        if bytes.get(pos) == Some(&b'}') {
            close_brace_idx = pos;
            break;
        }
        let key_end = scan_json_string_end(bytes, pos)?;
        let key_slice = raw
            .get(pos..key_end)
            .ok_or_else(|| LlmError::TransportFailed {
                detail: "invalid UTF-8 boundary in JSON key".to_owned(),
            })?;
        let key_decoded: String =
            serde_json::from_str(key_slice).map_err(|e| LlmError::TransportFailed {
                detail: format!("invalid JSON object key: {e}"),
            })?;

        pos = skip_json_ws(bytes, key_end);
        if bytes.get(pos) != Some(&b':') {
            return Err(LlmError::TransportFailed {
                detail: "expected `:` after JSON object key".to_owned(),
            });
        }
        pos = skip_json_ws(bytes, pos + 1);
        let val_start = pos;
        let val_end = scan_json_value_end(bytes, val_start)?;

        if let Some((ov_idx, &(_, trimmed_val))) = validated
            .iter()
            .enumerate()
            .find(|&(_, &(k, _))| k == key_decoded.as_str())
        {
            if let Some(flag) = seen.get_mut(ov_idx) {
                if *flag {
                    return Err(LlmError::TransportFailed {
                        detail: "duplicate top-level JSON key for override".to_owned(),
                    });
                }
                *flag = true;
            }
            replacements.push((val_start, val_end, trimmed_val));
        }

        has_fields = true;
        pos = skip_json_ws(bytes, val_end);
        match bytes.get(pos).copied() {
            Some(b',') => {
                pos = skip_json_ws(bytes, pos + 1);
            }
            Some(b'}') => {
                close_brace_idx = pos;
                break;
            }
            _ => {
                return Err(LlmError::TransportFailed {
                    detail: "expected `,` or `}` after JSON object value".to_owned(),
                });
            }
        }
    }

    let mut out = String::with_capacity(raw.len().saturating_add(64));
    let mut cursor = 0usize;
    for (val_start, val_end, new_val) in replacements {
        let prefix = raw
            .get(cursor..val_start)
            .ok_or_else(|| LlmError::TransportFailed {
                detail: "invalid UTF-8 boundary in JSON splice prefix".to_owned(),
            })?;
        out.push_str(prefix);
        out.push_str(new_val);
        cursor = val_end;
    }

    let middle = raw
        .get(cursor..close_brace_idx)
        .ok_or_else(|| LlmError::TransportFailed {
            detail: "invalid UTF-8 boundary before JSON closing brace".to_owned(),
        })?;
    out.push_str(middle);

    for (idx, &(key, trimmed_val)) in validated.iter().enumerate() {
        if seen.get(idx).copied().unwrap_or(false) {
            continue;
        }
        if has_fields {
            out.push(',');
        }
        let encoded_key = serde_json::to_string(key).map_err(|e| LlmError::TransportFailed {
            detail: format!("failed to encode JSON key `{key}`: {e}"),
        })?;
        out.push_str(&encoded_key);
        out.push(':');
        out.push_str(trimmed_val);
        has_fields = true;
    }

    let tail = raw
        .get(close_brace_idx..)
        .ok_or_else(|| LlmError::TransportFailed {
            detail: "invalid UTF-8 boundary at JSON closing brace".to_owned(),
        })?;
    out.push_str(tail);
    Ok(out)
}

/// Applies targeted control-field overrides to a raw OpenAI chat-completions JSON payload.
///
/// Untouched fields such as `messages` and `tools` are preserved byte-for-byte.
pub fn splice_openai_chat_passthrough(
    raw: &str,
    model: Option<&str>,
    stream: Option<bool>,
    id_slot: Option<u8>,
    cache_prompt: Option<bool>,
) -> Result<String, LlmError> {
    let mut owned: Vec<(&str, String)> = Vec::with_capacity(4);
    if let Some(m) = model {
        if m.is_empty()
            || m.len() > 256
            || m.chars()
                .any(|c| srx_proto::is_invisible_or_control(c) || c.is_whitespace())
        {
            return Err(LlmError::TransportFailed {
                detail: "invalid model identifier for passthrough splice".to_owned(),
            });
        }
        let encoded = serde_json::to_string(m).map_err(|e| LlmError::TransportFailed {
            detail: format!("failed to encode model identifier: {e}"),
        })?;
        owned.push(("model", encoded));
    }
    if let Some(s) = stream {
        owned.push(("stream", if s { "true" } else { "false" }.to_owned()));
    }
    if let Some(slot) = id_slot {
        owned.push(("id_slot", slot.to_string()));
    }
    if let Some(cp) = cache_prompt {
        owned.push(("cache_prompt", if cp { "true" } else { "false" }.to_owned()));
    }
    let refs: Vec<(&str, &str)> = owned.iter().map(|(k, v)| (*k, v.as_str())).collect();
    splice_json_object_fields(raw, &refs)
}

#[cfg(test)]
mod adr0035_tests {
    use super::*;

    #[test]
    fn openai_responses_request_defaults_store_false() {
        let req = LlmRequest {
            session: srx_proto::SessionId([1u8; 16]),
            idempotency_key: srx_proto::IdempotencyKey([2u8; 16]),
            prefix_hash: srx_proto::BlobDigest(srx_proto::ContentDigest([0u8; 32])),
            model_id: "gpt-5".to_owned(),
            intent: srx_proto::ModelIntent::Standard,
            cache_retention: srx_proto::CacheRetention::None,
            grammar: GrammarConstraint::None,
            max_output_tokens: 128,
            messages_json: r#"[{"role":"user","content":"hi"}]"#.to_owned(),
            declassification_receipt_b64: None,
            upstream_host: None,
            upstream_scheme: None,
            upstream_path: None,
            wire_protocol: Some(WireProtocol::OpenAiResponses),
            trace_ctx: None,
        };
        let raw = build_provider_request_body(WireProtocol::OpenAiResponses, &req, true)
            .unwrap_or_else(|e| panic!("build failed: {e}"));
        let parsed: serde_json::Value =
            serde_json::from_str(&raw).unwrap_or_else(|e| panic!("json parse failed: {e}"));
        assert_eq!(parsed.get("store").and_then(|v| v.as_bool()), Some(false));
    }

    #[test]
    fn parses_anthropic_thinking_signature_and_responses_output_item_events()
    -> Result<(), Box<dyn std::error::Error>> {
        let thinking = parse_sse_event(
            WireProtocol::AnthropicMessages,
            Some("content_block_delta"),
            r#"{"type":"content_block_delta","delta":{"type":"thinking_delta","thinking":"plan step"}}"#,
        )?;
        assert_eq!(thinking.reasoning_delta, "plan step");
        assert!(thinking.thinking_signature.is_none());

        let sig = parse_sse_event(
            WireProtocol::AnthropicMessages,
            Some("content_block_delta"),
            r#"{"type":"content_block_delta","delta":{"type":"signature_delta","signature":"sig-abc-123"}}"#,
        )?;
        assert_eq!(sig.thinking_signature.as_deref(), Some("sig-abc-123"));

        let added = parse_sse_event(
            WireProtocol::OpenAiResponses,
            Some("response.output_item.added"),
            r#"{"type":"response.output_item.added","item":{"type":"function_call","call_id":"call_1","name":"search","arguments":""}}"#,
        )?;
        let item_json = added.tool_call_delta.ok_or("missing tool_call_delta")?;
        let item: serde_json::Value = serde_json::from_str(&item_json)?;
        assert_eq!(item["call_id"], "call_1");
        assert_eq!(item["name"], "search");

        let args = parse_sse_event(
            WireProtocol::OpenAiResponses,
            Some("response.function_call_arguments.delta"),
            r#"{"type":"response.function_call_arguments.delta","delta":"{\"q\":\"rust\"}"}"#,
        )?;
        assert_eq!(args.tool_call_delta.as_deref(), Some(r#"{"q":"rust"}"#));

        let oai_tc = parse_sse_event(
            WireProtocol::OpenAiChat,
            None,
            r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"call_1","function":{"name":"read_file","arguments":"{\"path\":"}}]}}]}"#,
        )?;
        assert!(oai_tc.text_delta.is_empty());
        assert!(oai_tc.tool_call_delta.is_some());
        Ok(())
    }

    #[test]
    fn splice_openai_chat_passthrough_preserves_prefix_bytes()
    -> Result<(), Box<dyn std::error::Error>> {
        let messages_raw = r#"[ { "role": "system", "content": "caf\u00e9 {not:a,brace}" }, { "role": "user", "content": "hi" } ]"#;
        let tools_raw = r#"[ { "name": "calc", "temp": 0.00 } ]"#;
        let raw = format!(
            r#"  {{"model":"old-model","messages":{messages_raw},"tools":{tools_raw},"temperature":0.00}}  "#
        );

        let spliced = splice_openai_chat_passthrough(
            &raw,
            Some("qwen3-coder"),
            Some(true),
            Some(1),
            Some(false),
        )?;
        assert!(spliced.contains(messages_raw));
        assert!(spliced.contains(tools_raw));
        assert!(spliced.contains(r#""temperature":0.00"#));
        assert!(spliced.starts_with("  {"));
        assert!(spliced.ends_with("}  "));

        let parsed: serde_json::Value = serde_json::from_str(&spliced)?;
        assert_eq!(parsed["model"], "qwen3-coder");
        assert_eq!(parsed["stream"], true);
        assert_eq!(parsed["id_slot"], 1);
        assert_eq!(parsed["cache_prompt"], false);
        Ok(())
    }

    #[test]
    fn splice_json_object_fields_handles_empty_root_and_escaped_keys()
    -> Result<(), Box<dyn std::error::Error>> {
        let empty = splice_json_object_fields("{}", &[("stream", "true"), ("id_slot", "0")])?;
        let parsed_empty: serde_json::Value = serde_json::from_str(&empty)?;
        assert_eq!(parsed_empty["stream"], true);
        assert_eq!(parsed_empty["id_slot"], 0);

        let escaped = r#"{"mo\u0064el":"a","messages":[{"role":"user","content":"x"}]}"#;
        let replaced = splice_json_object_fields(escaped, &[("model", r#""b""#)])?;
        assert!(replaced.contains(r#""messages":[{"role":"user","content":"x"}]"#));
        let parsed_escaped: serde_json::Value = serde_json::from_str(&replaced)?;
        assert_eq!(parsed_escaped["model"], "b");
        Ok(())
    }

    #[test]
    fn splice_json_object_fields_fails_closed_on_invalid_or_ambiguous_inputs() {
        assert!(splice_json_object_fields("{bad", &[("stream", "true")]).is_err());
        assert!(splice_json_object_fields("[1,2]", &[("stream", "true")]).is_err());
        assert!(splice_json_object_fields(r#""str""#, &[("stream", "true")]).is_err());
        assert!(splice_json_object_fields("123", &[("stream", "true")]).is_err());
        assert!(splice_json_object_fields("null", &[("stream", "true")]).is_err());
        assert!(
            splice_json_object_fields(r#"{"model":"a","model":"b"}"#, &[("model", r#""c""#)],)
                .is_err()
        );
        assert!(
            splice_json_object_fields(
                r#"{"model":"a"}"#,
                &[("model", r#""b""#), ("model", r#""c""#)],
            )
            .is_err()
        );
        assert!(
            splice_json_object_fields(r#"{"model":"a"}"#, &[("stream", "true false")]).is_err()
        );
        assert!(
            splice_openai_chat_passthrough(
                r#"{"model":"a"}"#,
                Some("bad\u{202E}model"),
                None,
                None,
                None,
            )
            .is_err()
        );
        assert!(
            splice_openai_chat_passthrough(r#"{"model":"a"}"#, Some(""), None, None, None,)
                .is_err()
        );
        assert!(
            splice_openai_chat_passthrough(
                r#"{"model":"a"}"#,
                Some("bad\nmodel"),
                None,
                None,
                None,
            )
            .is_err()
        );
        // ADR-0034 invisible format/tag chars, whitespace, and >256-byte model IDs fail closed.
        let overlong_model = "m".repeat(257);
        for bad_model in [
            "gpt\u{200B}-4",
            "gpt\u{E0041}-4",
            "gpt 4",
            overlong_model.as_str(),
        ] {
            assert!(
                splice_openai_chat_passthrough(
                    r#"{"model":"a"}"#,
                    Some(bad_model),
                    None,
                    None,
                    None,
                )
                .is_err(),
                "expected rejection for model={bad_model:?}"
            );
        }
        assert!(splice_json_object_fields(r#"{"model":"a"}"#, &[("", "true")]).is_err());
        assert!(
            splice_json_object_fields(r#"{"model":"a"}"#, &[("mo\u{200B}del", r#""b""#)]).is_err()
        );
    }

    #[test]
    fn openai_chat_builder_preserves_messages_and_tools_bytes_verbatim()
    -> Result<(), Box<dyn std::error::Error>> {
        let messages_raw =
            r#"[ { "content": "caf\u00e9   exact", "role": "user", "temp": 0.00 } ]"#;
        let tools_raw = r#"[ { "name": "lookup", "type": "function", "scale": 1.00 } ]"#;
        let req = LlmRequest {
            session: srx_proto::SessionId([1u8; 16]),
            idempotency_key: srx_proto::IdempotencyKey([2u8; 16]),
            prefix_hash: srx_proto::BlobDigest(srx_proto::ContentDigest([3u8; 32])),
            model_id: "gpt-5".to_owned(),
            intent: crate::ModelIntent::Standard,
            cache_retention: crate::CacheRetention::Default,
            grammar: GrammarConstraint::None,
            max_output_tokens: 128,
            messages_json: messages_raw.to_owned(),
            declassification_receipt_b64: None,
            upstream_host: None,
            upstream_scheme: None,
            upstream_path: None,
            wire_protocol: Some(WireProtocol::OpenAiChat),
            trace_ctx: None,
        };
        let extras = crate::LlmRequestExtras {
            tools_json: Some(tools_raw.to_owned()),
            ..crate::LlmRequestExtras::default()
        };
        let body = build_provider_request_body_ext(WireProtocol::OpenAiChat, &req, &extras, true)?;
        assert!(body.contains(messages_raw));
        assert!(body.contains(tools_raw));
        let parsed: serde_json::Value = serde_json::from_str(&body)?;
        assert_eq!(parsed["model"], "gpt-5");
        assert_eq!(parsed["stream"], true);
        assert_eq!(parsed["tools"][0]["name"], "lookup");

        let bad_extras = crate::LlmRequestExtras {
            tools_json: Some("{invalid".to_owned()),
            ..crate::LlmRequestExtras::default()
        };
        let err =
            build_provider_request_body_ext(WireProtocol::OpenAiChat, &req, &bad_extras, false);
        assert!(matches!(
            err,
            Err(LlmError::TransportFailed { ref detail }) if detail.contains("invalid tools_json:")
        ));
        Ok(())
    }

    #[test]
    fn sse_parser_reuses_line_buffer_and_shrinks_after_oversized_line()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut parser = SseParser::new();
        let big = "x".repeat(128 * 1024);
        let chunk = format!("data: {big}\n\n");
        let events = parser.feed(chunk.as_bytes())?;
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].data.len(), big.len());
        assert!(parser.line_buf.capacity() <= crate::http::STREAM_BUF_KEEP_BYTES);

        let next = parser.feed(b"data: ok\n\n")?;
        assert_eq!(next.len(), 1);
        assert_eq!(next[0].data, "ok");
        Ok(())
    }
}
