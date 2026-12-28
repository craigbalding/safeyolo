//! Bounded source-shaped selected-flow export.
//!
//! The parent view only snapshots owners under its mutex. Rendering and retained
//! message reads happen after that lock has been released.

use std::{fmt::Write as _, sync::Arc};

use zeroize::Zeroizing;

use super::{Body, Row};

mod har;

const EXPORT_CHUNK: usize = 16 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExportFormat {
    Raw,
    RawRequest,
    RawResponse,
    Curl,
    Httpie,
    Har,
    Zhar,
}

impl ExportFormat {
    pub fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "raw" => Self::Raw,
            "raw_request" => Self::RawRequest,
            "raw_response" => Self::RawResponse,
            "curl" => Self::Curl,
            "httpie" => Self::Httpie,
            "har" => Self::Har,
            "zhar" => Self::Zhar,
            _ => return None,
        })
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Raw => "raw",
            Self::RawRequest => "raw_request",
            Self::RawResponse => "raw_response",
            Self::Curl => "curl",
            Self::Httpie => "httpie",
            Self::Har => "har",
            Self::Zhar => "zhar",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExportError {
    MissingFlow,
    MissingRequest,
    MissingResponse,
    MissingBody,
    Decode,
    Unsupported,
    Storage,
    Allocation,
}

impl std::fmt::Display for ExportError {
    fn fmt(&self, output: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        output.write_str(match self {
            Self::MissingFlow => "flow not found",
            Self::MissingRequest => "request is unavailable",
            Self::MissingResponse => "response is unavailable",
            Self::MissingBody => "HTTP content is missing",
            Self::Decode => "HTTP content cannot be decoded for export",
            Self::Unsupported => "HTTP export representation is unavailable",
            Self::Storage => "retained export content could not be read",
            Self::Allocation => "HTTP export allocation failed",
        })
    }
}

struct ExportHttp {
    method: Zeroizing<String>,
    url: Zeroizing<String>,
    target: Option<Zeroizing<String>>,
    version: Option<Zeroizing<String>>,
    headers: Vec<(Zeroizing<String>, Zeroizing<String>)>,
    body: Option<Arc<Zeroizing<Vec<u8>>>>,
    status: Option<u16>,
    reason: Option<Zeroizing<Vec<u8>>>,
    trailers: Vec<(Zeroizing<String>, Zeroizing<String>)>,
}

struct ExportWebsocket {
    messages: Vec<ExportWebsocketMessage>,
}

struct ExportWebsocketMessage {
    kind: crate::message::MessageType,
    from_client: bool,
    timestamp: f64,
    content: Arc<crate::message::MessageContent>,
}

pub(super) struct ExportSnapshot {
    request: ExportHttp,
    response: Option<ExportHttp>,
    websocket: Option<ExportWebsocket>,
    started: f64,
    request_completed: Option<f64>,
    response_head_observed: Option<f64>,
    response_completed: Option<f64>,
    upstream: Option<super::UpstreamConnectionObservation>,
    error: Option<Zeroizing<String>>,
}

enum ExportPart {
    Bytes {
        data: Zeroizing<Vec<u8>>,
        offset: usize,
    },
    Message {
        content: Arc<crate::message::MessageContent>,
        offset: u64,
    },
    HarMessage(har::MessagePart),
}

struct ZlibState {
    encoder: flate2::Compress,
    input: Zeroizing<Vec<u8>>,
    offset: usize,
    input_done: bool,
    stream_done: bool,
}

/// A preflighted source-shaped export. Parts retain immutable content owners;
/// no complete transcript or rendered archive is held in one response buffer.
pub struct ExportPlan {
    _resource_work: safeyolo_inspection::resources::Work,
    format: ExportFormat,
    parts: Vec<ExportPart>,
    position: usize,
    zlib: Option<ZlibState>,
}

impl ExportPlan {
    pub fn format(&self) -> ExportFormat {
        self.format
    }

    /// Called by the private response worker. A storage failure after headers
    /// have been sent becomes a body error, so the response cannot claim a
    /// successfully completed artifact.
    pub fn next_chunk(&mut self) -> Result<Option<Zeroizing<Vec<u8>>>, ExportError> {
        if self.zlib.is_some() {
            return self.next_compressed_chunk();
        }
        self.next_raw_chunk()
    }

    fn next_raw_chunk(&mut self) -> Result<Option<Zeroizing<Vec<u8>>>, ExportError> {
        loop {
            let Some(part) = self.parts.get_mut(self.position) else {
                return Ok(None);
            };
            match part {
                ExportPart::Bytes { data, offset } => {
                    if *offset >= data.len() {
                        self.position += 1;
                        continue;
                    }
                    let remaining = data.len() - *offset;
                    if *offset == 0 && remaining <= EXPORT_CHUNK {
                        let data = std::mem::take(data);
                        self.position += 1;
                        return Ok(Some(data));
                    }
                    let end = (*offset).saturating_add(EXPORT_CHUNK).min(data.len());
                    let mut chunk = Zeroizing::new(Vec::new());
                    chunk
                        .try_reserve(end - *offset)
                        .map_err(|_| ExportError::Allocation)?;
                    chunk.extend_from_slice(&data[*offset..end]);
                    *offset = end;
                    return Ok(Some(chunk));
                }
                ExportPart::Message { content, offset } => {
                    let total = content.len();
                    if *offset >= total {
                        self.position += 1;
                        continue;
                    }
                    let chunk = content
                        .read_range(*offset, EXPORT_CHUNK)
                        .map_err(|_| ExportError::Storage)?;
                    if chunk.is_empty() {
                        return Err(ExportError::Storage);
                    }
                    *offset = offset.saturating_add(chunk.len() as u64);
                    return Ok(Some(chunk));
                }
                ExportPart::HarMessage(message) => match har::message_chunk(message)? {
                    Some(chunk) => return Ok(Some(chunk)),
                    None => {
                        self.position += 1;
                    }
                },
            }
        }
    }

    fn next_compressed_chunk(&mut self) -> Result<Option<Zeroizing<Vec<u8>>>, ExportError> {
        const CHUNK: usize = 16 * 1024;
        loop {
            let need_input = {
                let zlib = self.zlib.as_ref().expect("compression state");
                !zlib.input_done && zlib.offset >= zlib.input.len()
            };
            if need_input {
                let input = self.next_raw_chunk()?;
                let zlib = self.zlib.as_mut().expect("compression state");
                match input {
                    Some(input) => {
                        zlib.input = input;
                        zlib.offset = 0;
                    }
                    None => zlib.input_done = true,
                }
            }
            let has_input = {
                let zlib = self.zlib.as_ref().expect("compression state");
                zlib.offset < zlib.input.len()
            };
            if has_input {
                let zlib = self.zlib.as_mut().expect("compression state");
                let before_in = zlib.encoder.total_in();
                let before_out = zlib.encoder.total_out();
                let mut output = Zeroizing::new([0u8; CHUNK]);
                zlib.encoder
                    .compress(
                        &zlib.input[zlib.offset..],
                        &mut *output,
                        flate2::FlushCompress::None,
                    )
                    .map_err(|_| ExportError::Unsupported)?;
                let consumed = (zlib.encoder.total_in() - before_in) as usize;
                let written = (zlib.encoder.total_out() - before_out) as usize;
                zlib.offset = zlib.offset.saturating_add(consumed);
                if consumed == 0 && written == 0 {
                    return Err(ExportError::Unsupported);
                }
                if written != 0 {
                    return Ok(Some(copy_bytes(&output[..written])));
                }
                continue;
            }
            let should_finish = {
                let zlib = self.zlib.as_ref().expect("compression state");
                zlib.input_done && !zlib.stream_done
            };
            if !should_finish {
                return Ok(None);
            }
            let zlib = self.zlib.as_mut().expect("compression state");
            let before = zlib.encoder.total_out();
            let mut output = Zeroizing::new([0u8; CHUNK]);
            let status = zlib
                .encoder
                .compress(&[], &mut *output, flate2::FlushCompress::Finish)
                .map_err(|_| ExportError::Unsupported)?;
            let written = (zlib.encoder.total_out() - before) as usize;
            if status == flate2::Status::StreamEnd {
                zlib.stream_done = true;
            }
            if written != 0 {
                return Ok(Some(copy_bytes(&output[..written])));
            }
            if !zlib.stream_done {
                return Err(ExportError::Unsupported);
            }
            return Ok(None);
        }
    }

    pub(super) fn build(
        mut snapshot: ExportSnapshot,
        format: ExportFormat,
    ) -> Result<Self, ExportError> {
        let mut resource_work = safeyolo_inspection::resources::EXPORT.begin();
        let mut parts = Vec::new();
        match format {
            ExportFormat::Curl | ExportFormat::Httpie => {
                let body = prepare_http(&mut snapshot.request, false)?;
                let command = match format {
                    ExportFormat::Curl => {
                        curl_command(&snapshot.request, body.as_deref().map(|v| &**v))?
                    }
                    ExportFormat::Httpie => {
                        httpie_command(&snapshot.request, body.as_deref().map(|v| &**v))?
                    }
                    _ => unreachable!("command format checked"),
                };
                parts.push(ExportPart::Bytes {
                    data: command,
                    offset: 0,
                });
            }
            ExportFormat::RawRequest => {
                let body = prepare_http(&mut snapshot.request, true)?;
                add_http(&mut parts, &snapshot.request, body, true)?;
            }
            ExportFormat::RawResponse => {
                let response = snapshot
                    .response
                    .as_mut()
                    .ok_or(ExportError::MissingResponse)?;
                let body = prepare_http(response, true)?;
                add_http(&mut parts, response, body, false)?;
            }
            ExportFormat::Raw => {
                let request_present = snapshot.request.body.is_some();
                let response_present = snapshot
                    .response
                    .as_ref()
                    .is_some_and(|response| response.body.is_some());
                if !request_present && !response_present {
                    return Err(ExportError::MissingBody);
                }
                let request_body = request_present
                    .then(|| prepare_http(&mut snapshot.request, true))
                    .transpose()?
                    .flatten();
                let response_body = response_present
                    .then(|| {
                        snapshot
                            .response
                            .as_mut()
                            .ok_or(ExportError::MissingResponse)
                            .and_then(|response| prepare_http(response, true))
                    })
                    .transpose()?
                    .flatten();
                if let Some(body) = request_body {
                    add_http(&mut parts, &snapshot.request, Some(body), true)?;
                }
                if request_present && response_present {
                    push_static(&mut parts, b"\r\n\r\n");
                }
                if let (Some(response), Some(body)) = (snapshot.response.as_ref(), response_body) {
                    add_http(&mut parts, response, Some(body), false)?;
                }
                if request_present
                    && response_present
                    && let Some(websocket) = snapshot.websocket
                {
                    push_static(&mut parts, b"\r\n\r\n");
                    add_websocket(&mut parts, websocket);
                }
            }
            ExportFormat::Har | ExportFormat::Zhar => {
                parts = har::build(snapshot)?;
            }
        }
        resource_work.capacity(
            parts
                .iter()
                .map(|part| match part {
                    ExportPart::Bytes { data, .. } => data.capacity(),
                    _ => 0,
                })
                .sum(),
        );
        Ok(Self {
            _resource_work: resource_work,
            format,
            parts,
            position: 0,
            zlib: (format == ExportFormat::Zhar).then(|| ZlibState {
                encoder: flate2::Compress::new(flate2::Compression::best(), true),
                input: Zeroizing::new(Vec::new()),
                offset: 0,
                input_done: false,
                stream_done: false,
            }),
        })
    }
}

impl Row {
    pub(super) fn export_snapshot(&self) -> ExportSnapshot {
        ExportSnapshot {
            request: ExportHttp {
                method: Zeroizing::new(self.request.method.clone()),
                url: Zeroizing::new(self.request.url.clone()),
                target: self.request_target.clone(),
                version: self.request_version.clone(),
                headers: export_headers(&self.request.headers),
                body: body_owner(&self.request_body),
                status: None,
                reason: None,
                trailers: export_headers(&self.request_trailers),
            },
            response: self.status.map(|status| ExportHttp {
                method: Zeroizing::new(String::new()),
                url: Zeroizing::new(String::new()),
                target: None,
                version: self.response_version.clone(),
                headers: export_headers(&self.response_headers),
                body: body_owner(&self.response_body),
                status: Some(status),
                reason: self.response_reason.clone(),
                trailers: export_headers(&self.response_trailers),
            }),
            // Request trailers are observed on the forwarded body wrapper,
            // after the parser-owned body has crossed its completion barrier.
            // Keep them distinct from response trailers for raw request and
            // combined raw framing.
            websocket: self.websocket.as_ref().map(|session| ExportWebsocket {
                messages: session
                    .export_messages()
                    .into_iter()
                    .map(|message| ExportWebsocketMessage {
                        kind: message.kind,
                        from_client: message.from_client,
                        timestamp: message.timestamp,
                        content: message.content,
                    })
                    .collect(),
            }),
            started: self.request.started,
            request_completed: self.request_completed,
            response_head_observed: self.response_head_observed,
            response_completed: self.response_completed,
            upstream: self.upstream.clone(),
            error: self.error.clone(),
        }
    }
}

fn export_headers(headers: &[(String, String)]) -> Vec<(Zeroizing<String>, Zeroizing<String>)> {
    headers
        .iter()
        .map(|(name, value)| (Zeroizing::new(name.clone()), Zeroizing::new(value.clone())))
        .collect()
}

fn body_owner(body: &Body) -> Option<Arc<Zeroizing<Vec<u8>>>> {
    match body {
        Body::Bytes(bytes) => Some(Arc::clone(bytes)),
        Body::Pending | Body::Unavailable => None,
    }
}

fn prepare_http(
    side: &mut ExportHttp,
    require_body: bool,
) -> Result<Option<Zeroizing<Vec<u8>>>, ExportError> {
    let Some(body) = &side.body else {
        if require_body {
            return Err(ExportError::MissingBody);
        }
        return Ok(None);
    };
    let raw = body.as_slice();
    if raw.is_empty() {
        return Ok(Some(Zeroizing::new(Vec::new())));
    }
    let encoding = header_value(&side.headers, "content-encoding")
        .unwrap_or_else(|| Zeroizing::new(String::new()));
    let decoded = match safeyolo_inspection::http_content::decode(raw, encoding.as_bytes()) {
        Ok(decoded) => decoded,
        // mitmproxy's decode(strict=False) removes an invalid encoding and
        // falls back to the retained raw content.
        Err(safeyolo_inspection::http_content::ContentError::Value) => Zeroizing::new(raw.to_vec()),
        Err(safeyolo_inspection::http_content::ContentError::Type) => {
            return Err(ExportError::Decode);
        }
        Err(safeyolo_inspection::http_content::ContentError::Allocation) => {
            return Err(ExportError::Allocation);
        }
    };
    remove_header(&mut side.headers, "content-encoding");
    if !has_header(&side.headers, "transfer-encoding") {
        set_header(
            &mut side.headers,
            "content-length",
            decoded.len().to_string(),
        );
    }
    Ok(Some(decoded))
}

fn add_http(
    parts: &mut Vec<ExportPart>,
    side: &ExportHttp,
    body: Option<Zeroizing<Vec<u8>>>,
    request: bool,
) -> Result<(), ExportError> {
    let mut head = Zeroizing::new(Vec::new());
    if request {
        let version = side.version.as_ref().ok_or(ExportError::MissingRequest)?;
        let target = side.target.as_ref().ok_or(ExportError::MissingRequest)?;
        append_latin1(&mut head, &side.method)?;
        head.extend_from_slice(b" ");
        append_latin1(&mut head, target)?;
        head.extend_from_slice(b" ");
        append_latin1(&mut head, version)?;
    } else {
        let version = side.version.as_ref().ok_or(ExportError::Unsupported)?;
        let status = side.status.ok_or(ExportError::MissingResponse)?;
        let reason = side.reason.as_ref().ok_or(ExportError::Unsupported)?;
        append_latin1(&mut head, version)?;
        head.extend_from_slice(b" ");
        append_latin1(&mut head, &status.to_string())?;
        head.extend_from_slice(b" ");
        head.extend_from_slice(reason);
    }
    head.extend_from_slice(b"\r\n");
    append_headers(&mut head, &side.headers)?;
    head.extend_from_slice(b"\r\n");
    parts.push(ExportPart::Bytes {
        data: head,
        offset: 0,
    });
    add_body(parts, side, body)
}

fn add_body(
    parts: &mut Vec<ExportPart>,
    side: &ExportHttp,
    body: Option<Zeroizing<Vec<u8>>>,
) -> Result<(), ExportError> {
    let body = body.ok_or(ExportError::MissingBody)?;
    let chunked = header_value(&side.headers, "transfer-encoding").is_some_and(|value| {
        value
            .split(',')
            .any(|value| value.trim().eq_ignore_ascii_case("chunked"))
    });
    if !side.trailers.is_empty() && !chunked {
        return Err(ExportError::Unsupported);
    }
    if chunked {
        if !body.is_empty() {
            let prefix = Zeroizing::new(format!("{:x}\r\n", body.len()).into_bytes());
            parts.push(ExportPart::Bytes {
                data: prefix,
                offset: 0,
            });
            parts.push(ExportPart::Bytes {
                data: body,
                offset: 0,
            });
            push_static(parts, b"\r\n");
        }
        let mut end = Zeroizing::new(Vec::new());
        end.extend_from_slice(b"0\r\n");
        append_headers(&mut end, &side.trailers)?;
        end.extend_from_slice(b"\r\n");
        parts.push(ExportPart::Bytes {
            data: end,
            offset: 0,
        });
    } else {
        parts.push(ExportPart::Bytes {
            data: body,
            offset: 0,
        });
    }
    Ok(())
}

fn add_websocket(parts: &mut Vec<ExportPart>, websocket: ExportWebsocket) {
    for (position, message) in websocket.messages.into_iter().enumerate() {
        if position != 0 {
            push_static(parts, b"\n");
        }
        push_static(
            parts,
            if message.from_client {
                b"[OUTGOING] "
            } else {
                b"[INCOMING] "
            },
        );
        parts.push(ExportPart::Message {
            content: message.content,
            offset: 0,
        });
    }
}

fn push_static(parts: &mut Vec<ExportPart>, bytes: &'static [u8]) {
    parts.push(ExportPart::Bytes {
        data: Zeroizing::new(bytes.to_vec()),
        offset: 0,
    });
}

fn copy_bytes(bytes: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut copy = Zeroizing::new(Vec::with_capacity(bytes.len()));
    copy.extend_from_slice(bytes);
    copy
}

fn append_latin1(output: &mut Vec<u8>, value: &str) -> Result<(), ExportError> {
    for character in value.chars() {
        let value = character as u32;
        if value > u8::MAX as u32 {
            return Err(ExportError::Unsupported);
        }
        output.push(value as u8);
    }
    Ok(())
}

fn append_headers(
    output: &mut Vec<u8>,
    headers: &[(Zeroizing<String>, Zeroizing<String>)],
) -> Result<(), ExportError> {
    for (name, value) in headers {
        append_latin1(output, name)?;
        output.extend_from_slice(b": ");
        append_latin1(output, value)?;
        output.extend_from_slice(b"\r\n");
    }
    Ok(())
}

fn has_header(headers: &[(Zeroizing<String>, Zeroizing<String>)], wanted: &str) -> bool {
    headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case(wanted))
}

fn header_value(
    headers: &[(Zeroizing<String>, Zeroizing<String>)],
    wanted: &str,
) -> Option<Zeroizing<String>> {
    let values: Vec<_> = headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case(wanted))
        .map(|(_, value)| value.as_str())
        .collect();
    (!values.is_empty()).then(|| Zeroizing::new(values.join(", ")))
}

fn remove_header(headers: &mut Vec<(Zeroizing<String>, Zeroizing<String>)>, wanted: &str) {
    headers.retain(|(name, _)| !name.eq_ignore_ascii_case(wanted));
}

fn set_header(
    headers: &mut Vec<(Zeroizing<String>, Zeroizing<String>)>,
    wanted: &str,
    value: String,
) {
    let first = headers
        .iter()
        .position(|(name, _)| name.eq_ignore_ascii_case(wanted));
    if let Some(first) = first {
        headers[first].1 = Zeroizing::new(value);
        let mut index = first + 1;
        while index < headers.len() {
            if headers[index].0.eq_ignore_ascii_case(wanted) {
                headers.remove(index);
            } else {
                index += 1;
            }
        }
    } else {
        headers.push((Zeroizing::new(wanted.into()), Zeroizing::new(value)));
    }
}

fn curl_command(side: &ExportHttp, body: Option<&[u8]>) -> Result<Zeroizing<Vec<u8>>, ExportError> {
    let mut command = Zeroizing::new(b"curl".to_vec());
    let mut headers = side.headers.clone();
    remove_header(&mut headers, "content-length");
    let url = command_url(side.url.as_str());
    let host = url_host(url.as_str());
    headers.retain(|(name, value)| {
        let same_host = host.as_ref().map(|host| host.as_str()) == Some(value.as_str());
        !(same_host
            && (name.eq_ignore_ascii_case("host") || name.eq_ignore_ascii_case(":authority")))
    });
    for (name, value) in &headers {
        if name.eq_ignore_ascii_case("accept-encoding") {
            command_arg(&mut command, b"--compressed");
        } else {
            command_arg(&mut command, b"-H");
            let mut header = Zeroizing::new(Vec::new());
            append_latin1(&mut header, name)?;
            header.extend_from_slice(b": ");
            append_latin1(&mut header, value)?;
            command_arg(&mut command, &header);
        }
    }
    let has_content = body.is_some_and(|body| !body.is_empty());
    if side.method.as_str() != "GET" {
        if !has_content {
            command_arg(&mut command, b"-H");
            command_arg(&mut command, b"content-length: 0");
        }
        command_arg(&mut command, b"-X");
        command_arg(&mut command, side.method.as_bytes());
    }
    command_arg(&mut command, url.as_bytes());
    if has_content {
        let text = request_content_for_console(body.unwrap(), &headers)?;
        command.extend_from_slice(b" -d ");
        command.extend_from_slice(&text);
    }
    Ok(command)
}

fn httpie_command(
    side: &ExportHttp,
    body: Option<&[u8]>,
) -> Result<Zeroizing<Vec<u8>>, ExportError> {
    let mut command = Zeroizing::new(b"http".to_vec());
    command_arg(&mut command, side.method.as_bytes());
    let mut headers = side.headers.clone();
    remove_header(&mut headers, "content-length");
    let url = command_url(side.url.as_str());
    let host = url_host(url.as_str());
    headers.retain(|(name, value)| {
        let same_host = host.as_ref().map(|host| host.as_str()) == Some(value.as_str());
        !(same_host
            && (name.eq_ignore_ascii_case("host") || name.eq_ignore_ascii_case(":authority")))
    });
    command_arg(&mut command, url.as_bytes());
    for (name, value) in &headers {
        let mut header = Zeroizing::new(Vec::new());
        append_latin1(&mut header, name)?;
        header.extend_from_slice(b": ");
        append_latin1(&mut header, value)?;
        command_arg(&mut command, &header);
    }
    if body.is_some_and(|body| !body.is_empty()) {
        let text = request_content_for_console(body.unwrap(), &headers)?;
        command.extend_from_slice(b" <<< ");
        command.extend_from_slice(&text);
    }
    Ok(command)
}

fn request_content_for_console(
    body: &[u8],
    headers: &[(Zeroizing<String>, Zeroizing<String>)],
) -> Result<Zeroizing<Vec<u8>>, ExportError> {
    let content_type = header_value(headers, "content-type");
    let text = decode_text(body, content_type.as_ref().map(|value| value.as_str()))?;
    let mut escaped = Zeroizing::new(String::new());
    let mut controls = false;
    for character in text.chars() {
        if character.is_ascii() && character < ' ' {
            controls = true;
            write!(escaped, "\\x{:02x}", character as u8).expect("String writes cannot fail");
        } else {
            escaped.push(character);
        }
    }
    let quoted = shell_quote(escaped.as_bytes());
    let mut output = Zeroizing::new(Vec::new());
    if controls {
        output.extend_from_slice(b"\"$(printf ");
        output.extend_from_slice(&quoted);
        output.extend_from_slice(b")\"");
    } else {
        output.extend_from_slice(&quoted);
    }
    Ok(output)
}

#[cfg(test)]
mod har_tests;

pub fn decode_text(
    body: &[u8],
    content_type: Option<&str>,
) -> Result<Zeroizing<String>, ExportError> {
    safeyolo_inspection::text::decode_text(body, content_type).map_err(|error| match error {
        safeyolo_inspection::text::TextError::Decode => ExportError::Decode,
        safeyolo_inspection::text::TextError::Unsupported => ExportError::Unsupported,
        safeyolo_inspection::text::TextError::Allocation => ExportError::Allocation,
    })
}

fn command_arg(command: &mut Vec<u8>, value: &[u8]) {
    command.push(b' ');
    command.extend_from_slice(&shell_quote(value));
}

fn shell_quote(value: &[u8]) -> Zeroizing<Vec<u8>> {
    if !value.is_empty()
        && value
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_@%+=:,./-".contains(byte))
    {
        return Zeroizing::new(value.to_vec());
    }
    let mut quoted = Zeroizing::new(Vec::with_capacity(value.len() + 2));
    quoted.push(b'\'');
    for byte in value {
        if *byte == b'\'' {
            quoted.extend_from_slice(b"'\"'\"'");
        } else {
            quoted.push(*byte);
        }
    }
    quoted.push(b'\'');
    quoted
}

fn url_host(url: &str) -> Option<Zeroizing<String>> {
    let authority = url.split_once("://")?.1.split('/').next()?;
    Some(Zeroizing::new(
        authority
            .rsplit_once('@')
            .map_or(authority, |(_, host)| host)
            .to_owned(),
    ))
}

fn command_url(url: &str) -> Zeroizing<String> {
    let Some((scheme, rest)) = url.split_once("://") else {
        return Zeroizing::new(url.to_owned());
    };
    let slash = rest.find('/').unwrap_or(rest.len());
    let (authority, path) = rest.split_at(slash);
    let default_port = if scheme.eq_ignore_ascii_case("http") {
        Some(":80")
    } else if scheme.eq_ignore_ascii_case("https") {
        Some(":443")
    } else {
        None
    };
    let Some(port) = default_port.filter(|port| authority.ends_with(port)) else {
        return Zeroizing::new(url.to_owned());
    };
    Zeroizing::new(format!(
        "{scheme}://{}{}",
        &authority[..authority.len() - port.len()],
        path
    ))
}
