//! Ordinary HTTP observations for the operator's live view. This module never
//! reads a body or changes the request/response completion owners.

use std::sync::Arc;

use hyper::{Request, Response, Version};

use crate::{
    ConnectionIdentity, Runtime,
    traffic_view::{Exchange, RequestInfo},
};

use super::{Body, Destination};

/// Mark an actual upstream response so the outer local-response path cannot
/// replace its parser-owned status/body with a generated response observation.
#[derive(Clone)]
pub(super) struct Upstream;

pub(super) fn begin<B>(
    runtime: &Runtime,
    identity: &ConnectionIdentity,
    request_id: &str,
    request: &Request<B>,
    destination: &Destination,
) -> Option<Arc<Exchange>> {
    if request.method() == hyper::Method::CONNECT || crate::is_reserved(&destination.host) {
        return None;
    }
    let headers = if request.version() == Version::HTTP_2 {
        request
            .extensions()
            .get::<h2::ext::OriginalHeaderFields>()
            .map(|fields| pairs(fields.iter()))
    } else {
        request
            .extensions()
            .get::<hyper::ext::OriginalHeaderFields>()
            .map(|fields| pairs(fields.iter()))
    }
    .unwrap_or_else(|| header_map(request.headers()));
    let exchange = runtime.traffic_view().begin(RequestInfo {
        id: request_id.to_owned(),
        connection_id: identity.connection_id().to_owned(),
        agent: identity.request_agent().map(str::to_owned),
        method: request.method().to_string(),
        url: format!(
            "{}://{}{}",
            destination.scheme, destination.uri_authority, destination.path
        ),
        headers,
        started: crate::circuit_runtime::now(),
    });
    if let Some(run) = identity.current_agent_run() {
        exchange.resource_subject(crate::traffic_view::AgentRunSummary {
            agent: run.agent.clone(),
            agent_id: run.agent_id.clone(),
            run_id: run.run_id.clone(),
        });
    }
    if identity.ingress_binding().is_some() {
        exchange.metadata(&serde_json::Map::from_iter([
            ("ingress".into(), serde_json::json!(identity.ingress())),
            ("initiator".into(), serde_json::json!("external")),
        ]));
    }
    // Capture the parser-owned request line before forwarding rewrites the
    // request URI and protocol for the upstream leg.
    let version_str = match request.version() {
        Version::HTTP_09 => "HTTP/0.9",
        Version::HTTP_10 => "HTTP/1.0",
        Version::HTTP_11 => "HTTP/1.1",
        Version::HTTP_2 => "HTTP/2.0",
        Version::HTTP_3 => "HTTP/3.0",
        _ => "HTTP/1.1",
    };
    exchange.request_line(version_str, &request.uri().to_string());
    if destination.selected_ip.is_some() {
        exchange.metadata(&serde_json::Map::from_iter([(
            "target".into(),
            super::selected_ip::facts(destination),
        )]));
    }
    Some(exchange)
}

/// The live model retains header bytes reversibly as Latin-1 text; it does not
/// require UTF-8 header values or collapse repeated fields into a dictionary.
pub(super) fn pairs<'a>(
    fields: impl Iterator<Item = (&'a [u8], &'a [u8])>,
) -> Vec<(String, String)> {
    fields
        .map(|(name, value)| (header_text(name), header_text(value)))
        .collect()
}

fn header_text(bytes: &[u8]) -> String {
    let size = bytes
        .iter()
        .map(|byte| if byte.is_ascii() { 1 } else { 2 })
        .sum();
    let mut text = String::with_capacity(size);
    text.extend(bytes.iter().copied().map(char::from));
    text
}

pub(super) fn header_map(headers: &hyper::HeaderMap) -> Vec<(String, String)> {
    pairs(
        headers
            .iter()
            .map(|(name, value)| (name.as_str().as_bytes(), value.as_bytes())),
    )
}

/// Observe only DATA that the existing consumer polls. Keep trailers, size
/// hints, backpressure and the original body error unchanged.
pub(super) struct FollowBody<B> {
    body: B,
    live: Option<Arc<Exchange>>,
    side: crate::traffic_view::Side,
}

pub(super) fn follow_body<B>(
    body: B,
    live: Option<Arc<Exchange>>,
    side: crate::traffic_view::Side,
) -> FollowBody<B> {
    FollowBody { body, live, side }
}

impl<B: hyper::body::Body<Data = bytes::Bytes> + Unpin> hyper::body::Body for FollowBody<B> {
    type Data = bytes::Bytes;
    type Error = B::Error;

    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, B::Error>>> {
        let this = self.get_mut();
        let frame = std::pin::Pin::new(&mut this.body).poll_frame(cx);
        if let std::task::Poll::Ready(Some(Ok(frame))) = &frame
            && let Some(data) = frame.data_ref()
            && let Some(live) = &this.live
        {
            live.follow_body(this.side, data);
        }
        frame
    }
    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }
    fn size_hint(&self) -> hyper::body::SizeHint {
        self.body.size_hint()
    }
}

pub(super) fn local_response(exchange: &Exchange, response: &Response<Body>) {
    let reason = response
        .extensions()
        .get::<hyper::ext::ReasonPhrase>()
        .map(|reason| reason.as_bytes());
    exchange.response_head_observed(
        response.status().as_u16(),
        Some(&format!("{:?}", response.version())),
        header_map(response.headers()),
        reason,
    );
    // Local replies are already constructed, but their boxed body has no byte
    // borrow. Keep this capture limitation explicit instead of polling it.
    exchange.response_body(None);
    exchange.finish(None);
}

#[cfg(test)]
mod tests;
