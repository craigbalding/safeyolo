//! In-process integration tests owned by safeyolo-proxy-runtime.

#[path = "../../tests/request_completion_h1.rs"]
mod request_completion_h1;
#[path = "../../tests/request_completion_h2.rs"]
mod request_completion_h2;
#[path = "../../tests/response_completion_h1.rs"]
mod response_completion_h1;
#[path = "../../tests/response_completion_h2.rs"]
mod response_completion_h2;
#[path = "../../tests/response_head_capture.rs"]
mod response_head_capture;
#[path = "../../tests/transport.rs"]
mod transport;
