//! TLS trust configuration shared by the runtime and HTTP data plane.

use crate::Error;
use rustls::ClientConfig;
pub use safeyolo_coord_client::client_tls::client_tls;
use std::sync::Arc;

pub(crate) fn parent_tls(config: &crate::Config) -> Result<Arc<ClientConfig>, Error> {
    client_tls(config.upstream_ca_file.as_deref())
}
