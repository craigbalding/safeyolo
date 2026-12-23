//! OCI registry transport isolated inside `safeyolo-guest-archive` behind the
//! optional `oci` feature so the core proxy runtime/daemon do not compile or
//! link `oci-client` or `reqwest`, and the offline archive verifier excludes
//! `oci-client` and `rustls-native-certs`.

use std::{fs, time::Duration};

use bytes::Bytes;
use futures_util::TryStreamExt;
use oci_client::{
    Client, Reference,
    client::{Certificate, CertificateEncoding, ClientConfig, SizedStream},
    secrets::RegistryAuth,
};
use rustls::pki_types::{CertificateDer, pem::PemObject};

use crate::Error;

/// Wrapper around `oci_client::Client` configured with the host's native CA
/// trust store, optional `SSL_CERT_FILE`/`REQUESTS_CA_BUNDLE` additions, and
/// standard proxy environment variables.
pub struct RegistryClient(Client);

/// Streaming OCI blob download with optional content length.
pub struct BlobStream(SizedStream);

impl BlobStream {
    pub fn content_length(&self) -> Option<u64> {
        self.0.content_length
    }

    pub async fn next_chunk(&mut self) -> Result<Option<Bytes>, Error> {
        Ok(self.0.try_next().await?)
    }
}

impl RegistryClient {
    pub fn new() -> Result<Self, Error> {
        // oci-client's no-provider feature uses our existing ring implementation.
        // A previously installed provider is already usable by the same Rustls stack.
        let _ = rustls::crypto::ring::default_provider().install_default();
        let native = rustls_native_certs::load_native_certs();
        let mut roots: Vec<_> = native
            .certs
            .into_iter()
            .map(|cert| Certificate {
                encoding: CertificateEncoding::Der,
                data: cert.to_vec(),
            })
            .collect();
        for error in native.errors {
            eprintln!("native TLS trust store: {error}");
        }
        if let Some(path) =
            std::env::var_os("SSL_CERT_FILE").or_else(|| std::env::var_os("REQUESTS_CA_BUNDLE"))
        {
            for cert in CertificateDer::pem_reader_iter(fs::File::open(path)?) {
                roots.push(Certificate {
                    encoding: CertificateEncoding::Der,
                    data: cert?.to_vec(),
                });
            }
        }
        if roots.is_empty() {
            return Err(
                "guest acquisition requires a usable system or configured CA trust store".into(),
            );
        }
        let proxy = |keys: &[&str]| {
            keys.iter()
                .find_map(|key| std::env::var(key).ok().filter(|value| !value.is_empty()))
        };
        Client::try_from(ClientConfig {
            tls_certs_only: roots,
            platform_resolver: None,
            https_proxy: proxy(&["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"]),
            http_proxy: proxy(&["HTTP_PROXY", "http_proxy"]),
            no_proxy: proxy(&["NO_PROXY", "no_proxy"]),
            connect_timeout: Some(Duration::from_secs(15)),
            read_timeout: Some(Duration::from_secs(60)),
            ..Default::default()
        })
        .map(Self)
        .map_err(Into::into)
    }

    pub async fn pull_manifest_raw(
        &self,
        reference: &str,
        accepted_media_types: &[&str],
    ) -> Result<(Bytes, String), Error> {
        let reference: Reference = reference.parse()?;
        Ok(self
            .0
            .pull_manifest_raw(&reference, &RegistryAuth::Anonymous, accepted_media_types)
            .await?)
    }

    pub async fn pull_blob_stream(
        &self,
        reference: &str,
        digest: &str,
    ) -> Result<BlobStream, Error> {
        let reference: Reference = reference.parse()?;
        Ok(BlobStream(
            self.0.pull_blob_stream(&reference, digest).await?,
        ))
    }
}
