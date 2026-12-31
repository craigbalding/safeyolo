use crate::{Config, Error, RuntimeState};
pub(crate) struct Proxy {
    inner: safeyolo_proxy::Proxy,
    pub(crate) runtime: RuntimeState,
}
impl Proxy {
    pub(crate) async fn start(config: Config) -> Result<Self, Error> {
        let inner = crate::start_proxy(config).await?;
        Ok(Self::from_inner(inner))
    }
    #[allow(dead_code)]
    pub(crate) fn from_inner(inner: safeyolo_proxy::Proxy) -> Self {
        let runtime = inner.runtime_for_test();
        Self { inner, runtime }
    }
    pub(crate) async fn shutdown(self) {
        self.inner.shutdown().await;
    }
}
impl std::ops::Deref for Proxy {
    type Target = safeyolo_proxy::Proxy;
    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}
impl std::ops::DerefMut for Proxy {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.inner
    }
}
