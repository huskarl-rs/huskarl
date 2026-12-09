use bytes::Bytes;
use http::Request;

use super::{HttpClient, HttpResponse, Idempotency};
use crate::{error::Error, platform::MaybeSendBoxFuture};

/// An [`HttpClient`] wrapper that records a `huskarl.http.request` counter for each request.
///
/// Wrap your HTTP client with this type to instrument all outbound requests made by the
/// huskarl library — including JWKS fetches and token introspection calls.
///
/// # Labels
///
/// | Label     | Values                     | Description                         |
/// |-----------|----------------------------|-------------------------------------|
/// | `host`    | request hostname           | Identifies the remote server        |
/// | `method`  | `GET`, `POST`, etc.        | HTTP method                         |
/// | `outcome` | `success`, `error`         | Whether the request succeeded       |
///
/// `outcome` is `success` when the server returned a 2xx response, and `error` for
/// connection failures or non-2xx responses. Any configured `metric_labels` are
/// appended to the counter.
///
/// # Example
///
/// ```rust,no_run
/// # use huskarl_core::http::MetricsHttpClient;
/// # let inner = (); // your HTTP backend, e.g. `huskarl_reqwest::ReqwestClient`
/// let client = MetricsHttpClient::builder().inner(inner).build();
/// # let _ = client;
/// ```
pub struct MetricsHttpClient<C> {
    inner: C,
    metric_labels: Vec<::metrics::Label>,
}

#[bon::bon]
impl<C> MetricsHttpClient<C> {
    /// Creates a new [`MetricsHttpClient`].
    #[builder]
    pub fn new(
        /// HTTP client to instrument.
        inner: C,
        /// Extra labels applied to this client's metrics.
        #[builder(default)]
        metric_labels: Vec<::metrics::Label>,
    ) -> Self {
        Self {
            inner,
            metric_labels,
        }
    }
}

impl<C> MetricsHttpClient<C> {
    /// Returns a reference to the inner client.
    pub fn inner(&self) -> &C {
        &self.inner
    }

    /// Unwraps the inner client.
    pub fn into_inner(self) -> C {
        self.inner
    }
}

impl<C: HttpClient> HttpClient for MetricsHttpClient<C> {
    fn execute(
        &self,
        request: Request<Bytes>,
        idempotency: Idempotency,
    ) -> MaybeSendBoxFuture<'_, Result<HttpResponse, Error>> {
        Box::pin(async move {
            let method = request.method().to_string();
            let host = request.uri().host().unwrap_or("").to_owned();

            let result = self.inner.execute(request, idempotency).await;

            let outcome = match &result {
                Ok(resp) if resp.status.is_success() => "success",
                _ => "error",
            };

            #[cfg(feature = "tracing")]
            tracing::trace!(
                operation = "huskarl.http.request",
                host = host.as_str(),
                method = method.as_str(),
                outcome,
                status = result
                    .as_ref()
                    .ok()
                    .map(|response| response.status.as_u16()),
                transport_error = result.is_err(),
                "HTTP request counted"
            );

            if self.metric_labels.is_empty() {
                ::metrics::counter!(
                    "huskarl.http.request",
                    "host" => host,
                    "method" => method,
                    "outcome" => outcome,
                )
                .increment(1);
            } else {
                let mut labels = Vec::with_capacity(self.metric_labels.len() + 3);
                labels.extend(self.metric_labels.iter().cloned());
                labels.push(::metrics::Label::new("host", host));
                labels.push(::metrics::Label::new("method", method));
                labels.push(::metrics::Label::new("outcome", outcome));
                ::metrics::counter!("huskarl.http.request", labels).increment(1);
            }

            result
        })
    }

    fn uses_mtls(&self) -> bool {
        self.inner.uses_mtls()
    }
}
