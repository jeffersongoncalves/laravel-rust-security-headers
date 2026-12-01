//! Baseline security headers for Laravel for Rust.
//!
//! Registering [`SecurityHeadersServiceProvider`] appends [`SecurityHeaders`] to the `web`
//! middleware group. Every response then gets the static headers, a Content Security Policy
//! (strict, first-party only by default, with a per-request `{nonce}`), and HSTS over HTTPS.

use std::sync::Arc;

use laravel::config::{Config, Env};
use laravel::container::Registrar;
use laravel::foundation::ServiceProvider;
use laravel::http::{Middleware, Next, Request, Response};
use laravel::view;

/// Content Security Policy settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Csp {
    pub enabled: bool,
    /// Emit `Content-Security-Policy-Report-Only` instead of the enforcing header.
    pub report_only: bool,
    pub report_uri: Option<String>,
    pub report_to: Option<String>,
    /// Ordered `(directive, sources)`. Empty sources = valueless directive
    /// (e.g. `upgrade-insecure-requests`). `{nonce}` becomes the request's nonce.
    pub directives: Vec<(String, String)>,
}

/// HTTP Strict Transport Security settings. Only sent over HTTPS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hsts {
    pub enabled: bool,
    pub max_age: u64,
    pub include_subdomains: bool,
    /// Near-irreversible once submitted to hstspreload.org — keep off unless every subdomain serves TLS.
    pub preload: bool,
    /// `APP_ENV` values where HSTS is never sent.
    pub exclude_environments: Vec<String>,
}

/// Package config. Override it in the application's `with_config`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityHeadersConfig {
    /// Static `(name, value)` headers. A `None` value skips that header.
    pub headers: Vec<(String, Option<String>)>,
    pub csp: Csp,
    pub hsts: Hsts,
}

fn pairs<T: From<&'static str>>(items: &[(&'static str, &'static str)]) -> Vec<(String, T)> {
    items
        .iter()
        .map(|(name, value)| ((*name).to_owned(), T::from(value)))
        .collect()
}

impl Default for SecurityHeadersConfig {
    fn default() -> Self {
        Self {
            headers: pairs::<String>(&[
                ("X-Content-Type-Options", "nosniff"),
                ("X-Frame-Options", "SAMEORIGIN"),
                ("Referrer-Policy", "strict-origin-when-cross-origin"),
                (
                    "Permissions-Policy",
                    "camera=(), microphone=(), geolocation=(), payment=(), usb=(), browsing-topics=()",
                ),
                ("Cross-Origin-Opener-Policy", "same-origin-allow-popups"),
                ("X-Permitted-Cross-Domain-Policies", "none"),
            ])
            .into_iter()
            .map(|(name, value)| (name, Some(value)))
            .collect(),
            csp: Csp {
                enabled: true,
                report_only: false,
                report_uri: None,
                report_to: None,
                directives: pairs(&[
                    ("default-src", "'self'"),
                    ("script-src", "'self'"),
                    ("style-src", "'self'"),
                    ("img-src", "'self' data:"),
                    ("object-src", "'none'"),
                    ("base-uri", "'self'"),
                    ("form-action", "'self'"),
                    ("frame-ancestors", "'self'"),
                ]),
            },
            hsts: Hsts {
                enabled: true,
                max_age: 31_536_000,
                include_subdomains: true,
                preload: false,
                exclude_environments: vec!["local".into()],
            },
        }
    }
}

/// Strip CR/LF so a config value can't split the response headers.
fn clean(value: &str) -> String {
    value.replace(['\r', '\n'], "")
}

/// The CSP header value, or `None` when disabled or empty.
#[must_use]
pub fn content_security_policy(csp: &Csp, nonce: Option<&str>) -> Option<String> {
    if !csp.enabled {
        return None;
    }
    let mut directives: Vec<String> = csp
        .directives
        .iter()
        .map(|(directive, sources)| {
            let sources = sources.trim();
            if sources.is_empty() {
                clean(directive)
            } else {
                let sources = nonce.map_or_else(
                    || sources.to_owned(),
                    |nonce| sources.replace("{nonce}", nonce),
                );
                clean(&format!("{directive} {sources}"))
            }
        })
        .collect();
    for (name, value) in [
        ("report-uri", &csp.report_uri),
        ("report-to", &csp.report_to),
    ] {
        if let Some(value) = value.as_deref().filter(|value| !value.is_empty()) {
            directives.push(format!("{name} {}", clean(value)));
        }
    }
    (!directives.is_empty()).then(|| directives.join("; "))
}

/// The HSTS header value, or `None` off HTTPS, in excluded environments, or when disabled.
#[must_use]
pub fn strict_transport_security(hsts: &Hsts, secure: bool, environment: &str) -> Option<String> {
    if !hsts.enabled
        || !secure
        || hsts
            .exclude_environments
            .iter()
            .any(|env| env == environment)
    {
        return None;
    }
    let mut value = format!("max-age={}", hsts.max_age);
    if hsts.include_subdomains {
        value.push_str("; includeSubDomains");
    }
    if hsts.preload {
        value.push_str("; preload");
    }
    Some(value)
}

/// Stamps the configured headers on every response it wraps.
#[derive(Clone)]
pub struct SecurityHeaders {
    config: Arc<SecurityHeadersConfig>,
    environment: String,
}

impl SecurityHeaders {
    #[must_use]
    pub fn new(config: SecurityHeadersConfig, environment: impl Into<String>) -> Self {
        Self {
            config: Arc::new(config),
            environment: environment.into(),
        }
    }
}

impl Middleware for SecurityHeaders {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        // Fresh nonce per request: Vite tags and `{{ csp_nonce() }}` carry the same value.
        view::use_csp_nonce(laravel::str::random(32));
        let secure = request.is_secure();

        let mut response = next.run(request).await;

        for (name, value) in &self.config.headers {
            if let Some(value) = value {
                response = response.with_header(name.as_str(), clean(value));
            }
        }
        // Read after the response is built, so a nonce restored downstream (page cache) wins.
        let nonce = view::csp_nonce();
        if let Some(csp) = content_security_policy(&self.config.csp, nonce.as_deref()) {
            let header = if self.config.csp.report_only {
                "Content-Security-Policy-Report-Only"
            } else {
                "Content-Security-Policy"
            };
            response = response.with_header(header, csp);
        }
        if let Some(hsts) = strict_transport_security(&self.config.hsts, secure, &self.environment)
        {
            response = response.with_header("Strict-Transport-Security", hsts);
        }
        Ok(response)
    }
}

/// Sets the default [`SecurityHeadersConfig`] and appends [`SecurityHeaders`] to the `web` group.
pub struct SecurityHeadersServiceProvider;

impl ServiceProvider for SecurityHeadersServiceProvider {
    fn config(&self, config: &mut Config, _env: &Env) {
        config.set(SecurityHeadersConfig::default());
    }

    fn register(&self, app: &mut Registrar) {
        let middleware = SecurityHeaders::new(
            app.config().section::<SecurityHeadersConfig>().clone(),
            app.config().app.env.as_str(),
        );
        app.middleware().web(move |web| {
            web.append(middleware);
        });
    }
}
