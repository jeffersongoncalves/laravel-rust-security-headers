use laravel::Application;
use laravel::config::Env;
use laravel::testing::MakesHttpRequests;
use laravel_rust_security_headers::{
    Csp, Hsts, SecurityHeadersConfig, SecurityHeadersServiceProvider, content_security_policy,
    strict_transport_security,
};

fn app(configure: impl Fn(&mut SecurityHeadersConfig) + Send + Sync + 'static) -> Application {
    // The web group encrypts cookies, so it needs a key.
    let mut env = Env::default();
    env.set(vec![(
        "APP_KEY".into(),
        "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
    )]);
    Application::configure()
        .replace_env(env)
        .with_providers(|providers| {
            providers.add(SecurityHeadersServiceProvider);
        })
        .with_config(move |config, _| configure(config.section_mut::<SecurityHeadersConfig>()))
        .with_routing(|route, _| {
            route.web(|route| {
                route.get("/", || async { "home" });
                route.get("/nonce", || async {
                    laravel::view::csp_nonce().unwrap_or_default()
                });
            });
        })
        .create()
}

#[test]
fn builds_the_default_strict_policy() {
    let csp = SecurityHeadersConfig::default().csp;
    assert_eq!(
        content_security_policy(&csp, None).unwrap(),
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; \
         object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'self'"
    );
}

#[test]
fn substitutes_the_nonce_and_appends_reporting_and_valueless_directives() {
    let csp = Csp {
        enabled: true,
        report_only: false,
        report_uri: Some("https://r.example/csp\r\nX-Evil: 1".into()),
        report_to: Some("csp".into()),
        directives: vec![
            ("script-src".into(), "'self' 'nonce-{nonce}'".into()),
            ("upgrade-insecure-requests".into(), String::new()),
        ],
    };
    assert_eq!(
        content_security_policy(&csp, Some("abc")).unwrap(),
        "script-src 'self' 'nonce-abc'; upgrade-insecure-requests; \
         report-uri https://r.example/cspX-Evil: 1; report-to csp"
    );
    assert!(
        content_security_policy(
            &Csp {
                enabled: false,
                ..csp
            },
            None
        )
        .is_none()
    );
}

#[test]
fn hsts_only_over_https_outside_excluded_environments() {
    let hsts = Hsts {
        preload: true,
        ..SecurityHeadersConfig::default().hsts
    };
    assert_eq!(
        strict_transport_security(&hsts, true, "production").unwrap(),
        "max-age=31536000; includeSubDomains; preload"
    );
    assert!(strict_transport_security(&hsts, false, "production").is_none());
    assert!(strict_transport_security(&hsts, true, "local").is_none());
}

#[tokio::test]
async fn middleware_stamps_headers_on_web_responses() {
    let app = app(|config| {
        config.headers.push(("X-Frame-Options".into(), None));
        config
            .csp
            .directives
            .push(("script-src".into(), "'nonce-{nonce}'".into()));
    });

    let response = app.get("https://localhost/").await;
    response
        .assert_ok()
        .assert_header("x-content-type-options", "nosniff")
        .assert_header(
            "strict-transport-security",
            "max-age=31536000; includeSubDomains",
        );
    let csp = response.header("content-security-policy").unwrap();
    assert!(csp.starts_with("default-src 'self'"));
    assert!(csp.contains("'nonce-") && !csp.contains("{nonce}"));

    let plain = app.get("http://localhost/").await;
    assert!(plain.header("strict-transport-security").is_none());
}

#[tokio::test]
async fn header_nonce_matches_the_view_nonce() {
    let app = app(|config| {
        config.csp.directives = vec![("script-src".into(), "'nonce-{nonce}'".into())];
        config.csp.report_only = true;
    });

    let response = app.get("/nonce").await;
    let nonce = response.text();
    assert_eq!(nonce.len(), 32);
    response.assert_header(
        "content-security-policy-report-only",
        &format!("script-src 'nonce-{nonce}'"),
    );
}
