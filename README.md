![Laravel Rust Security Headers](banners/laravel-rust-security-headers.png)

# Laravel Rust Security Headers

[![Release](https://img.shields.io/github/v/release/jeffersongoncalves/laravel-rust-security-headers?style=flat-square)](https://github.com/jeffersongoncalves/laravel-rust-security-headers/releases)
[![Tests](https://img.shields.io/github/actions/workflow/status/jeffersongoncalves/laravel-rust-security-headers/tests.yml?branch=main&label=tests&style=flat-square)](https://github.com/jeffersongoncalves/laravel-rust-security-headers/actions/workflows/tests.yml)
[![License](https://img.shields.io/github/license/jeffersongoncalves/laravel-rust-security-headers?style=flat-square)](LICENSE.md)

Baseline security headers for [Laravel for Rust](https://laravel.com/rust): a strict **Content Security Policy** with a per-request **nonce**, **HSTS** over HTTPS, and the usual hardening headers.

Rust port of [jeffersongoncalves/laravel-security-headers](https://github.com/jeffersongoncalves/laravel-security-headers).

> Laravel for Rust is in beta (0.x). This crate follows it and may break with it until 1.0.

## Installation

```toml
[dependencies]
laravel-rust-security-headers = { git = "https://github.com/jeffersongoncalves/laravel-rust-security-headers" }
```

Register the provider in `src/app.rs`. It appends the `SecurityHeaders` middleware to the `web` group:

```rust
Application::configure()
    .with_providers(|providers| {
        providers.add(laravel_rust_security_headers::SecurityHeadersServiceProvider);
    })
```

To use it elsewhere instead, remove it from `web` and append it where you want it:

```rust
use laravel_rust_security_headers::SecurityHeaders;

.with_middleware(|middleware, _| {
    middleware.web(|web| { web.remove::<SecurityHeaders>(); });
})
```

## Defaults

| Header | Value |
|---|---|
| `X-Content-Type-Options` | `nosniff` |
| `X-Frame-Options` | `SAMEORIGIN` |
| `Referrer-Policy` | `strict-origin-when-cross-origin` |
| `Permissions-Policy` | `camera=(), microphone=(), geolocation=(), payment=(), usb=(), browsing-topics=()` |
| `Cross-Origin-Opener-Policy` | `same-origin-allow-popups` |
| `X-Permitted-Cross-Domain-Policies` | `none` |
| `Content-Security-Policy` | `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'self'` |
| `Strict-Transport-Security` | `max-age=31536000; includeSubDomains` — HTTPS only, never when `APP_ENV=local` |

The default CSP is strict and first-party only, so it's a real XSS backstop.

## Configuration

Override `SecurityHeadersConfig` in the application's config:

```rust
use laravel_rust_security_headers::SecurityHeadersConfig;

.with_config(|config, _| {
    let headers = config.section_mut::<SecurityHeadersConfig>();

    // Inline scripts with a per-request nonce.
    headers.csp.directives.retain(|(name, _)| name != "script-src");
    headers.csp.directives.push(("script-src".into(), "'self' 'nonce-{nonce}'".into()));

    // Collect violations without enforcing.
    headers.csp.report_only = true;
    headers.csp.report_uri = Some("https://example.com/csp-report".into());

    // Skip a static header.
    headers.headers.retain(|(name, _)| name != "X-Frame-Options");
})
```

`{nonce}` is replaced with a fresh value on every request. The same value goes to `laravel::view::use_csp_nonce`, so Vite tags carry it and templates read it with `{{ csp_nonce() }}`:

```html
<script nonce="{{ csp_nonce() }}">/* ... */</script>
```

A directive with empty sources is emitted bare (e.g. `("upgrade-insecure-requests".into(), String::new())`). CR/LF are stripped from every value, so a config value can't split the response headers.

`hsts.preload` defaults to `false`: submitting to hstspreload.org is a near-irreversible commitment for the apex and every subdomain.

## Testing

```bash
cargo test
```

## License

The MIT License (MIT). See [LICENSE](LICENSE.md).
