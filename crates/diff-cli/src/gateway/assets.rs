//! Embedded static SPA assets served by the localhost gateway.
//!
//! Assets are compiled into the binary with [`include_str!`] and exposed only
//! through an exact-match allowlist. Any other path — including traversal
//! attempts such as `..`, percent-encoded dots, or backslashes — returns
//! [`None`] from [`serve_asset`].

#![forbid(unsafe_code)]
#![warn(missing_docs)]

/// The embedded `index.html` shell for the gateway single-page application.
pub const INDEX_HTML: &str = include_str!("../../assets/gateway/index.html");

/// The embedded stylesheet for the gateway single-page application.
pub const APP_CSS: &str = include_str!("../../assets/gateway/app.css");

/// The embedded JavaScript bundle for the gateway single-page application.
pub const APP_JS: &str = include_str!("../../assets/gateway/app.js");

/// Resolves an exact request path to a static asset and its content type.
///
/// Only the literal paths `"/"`, `"/assets/app.css"`, and `"/assets/app.js"`
/// are accepted. Exact string matching means path-traversal payloads and any
/// unknown path automatically resolve to `None`.
pub fn serve_asset(path: &str) -> Option<(&'static str, &'static str)> {
    match path {
        "/" => Some(("text/html; charset=utf-8", INDEX_HTML)),
        "/assets/app.css" => Some(("text/css; charset=utf-8", APP_CSS)),
        "/assets/app.js" => Some(("application/javascript; charset=utf-8", APP_JS)),
        _ => None,
    }
}
