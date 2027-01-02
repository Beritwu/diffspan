//! Localhost gateway runtime for DiffSpan.
//!
//! The gateway binds only to the literal IPv4 loopback address, serves the
//! local HTTP API, and optionally advertises a redacted runtime descriptor in
//! a state directory.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::collections::HashSet;
use std::fmt;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// HTTP request and response primitives for the localhost gateway.
pub mod api;

/// Embedded static SPA assets served by the localhost gateway.
pub mod assets;

/// Minimal HTTP wire protocol support for the localhost gateway.
pub mod http;

/// Loopback-only authorization and path-safety helpers.
pub mod security;

/// Write-back support for gateway review sessions.
pub mod writeback;

/// Schema version written to the gateway runtime descriptor.
pub const GATEWAY_RUNTIME_SCHEMA_VERSION: &str = "diffspan-gateway-runtime/1";

/// File name of the gateway runtime descriptor inside the state directory.
pub const GATEWAY_RUNTIME_FILE_NAME: &str = "gateway_runtime.json";

/// Internal session identifier used for one-time home-page bootstrap tickets.
pub const BOOTSTRAP_SESSION_ID: &str = "__diffspan_home__";

/// Default maximum time, in milliseconds, to wait for in-flight requests to drain during shutdown.
pub const DEFAULT_SHUTDOWN_DRAIN_TIMEOUT_MS: u64 = 15_000;

/// Maximum number of concurrent HTTP worker threads.
const MAX_WORKERS: usize = 8;

/// Configuration for a localhost gateway instance.
#[derive(Debug, Clone)]
pub struct GatewayConfig {
    /// Loopback host to bind; only the literal `127.0.0.1` is accepted.
    pub host: String,
    /// TCP port to bind; `0` lets the operating system choose an ephemeral port.
    pub port: u16,
    /// Root directories exposed through the gateway.
    pub roots: Vec<PathBuf>,
    /// Optional directory used for runtime state and review tickets.
    pub state_dir: Option<PathBuf>,
    /// Session lifetime, in seconds.
    pub session_ttl_secs: u64,
    /// Whether browser opening should be suppressed.
    pub no_open: bool,
    /// Whether startup details should be printed as a single JSON line.
    pub print_url_json: bool,
    /// Optional validated review-session identifier.
    pub review_session: Option<String>,
    /// Maximum time, in milliseconds, to wait for in-flight requests to finish during shutdown.
    pub shutdown_drain_timeout_ms: u64,
    /// Optional override for confirmation-token TTL, in seconds, intended for integration tests.
    pub confirm_ttl_secs_override: Option<u64>,
}

impl GatewayConfig {
    /// Creates a configuration with loopback defaults for the supplied roots.
    pub fn new(roots: Vec<PathBuf>) -> Self {
        Self {
            host: "127.0.0.1".to_owned(),
            port: 0,
            roots,
            state_dir: None,
            session_ttl_secs: security::DEFAULT_SESSION_TTL_SECS,
            no_open: false,
            print_url_json: false,
            review_session: None,
            shutdown_drain_timeout_ms: DEFAULT_SHUTDOWN_DRAIN_TIMEOUT_MS,
            confirm_ttl_secs_override: None,
        }
    }

    /// Sets the maximum time, in milliseconds, to wait for in-flight requests during shutdown.
    pub fn with_shutdown_drain_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.shutdown_drain_timeout_ms = timeout_ms;
        self
    }

    /// Overrides the confirmation-token TTL, in seconds, for integration tests.
    pub fn with_confirm_ttl_secs_for_test(mut self, ttl_secs: u64) -> Self {
        self.confirm_ttl_secs_override = Some(ttl_secs);
        self
    }
}

/// Redacted, user-facing gateway error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayError {
    /// Stable machine-readable error code.
    pub code: &'static str,
    /// Redacted human-readable message that never contains filesystem paths.
    pub message: String,
    /// Process exit code associated with the error.
    pub exit_code: u8,
}

impl GatewayError {
    fn new(code: &'static str, message: impl Into<String>, exit_code: u8) -> Self {
        Self {
            code,
            message: message.into(),
            exit_code,
        }
    }
}

impl fmt::Display for GatewayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({})", self.message, self.code)
    }
}

impl std::error::Error for GatewayError {}

/// Running localhost gateway and its background accept loop.
pub struct GatewayHandle {
    bound_addr: SocketAddr,
    session_token: String,
    security: Arc<security::SecurityContext>,
    shutdown_flag: Arc<AtomicBool>,
    worker_tracker: Arc<(Mutex<usize>, Condvar)>,
    accept_thread: Option<JoinHandle<()>>,
    runtime_file: Option<PathBuf>,
    shutdown_drain_timeout_ms: u64,
    timed_out_remaining: Option<usize>,
}

impl GatewayHandle {
    /// Returns the actual bound loopback socket address.
    pub fn bound_addr(&self) -> SocketAddr {
        self.bound_addr
    }

    /// Returns the actual bound TCP port.
    pub fn bound_port(&self) -> u16 {
        self.bound_addr.port()
    }

    /// Returns the gateway root URL.
    pub fn url(&self) -> String {
        let port = self.bound_addr.port();
        format!("http://127.0.0.1:{port}/")
    }

    /// Returns the session token required by the gateway API.
    pub fn session_token(&self) -> &str {
        &self.session_token
    }

    /// Returns the shared security context used by request handlers.
    pub fn security(&self) -> &Arc<security::SecurityContext> {
        &self.security
    }

    /// Issues a review URL ticket bound to the supplied session identifier.
    pub fn issue_review_ticket(&self, session_id: &str) -> String {
        let ticket = self.security.review_tickets.issue(session_id);
        let port = self.bound_addr.port();
        format!("http://127.0.0.1:{port}/review?ticket={ticket}")
    }

    /// Issues a one-time bootstrap URL that sets the session cookie and redirects to `/`.
    pub fn issue_bootstrap_url(&self) -> String {
        self.issue_review_ticket(BOOTSTRAP_SESSION_ID)
    }

    /// Stops the gateway, joins the accept loop, and removes its runtime file.
    pub fn shutdown(mut self) {
        let _ = self.shutdown_inner();
    }

    /// Stops the gateway and reports whether all in-flight requests drained.
    ///
    /// The accept loop is joined and shutdown waits up to
    /// `shutdown_drain_timeout_ms` for in-flight requests to finish. The
    /// runtime descriptor is removed only when every request has drained. On
    /// timeout the descriptor is preserved and `Err(remaining)` is returned,
    /// where `remaining` is the number of still-active requests.
    pub fn shutdown_checked(mut self) -> Result<(), usize> {
        self.shutdown_inner()
    }

    /// Returns whether a shutdown has been requested.
    pub fn is_shutdown(&self) -> bool {
        self.shutdown_flag.load(Ordering::Acquire)
    }

    /// Requests gateway shutdown without joining the accept loop.
    pub fn request_shutdown(&self) {
        self.shutdown_flag.store(true, Ordering::Release);
        let _ = TcpStream::connect_timeout(&self.bound_addr, Duration::from_millis(50));
    }

    fn shutdown_inner(&mut self) -> Result<(), usize> {
        if let Some(remaining) = self.timed_out_remaining {
            return Err(remaining);
        }
        self.shutdown_flag.store(true, Ordering::Release);
        if let Some(thread) = self.accept_thread.take() {
            let _ = TcpStream::connect_timeout(&self.bound_addr, Duration::from_millis(100));
            let _ = thread.join();
        }
        let remaining_after_drain = {
            let (lock, cvar) = &*self.worker_tracker;
            let mut active = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            let deadline = Instant::now() + Duration::from_millis(self.shutdown_drain_timeout_ms);
            while *active > 0 {
                let now = Instant::now();
                if now >= deadline {
                    break;
                }
                let remaining = deadline.saturating_duration_since(now);
                let slice = remaining.min(Duration::from_millis(100));
                let (guard, _timeout) = cvar
                    .wait_timeout(active, slice)
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                active = guard;
            }
            *active
        };
        if remaining_after_drain > 0 {
            self.timed_out_remaining = Some(remaining_after_drain);
            eprintln!(
                "diffspan gateway: shutdown timed out with {remaining_after_drain} in-flight request(s); runtime state preserved"
            );
            return Err(remaining_after_drain);
        }
        if let Some(path) = self.runtime_file.take() {
            remove_runtime_file(&path);
        }
        Ok(())
    }
}

impl Drop for GatewayHandle {
    fn drop(&mut self) {
        let _ = self.shutdown_inner();
    }
}

/// Validates configuration, binds the loopback listener, and starts the gateway.
pub fn bind_gateway(config: GatewayConfig) -> Result<GatewayHandle, GatewayError> {
    security::validate_loopback_host(&config.host).map_err(|_| {
        GatewayError::new(
            "invalid_host",
            "gateway host must be the loopback address 127.0.0.1",
            2,
        )
    })?;
    if config.host != "127.0.0.1" {
        return Err(GatewayError::new(
            "invalid_host",
            "gateway host must be the loopback address 127.0.0.1",
            2,
        ));
    }
    if !(security::MIN_SESSION_TTL_SECS..=security::MAX_SESSION_TTL_SECS)
        .contains(&config.session_ttl_secs)
    {
        return Err(GatewayError::new(
            "invalid_session_ttl",
            "session TTL is outside the permitted range",
            2,
        ));
    }
    if config.roots.is_empty() {
        return Err(GatewayError::new(
            "missing_root",
            "at least one root directory is required",
            2,
        ));
    }

    let _browser_open_suppressed = config.no_open;
    let mut canonical_roots = Vec::with_capacity(config.roots.len());
    let mut seen_roots = HashSet::new();
    for root in &config.roots {
        security::check_no_symlink_or_reparse_ancestors(root).map_err(|_| {
            GatewayError::new(
                "invalid_root",
                "root path contains a symlink or reparse point",
                2,
            )
        })?;
        let metadata = fs::symlink_metadata(root).map_err(|_| {
            GatewayError::new("invalid_root", "root directory is not accessible", 2)
        })?;
        if security::is_symlink_or_reparse(&metadata) || !metadata.is_dir() {
            return Err(GatewayError::new(
                "invalid_root",
                "root must be a real directory",
                2,
            ));
        }
        let canonical = fs::canonicalize(root).map_err(|_| {
            GatewayError::new("invalid_root", "root directory cannot be resolved", 2)
        })?;
        let key = security::normalize_root_key(&canonical);
        if seen_roots.insert(key) {
            canonical_roots.push(canonical);
        }
    }

    if let Some(state_dir) = config.state_dir.as_deref() {
        validate_state_dir_if_present(state_dir)?;
    }

    if let Some(session_id) = config.review_session.as_deref() {
        if diff_mcp::canvas_session::validate_session_id(session_id).is_err() {
            return Err(GatewayError::new(
                "invalid_review_session",
                "review session identifier is invalid",
                2,
            ));
        }
    }

    let session_token = security::generate_token_hex();
    let bind_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, config.port));
    let listener = TcpListener::bind(bind_addr)
        .map_err(|_| GatewayError::new("bind_failed", "unable to bind gateway listener", 1))?;
    listener
        .set_nonblocking(true)
        .map_err(|_| GatewayError::new("bind_failed", "unable to configure gateway listener", 1))?;
    let bound_addr = listener.local_addr().map_err(|_| {
        GatewayError::new(
            "bind_failed",
            "unable to determine gateway listener address",
            1,
        )
    })?;

    let mut ctx = security::SecurityContext::new(
        bound_addr.port(),
        session_token.clone(),
        config.session_ttl_secs,
        canonical_roots,
        config.state_dir.clone(),
    );
    if let Some(ttl_secs) = config.confirm_ttl_secs_override {
        ctx = ctx.with_confirm_ttl_secs_for_test(ttl_secs);
    }
    let security_ctx = Arc::new(ctx);
    let runtime_file = match config.state_dir.as_deref() {
        Some(state_dir) => Some(prepare_runtime_state(state_dir, bound_addr.port())?),
        None => None,
    };

    let shutdown_flag = Arc::new(AtomicBool::new(false));
    let shutdown_for_accept = Arc::clone(&shutdown_flag);
    let security_for_accept = Arc::clone(&security_ctx);
    let worker_tracker = Arc::new((Mutex::new(0usize), Condvar::new()));
    let worker_tracker_for_accept = Arc::clone(&worker_tracker);
    let accept_thread = match thread::Builder::new()
        .name("diffspan-gateway-accept".to_owned())
        .spawn(move || {
            accept_loop(
                listener,
                security_for_accept,
                shutdown_for_accept,
                worker_tracker_for_accept,
            )
        }) {
        Ok(handle) => handle,
        Err(_) => {
            if let Some(path) = runtime_file.as_ref() {
                remove_runtime_file(path);
            }
            return Err(GatewayError::new(
                "thread_spawn_failed",
                "unable to start gateway accept loop",
                1,
            ));
        }
    };

    Ok(GatewayHandle {
        bound_addr,
        session_token,
        security: security_ctx,
        shutdown_flag,
        worker_tracker,
        accept_thread: Some(accept_thread),
        runtime_file,
        shutdown_drain_timeout_ms: config.shutdown_drain_timeout_ms,
        timed_out_remaining: None,
    })
}

fn validate_state_dir_if_present(state_dir: &Path) -> Result<(), GatewayError> {
    security::validate_existing_owner_only_dir(state_dir)
        .map_err(|message| GatewayError::new("invalid_state_dir", message, 2))
}

fn prepare_runtime_state(state_dir: &Path, port: u16) -> Result<PathBuf, GatewayError> {
    ensure_real_dir_created(state_dir)?;
    let ticket_dir = state_dir.join("gateway_tickets");
    ensure_real_dir_created(&ticket_dir)?;

    let runtime_path = state_dir.join(GATEWAY_RUNTIME_FILE_NAME);
    match fs::symlink_metadata(&runtime_path) {
        Ok(metadata) => {
            if security::is_symlink_or_reparse(&metadata) || !metadata.is_file() {
                return Err(GatewayError::new(
                    "invalid_runtime_file",
                    "gateway runtime path is not a regular file",
                    2,
                ));
            }
            remove_runtime_file(&runtime_path);
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(_) => return Err(runtime_io_error()),
    }

    let pid = std::process::id();
    let started_unix_ms = security::now_unix_ms();
    let payload = format!(
        "{{\"schema_version\":\"{GATEWAY_RUNTIME_SCHEMA_VERSION}\",\"pid\":{pid},\"port\":{port},\"started_unix_ms\":{started_unix_ms},\"ticket_dir\":\"gateway_tickets\"}}"
    );
    write_file_atomic(&runtime_path, payload.as_bytes())?;

    if diff_sdk::dsvault_container::restrict_owner_only_permissions(&runtime_path).is_err() {
        remove_runtime_file(&runtime_path);
        return Err(GatewayError::new(
            "runtime_permissions_failed",
            "unable to restrict gateway runtime file permissions",
            1,
        ));
    }

    Ok(runtime_path)
}

fn ensure_real_dir_created(path: &Path) -> Result<(), GatewayError> {
    security::ensure_owner_only_dir(path)
        .map_err(|message| GatewayError::new("invalid_state_dir", message, 2))
}

#[cfg(windows)]
trait WindowsSidValue {
    fn into_windows_sid_string(self) -> Option<String>;
}

#[cfg(windows)]
impl WindowsSidValue for String {
    fn into_windows_sid_string(self) -> Option<String> {
        Some(self)
    }
}

#[cfg(windows)]
impl WindowsSidValue for &str {
    fn into_windows_sid_string(self) -> Option<String> {
        Some(self.to_owned())
    }
}

#[cfg(windows)]
impl WindowsSidValue for &String {
    fn into_windows_sid_string(self) -> Option<String> {
        Some(self.clone())
    }
}

#[cfg(windows)]
impl WindowsSidValue for std::ffi::OsString {
    fn into_windows_sid_string(self) -> Option<String> {
        Some(self.to_string_lossy().into_owned())
    }
}

#[cfg(windows)]
impl<'a> WindowsSidValue for std::borrow::Cow<'a, str> {
    fn into_windows_sid_string(self) -> Option<String> {
        Some(self.into_owned())
    }
}

#[cfg(windows)]
impl<T: WindowsSidValue> WindowsSidValue for Option<T> {
    fn into_windows_sid_string(self) -> Option<String> {
        self.and_then(|value| value.into_windows_sid_string())
    }
}

#[cfg(windows)]
impl<T: WindowsSidValue, E> WindowsSidValue for Result<T, E> {
    fn into_windows_sid_string(self) -> Option<String> {
        self.ok().and_then(|value| value.into_windows_sid_string())
    }
}

#[cfg(windows)]
trait WindowsPathArgValue {
    fn into_windows_path_arg(self) -> Option<std::ffi::OsString>;
}

#[cfg(windows)]
impl WindowsPathArgValue for std::ffi::OsString {
    fn into_windows_path_arg(self) -> Option<std::ffi::OsString> {
        Some(self)
    }
}

#[cfg(windows)]
impl WindowsPathArgValue for String {
    fn into_windows_path_arg(self) -> Option<std::ffi::OsString> {
        Some(std::ffi::OsString::from(self))
    }
}

#[cfg(windows)]
impl WindowsPathArgValue for &str {
    fn into_windows_path_arg(self) -> Option<std::ffi::OsString> {
        Some(std::ffi::OsString::from(self))
    }
}

#[cfg(windows)]
impl WindowsPathArgValue for &String {
    fn into_windows_path_arg(self) -> Option<std::ffi::OsString> {
        Some(std::ffi::OsString::from(self.as_str()))
    }
}

#[cfg(windows)]
impl WindowsPathArgValue for PathBuf {
    fn into_windows_path_arg(self) -> Option<std::ffi::OsString> {
        Some(self.into_os_string())
    }
}

#[cfg(windows)]
impl WindowsPathArgValue for &Path {
    fn into_windows_path_arg(self) -> Option<std::ffi::OsString> {
        Some(self.as_os_str().to_os_string())
    }
}

#[cfg(windows)]
impl<'a> WindowsPathArgValue for std::borrow::Cow<'a, str> {
    fn into_windows_path_arg(self) -> Option<std::ffi::OsString> {
        Some(std::ffi::OsString::from(self.into_owned()))
    }
}

#[cfg(windows)]
impl<T: WindowsPathArgValue> WindowsPathArgValue for Option<T> {
    fn into_windows_path_arg(self) -> Option<std::ffi::OsString> {
        self.and_then(|value| value.into_windows_path_arg())
    }
}

#[cfg(windows)]
impl<T: WindowsPathArgValue, E> WindowsPathArgValue for Result<T, E> {
    fn into_windows_path_arg(self) -> Option<std::ffi::OsString> {
        self.ok().and_then(|value| value.into_windows_path_arg())
    }
}

fn runtime_io_error() -> GatewayError {
    GatewayError::new(
        "runtime_io_error",
        "unable to write gateway runtime descriptor",
        1,
    )
}

fn write_file_atomic(path: &Path, bytes: &[u8]) -> Result<(), GatewayError> {
    let parent = path.parent().ok_or_else(runtime_io_error)?;
    let file_name = path.file_name().ok_or_else(runtime_io_error)?;

    let mut temp_name = std::ffi::OsString::from(".");
    temp_name.push(file_name);
    temp_name.push(format!(
        ".tmp-{}-{}",
        std::process::id(),
        security::generate_token_hex()
    ));
    let temp_path = parent.join(temp_name);

    let mut open_options = fs::OpenOptions::new();
    open_options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_options.mode(0o600);
    }
    let mut file = open_options
        .open(&temp_path)
        .map_err(|_| runtime_io_error())?;

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        use std::process::{Command, Stdio};

        let sid = match security::current_windows_sid().into_windows_sid_string() {
            Some(sid) => sid,
            None => {
                drop(file);
                let _ = fs::remove_file(&temp_path);
                return Err(runtime_io_error());
            }
        };
        let path_arg = match security::windows_path_arg(&temp_path).into_windows_path_arg() {
            Some(arg) => arg,
            None => {
                drop(file);
                let _ = fs::remove_file(&temp_path);
                return Err(runtime_io_error());
            }
        };
        let grant = format!("*{sid}:F");
        let acl_result = Command::new("icacls")
            .arg(&path_arg)
            .args(["/inheritance:r", "/grant:r"])
            .arg(&grant)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(0x0800_0000)
            .status();
        if !matches!(acl_result, Ok(status) if status.success()) {
            drop(file);
            let _ = fs::remove_file(&temp_path);
            return Err(runtime_io_error());
        }
    }

    let write_result = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    if write_result.is_err() {
        let _ = fs::remove_file(&temp_path);
        return Err(runtime_io_error());
    }

    if fs::rename(&temp_path, path).is_ok() {
        return Ok(());
    }

    let replaceable = match fs::symlink_metadata(path) {
        Ok(metadata) => !security::is_symlink_or_reparse(&metadata) && metadata.is_file(),
        Err(_) => false,
    };
    if replaceable && fs::remove_file(path).is_ok() && fs::rename(&temp_path, path).is_ok() {
        return Ok(());
    }

    let _ = fs::remove_file(&temp_path);
    Err(runtime_io_error())
}

fn remove_runtime_file(path: &Path) {
    let Ok(metadata) = fs::symlink_metadata(path) else {
        return;
    };
    if security::is_symlink_or_reparse(&metadata) || !metadata.is_file() {
        return;
    }
    let _ = fs::remove_file(path);
}

fn accept_loop(
    listener: TcpListener,
    security_ctx: Arc<security::SecurityContext>,
    shutdown_flag: Arc<AtomicBool>,
    worker_tracker: Arc<(Mutex<usize>, Condvar)>,
) {
    while !shutdown_flag.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((stream, _peer)) => {
                if shutdown_flag.load(Ordering::Acquire) {
                    break;
                }
                if stream.set_nonblocking(false).is_err() {
                    continue;
                }
                let Some(guard) = WorkerGuard::try_acquire(&worker_tracker) else {
                    continue;
                };
                let security_ctx = Arc::clone(&security_ctx);
                let shutdown_flag = Arc::clone(&shutdown_flag);
                let _ = thread::Builder::new()
                    .name("diffspan-gateway-worker".to_owned())
                    .spawn(move || {
                        let _guard = guard;
                        serve_connection(stream, security_ctx, shutdown_flag);
                    });
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(10));
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => {
                thread::sleep(Duration::from_millis(10));
            }
        }
    }
}

fn serve_connection(
    mut stream: TcpStream,
    security_ctx: Arc<security::SecurityContext>,
    shutdown_flag: Arc<AtomicBool>,
) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));

    let request = match http::read_http_request(&stream) {
        Ok(Some(request)) => request,
        Ok(None) => return,
        Err(response) => {
            http::write_http_response(&mut stream, &response);
            let _ = stream.flush();
            return;
        }
    };
    let response = dispatch_request(security_ctx.as_ref(), &request);
    let is_shutdown_ok = request.method == "POST"
        && request.path == "/api/session/shutdown"
        && response.status == 200;
    if is_shutdown_ok {
        shutdown_flag.store(true, Ordering::Release);
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, security_ctx.bound_port));
        let _ = TcpStream::connect_timeout(&addr, Duration::from_millis(50));
    }
    http::write_http_response(&mut stream, &response);
    let _ = stream.flush();
    drop(stream);
}

fn dispatch_request(
    sec: &security::SecurityContext,
    req: &http::HttpRequest,
) -> http::HttpResponse {
    if let Err((status, code, message)) = sec.validate_host_header(&req.headers) {
        return http::HttpResponse::error_json(status, code, message, Some(true));
    }
    if req.path == "/favicon.ico" {
        if let Err((status, code, message)) = sec.validate_origin_and_fetch_site(&req.headers) {
            return http::HttpResponse::error_json(status, code, message, Some(true));
        }
        if req.method != "GET" {
            return http::HttpResponse::error_json(
                405,
                "method_not_allowed",
                "method not allowed",
                Some(true),
            );
        }
        return http::HttpResponse::text(204, "No Content", "image/x-icon", "");
    }
    if req.path == "/" || req.path.starts_with("/assets/") {
        if let Err((status, code, message)) = sec.validate_origin_and_fetch_site(&req.headers) {
            return http::HttpResponse::error_json(status, code, message, Some(true));
        }
        if req.method != "GET" {
            return http::HttpResponse::error_json(
                405,
                "method_not_allowed",
                "method not allowed",
                Some(true),
            );
        }
        return match assets::serve_asset(req.path.as_str()) {
            Some((content_type, body)) => http::HttpResponse::text(200, "OK", content_type, body),
            None => http::HttpResponse::error_json(404, "not_found", "asset not found", Some(true)),
        };
    }
    let mut resp = api::handle_request(sec, req);
    if req.path == "/review" && resp.status == 303 {
        let bootstrap_location = format!("/#/review/{BOOTSTRAP_SESSION_ID}");
        let mut bootstrapped = false;
        for (name, value) in &mut resp.extra_headers {
            if name.eq_ignore_ascii_case("location") && *value == bootstrap_location {
                *value = "/".to_owned();
                bootstrapped = true;
            }
        }
        if bootstrapped {
            resp.extra_headers.push((
                "Set-Cookie".to_owned(),
                "ds_boot=1; Path=/; SameSite=Strict; Max-Age=60".to_owned(),
            ));
        }
    }
    resp
}

struct WorkerGuard {
    tracker: Arc<(Mutex<usize>, Condvar)>,
}

impl WorkerGuard {
    fn try_acquire(tracker: &Arc<(Mutex<usize>, Condvar)>) -> Option<Self> {
        let (lock, _cvar) = &**tracker;
        let mut active = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if *active >= MAX_WORKERS {
            return None;
        }
        *active += 1;
        Some(Self {
            tracker: Arc::clone(tracker),
        })
    }
}

impl Drop for WorkerGuard {
    fn drop(&mut self) {
        let (lock, cvar) = &*self.tracker;
        let mut active = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        *active = active.saturating_sub(1);
        cvar.notify_all();
    }
}

fn try_open_browser(url: &str) -> io::Result<()> {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        use std::process::{Command, Stdio};
        Command::new("cmd")
            .args(["/C", "start", "", url])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(0x0800_0000)
            .spawn()
            .map(|_| ())
    }
    #[cfg(target_os = "macos")]
    {
        use std::process::{Command, Stdio};
        Command::new("open")
            .arg(url)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map(|_| ())
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        use std::process::{Command, Stdio};
        Command::new("xdg-open")
            .arg(url)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map(|_| ())
    }
    #[cfg(not(any(target_os = "windows", unix)))]
    {
        let _ = url;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "browser launch unsupported",
        ))
    }
}

fn ci_env_is_truthy() -> bool {
    match std::env::var("CI") {
        Ok(value) => matches!(
            value.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes"
        ),
        Err(_) => false,
    }
}

/// Runs the subcommand identified by `cmd` with the given arguments.
pub fn run_subcommand(cmd: &str, args: &[String]) -> std::process::ExitCode {
    let mut roots: Vec<std::path::PathBuf> = Vec::new();
    let mut state_dir: Option<std::path::PathBuf> = None;
    let mut host = String::from("127.0.0.1");
    let mut port: u16 = 0;
    let mut no_open = cmd == "serve";
    let mut print_url_json = false;
    let mut session_ttl_secs: u64 = security::DEFAULT_SESSION_TTL_SECS;
    let mut review_session: Option<String> = None;
    let mut shutdown_on_stdin_eof = false;

    let mut index = 0;
    while index < args.len() {
        let flag = args[index].as_str();
        match flag {
            "--root" => {
                index += 1;
                match args.get(index) {
                    Some(value) => roots.push(std::path::PathBuf::from(value)),
                    None => {
                        eprintln!("diffspan {cmd}: --root requires a <dir> value");
                        return std::process::ExitCode::from(2);
                    }
                }
            }
            "--state-dir" => {
                index += 1;
                match args.get(index) {
                    Some(value) => state_dir = Some(std::path::PathBuf::from(value)),
                    None => {
                        eprintln!("diffspan {cmd}: --state-dir requires a <dir> value");
                        return std::process::ExitCode::from(2);
                    }
                }
            }
            "--host" => {
                index += 1;
                match args.get(index) {
                    Some(value) => host = value.clone(),
                    None => {
                        eprintln!("diffspan {cmd}: --host requires an <addr> value");
                        return std::process::ExitCode::from(2);
                    }
                }
            }
            "--port" => {
                index += 1;
                match args.get(index).and_then(|value| value.parse::<u16>().ok()) {
                    Some(value) => port = value,
                    None => {
                        eprintln!("diffspan {cmd}: --port requires a valid u16 value");
                        return std::process::ExitCode::from(2);
                    }
                }
            }
            "--no-open" => no_open = true,
            "--shutdown-on-stdin-eof" => shutdown_on_stdin_eof = true,
            "--print-url-json" => print_url_json = true,
            "--session-ttl-secs" => {
                index += 1;
                match args.get(index).and_then(|value| value.parse::<u64>().ok()) {
                    Some(value) => session_ttl_secs = value,
                    None => {
                        eprintln!("diffspan {cmd}: --session-ttl-secs requires a valid u64 value");
                        return std::process::ExitCode::from(2);
                    }
                }
            }
            "--review-session" => {
                index += 1;
                match args.get(index) {
                    Some(value) => review_session = Some(value.clone()),
                    None => {
                        eprintln!("diffspan {cmd}: --review-session requires an <id> value");
                        return std::process::ExitCode::from(2);
                    }
                }
            }
            "--help" | "-h" => {
                print_subcommand_usage(cmd);
                return std::process::ExitCode::SUCCESS;
            }
            other if other.starts_with('-') => {
                eprintln!("diffspan {cmd}: unknown option: {other}");
                return std::process::ExitCode::from(2);
            }
            _ => {
                eprintln!("diffspan {cmd}: unexpected positional argument");
                return std::process::ExitCode::from(2);
            }
        }
        index += 1;
    }

    if roots.is_empty() {
        eprintln!("diffspan {cmd}: at least one --root <dir> is required");
        return std::process::ExitCode::from(2);
    }

    if host != "127.0.0.1" {
        eprintln!("diffspan {cmd}: --host must be 127.0.0.1");
        return std::process::ExitCode::from(2);
    }

    let config = GatewayConfig {
        roots,
        state_dir,
        host,
        port,
        no_open,
        print_url_json,
        session_ttl_secs,
        review_session: review_session.clone(),
        shutdown_drain_timeout_ms: DEFAULT_SHUTDOWN_DRAIN_TIMEOUT_MS,
        confirm_ttl_secs_override: None,
    };

    let handle = match bind_gateway(config) {
        Ok(handle) => handle,
        Err(err) => {
            eprintln!("diffspan {cmd}: {}", err.message);
            return std::process::ExitCode::from(err.exit_code);
        }
    };

    let should_open_browser = cmd == "ui" && !no_open && !ci_env_is_truthy();

    if print_url_json {
        let mut payload = serde_json::json!({
            "ok": true,
            "host": "127.0.0.1",
            "port": handle.bound_port(),
            "url": handle.url(),
            "session_token": handle.session_token(),
            "pid": std::process::id(),
            "bootstrap_url": handle.issue_bootstrap_url(),
        });
        if let Some(sid) = review_session.as_deref() {
            payload["review_url"] = serde_json::json!(handle.issue_review_ticket(sid));
        }
        println!("{}", payload);
        let _ = io::stdout().flush();
        if should_open_browser {
            let browser_url = review_session
                .as_deref()
                .map(|sid| handle.issue_review_ticket(sid))
                .unwrap_or_else(|| handle.issue_bootstrap_url());
            if try_open_browser(&browser_url).is_err() {
                eprintln!("提示：未能自动打开浏览器，请复制打印出的链接手动打开。");
            }
        }
    } else {
        let open_url = review_session
            .as_deref()
            .map(|sid| handle.issue_review_ticket(sid))
            .unwrap_or_else(|| handle.issue_bootstrap_url());
        println!("DiffSpan 本地审阅台已启动：");
        println!("  监听地址：{}", handle.url());
        println!("  一次性打开链接：{open_url}");
        println!("  提示：传入 --no-open 可禁止自动打开浏览器，按 Ctrl+C 停止服务。");
        let _ = io::stdout().flush();
        if should_open_browser && try_open_browser(&open_url).is_err() {
            eprintln!("提示：未能自动打开浏览器，请复制上面的一次性打开链接手动打开。");
        }
    }

    if shutdown_on_stdin_eof {
        let stdin_shutdown_flag = Arc::clone(&handle.shutdown_flag);
        let stdin_bound_addr = handle.bound_addr;
        let _ = thread::Builder::new()
            .name("diffspan-gateway-stdin-eof".to_owned())
            .spawn(move || {
                let mut stdin = io::stdin();
                let mut buffer = [0u8; 256];
                loop {
                    match stdin.read(&mut buffer) {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                }
                stdin_shutdown_flag.store(true, Ordering::Release);
                let _ = TcpStream::connect_timeout(&stdin_bound_addr, Duration::from_millis(50));
            });
    }

    while !handle.is_shutdown() {
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    match handle.shutdown_checked() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(remaining) => {
            eprintln!(
                "diffspan {cmd}: shutdown timed out with {remaining} in-flight request(s); runtime state preserved"
            );
            std::process::ExitCode::from(3)
        }
    }
}

fn print_subcommand_usage(cmd: &str) {
    println!("Usage: diffspan {cmd} --root <dir> [--root <dir>]... [OPTIONS]");
    println!();
    println!("Options:");
    println!("  --root <dir>              Repository root to serve (repeatable, required)");
    println!("  --state-dir <dir>         Directory for gateway state");
    println!("  --host <addr>             Bind address (only 127.0.0.1 is supported)");
    println!("  --port <u16>              Bind port (0 picks an ephemeral port)");
    println!("  --no-open                 Do not open a browser");
    println!("  --shutdown-on-stdin-eof   Shut down when stdin reaches EOF");
    println!("  --print-url-json          Print connection info as compact JSON");
    println!("  --session-ttl-secs <u64>  Session lifetime in seconds");
    println!("  --review-session <id>     Attach a review-session ticket");
    println!("  -h, --help                Print this help");
}
