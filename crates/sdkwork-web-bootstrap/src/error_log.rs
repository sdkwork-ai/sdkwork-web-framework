//! Dedicated `ERROR`-level file sink for SDKWork Rust backends.
//!
//! stdout/stderr remains the primary stream (`RUNTIME_DIRECTORY_SPEC.md` §12),
//! and container/systemd collection keeps reading it. That stream, however,
//! mixes lifecycle, access, and failure records, so a single failure can only be
//! reconstructed by replaying everything. This module mirrors every `ERROR`
//! event into `<log-dir>/error.log`, with the same credential redaction as the
//! console layer, so the complete failure trail is inspectable in one file.
//!
//! Directory resolution, first match that can be created wins:
//!
//! 1. [`ErrorLogConfig::directory`] (explicit, operator-owned)
//! 2. `SDKWORK_<APPLICATION_CODE>_LOG_DIR`
//! 3. `SDKWORK_LOG_DIR` (deployment-wide override)
//! 4. Development builds: `~/.sdkwork/<application-code>/dev/logs`
//! 5. Release builds: `/var/log/sdkwork/<application-code>` (Linux),
//!    `%ProgramData%\sdkwork\<application-code>\Logs` (Windows),
//!    `/Library/Logs/sdkwork/<application-code>` (macOS)
//! 6. Disposable fallback: `<temp>/sdkwork/<application-code>/logs`
//!
//! `SDKWORK_ERROR_LOG_ENABLED=false` disables the sink. The file is written
//! synchronously per event: `ERROR` events are rare, and a buffered writer can
//! lose the final failure record when a process aborts.

use std::fmt;
use std::fs;
use std::path::PathBuf;

#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::path::Path;

use tracing::Subscriber;
use tracing_appender::rolling::{RollingFileAppender, Rotation};
use tracing_subscriber::filter::{Filtered, LevelFilter};
use tracing_subscriber::fmt::format::{Format, Full};
use tracing_subscriber::registry::LookupSpan;
use tracing_subscriber::Layer;

use crate::tracing_init::RedactingFormatFields;

/// File name of the dedicated error log inside the resolved directory.
pub const ERROR_LOG_FILE_NAME: &str = "error.log";

/// Deployment-wide log directory override shared by every SDKWork backend.
pub const SHARED_LOG_DIR_ENV: &str = "SDKWORK_LOG_DIR";

/// Set to `false`/`0`/`no`/`off` to disable the dedicated error log sink.
pub const ERROR_LOG_ENABLED_ENV: &str = "SDKWORK_ERROR_LOG_ENABLED";

const SERVICE_FALLBACK_CODE: &str = "sdkwork-service";

/// Configuration for the dedicated `ERROR` file sink.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ErrorLogConfig {
    /// Application code used for the log directory and the override env key,
    /// such as `api-gateway` or `sdkwork-api-cloud-gateway`.
    pub application_code: String,
    /// Explicit directory. When set, it is authoritative: a directory that
    /// cannot be created is a configuration error, not a fallback trigger.
    pub directory: Option<PathBuf>,
    /// File name inside the directory. Must be a plain file name.
    pub file_name: String,
    /// When false the sink is not installed.
    pub enabled: bool,
}

impl ErrorLogConfig {
    /// Builds a config for one application code with default file name.
    #[must_use]
    pub fn new(application_code: impl Into<String>) -> Self {
        Self {
            application_code: sanitize_application_code(&application_code.into()),
            directory: None,
            file_name: ERROR_LOG_FILE_NAME.to_owned(),
            enabled: true,
        }
    }

    /// Builds a config from the process environment.
    ///
    /// The application code is taken from `OTEL_SERVICE_NAME`, then from the
    /// current executable stem, so a standalone SDKWork backend needs no code
    /// change to obtain the sink.
    #[must_use]
    pub fn from_environment() -> Self {
        let mut config = Self::new(default_application_code());
        if environment_disables_error_log() {
            config.enabled = false;
        }
        config
    }

    /// Uses an explicit log directory.
    #[must_use]
    pub fn with_directory(mut self, directory: impl Into<PathBuf>) -> Self {
        self.directory = Some(directory.into());
        self
    }

    /// Uses an explicit file name.
    #[must_use]
    pub fn with_file_name(mut self, file_name: impl Into<String>) -> Self {
        self.file_name = file_name.into();
        self
    }

    /// Disables the sink.
    #[must_use]
    pub fn disabled(mut self) -> Self {
        self.enabled = false;
        self
    }
}

/// Failure that prevents the dedicated error log from being installed.
#[derive(Debug)]
pub enum ErrorLogError {
    /// The file name is not a plain file name.
    InvalidFileName {
        /// Rejected file name.
        file_name: String,
    },
    /// No candidate directory could be created.
    DirectoryUnavailable {
        /// Candidate directories and their creation errors.
        attempts: Vec<String>,
    },
    /// The rolling appender could not open the file.
    OpenFailed {
        /// Directory that was opened.
        directory: PathBuf,
        /// Underlying I/O error rendered as text (no secrets involved).
        detail: String,
    },
}

impl fmt::Display for ErrorLogError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidFileName { file_name } => {
                write!(formatter, "invalid error log file name `{file_name}`")
            }
            Self::DirectoryUnavailable { attempts } => write!(
                formatter,
                "no writable error log directory ({} attempted)",
                attempts.len()
            ),
            Self::OpenFailed { directory, detail } => {
                write!(
                    formatter,
                    "cannot open error log in {}: {detail}",
                    directory.display()
                )
            }
        }
    }
}

impl std::error::Error for ErrorLogError {}

/// Resolves the directory that holds the dedicated error log.
///
/// An explicit [`ErrorLogConfig::directory`] is authoritative. Otherwise every
/// candidate is created in order and the first writable one wins.
pub fn resolve_error_log_directory(config: &ErrorLogConfig) -> Result<PathBuf, ErrorLogError> {
    let candidates = candidate_directories(config);
    let explicit = config.directory.is_some();
    let mut attempts = Vec::with_capacity(candidates.len());
    for candidate in candidates {
        match fs::create_dir_all(&candidate) {
            Ok(()) => return Ok(candidate),
            Err(error) => {
                let detail = format!("{}: {error}", candidate.display());
                if explicit {
                    return Err(ErrorLogError::DirectoryUnavailable {
                        attempts: vec![detail],
                    });
                }
                attempts.push(detail);
            }
        }
    }
    Err(ErrorLogError::DirectoryUnavailable { attempts })
}

/// Builds the boxed `ERROR`-only file layer for the given subscriber.
///
/// The layer must be added while the subscriber under construction is still
/// [`Registry`], i.e. immediately after `tracing_subscriber::registry()`, so the
/// boxed layer and the composed subscriber share the same type parameter.
pub fn build_error_log_layer<S>(
    config: &ErrorLogConfig,
) -> Result<Option<Box<dyn Layer<S> + Send + Sync>>, ErrorLogError>
where
    S: Subscriber + for<'span> LookupSpan<'span>,
{
    if !config.enabled {
        return Ok(None);
    }
    validate_file_name(&config.file_name)?;
    let directory = resolve_error_log_directory(config)?;
    let appender = RollingFileAppender::builder()
        .rotation(Rotation::NEVER)
        .filename_prefix(&config.file_name)
        .build(&directory)
        .map_err(|error| ErrorLogError::OpenFailed {
            directory: directory.clone(),
            detail: error.to_string(),
        })?;

    let layer: FileLayer<S> = tracing_subscriber::fmt::Layer::<S>::default()
        .with_ansi(false)
        .with_target(true)
        .with_writer(appender)
        .fmt_fields(RedactingFormatFields)
        .with_filter(LevelFilter::ERROR);
    Ok(Some(Box::new(layer)))
}

/// Resolves the application code used by [`ErrorLogConfig::from_environment`].
#[must_use]
pub fn default_application_code() -> String {
    let from_otel = std::env::var("OTEL_SERVICE_NAME")
        .ok()
        .filter(|value| !value.trim().is_empty());
    let from_exe = std::env::current_exe().ok().and_then(|path| {
        path.file_stem()
            .map(|stem| stem.to_string_lossy().into_owned())
    });
    let code = from_otel
        .or(from_exe)
        .map(|value| sanitize_application_code(&value))
        .unwrap_or_else(|| SERVICE_FALLBACK_CODE.to_owned());
    if code.is_empty() {
        SERVICE_FALLBACK_CODE.to_owned()
    } else {
        code
    }
}

/// Returns the per-application log directory env key, such as
/// `SDKWORK_API_GATEWAY_LOG_DIR`.
#[must_use]
pub fn log_directory_env_key(application_code: &str) -> String {
    let mut segment = String::with_capacity(application_code.len());
    for character in application_code.chars() {
        if character.is_ascii_alphanumeric() {
            segment.push(character.to_ascii_uppercase());
        } else if !segment.ends_with('_') {
            segment.push('_');
        }
    }
    let segment = segment.trim_matches('_');
    if segment.is_empty() {
        return format!(
            "SDKWORK_{}_LOG_DIR",
            SERVICE_FALLBACK_CODE.to_ascii_uppercase()
        );
    }
    format!("SDKWORK_{segment}_LOG_DIR")
}

fn validate_file_name(file_name: &str) -> Result<(), ErrorLogError> {
    let invalid = file_name.trim().is_empty()
        || file_name == "."
        || file_name == ".."
        || file_name.contains('/')
        || file_name.contains('\\');
    if invalid {
        return Err(ErrorLogError::InvalidFileName {
            file_name: file_name.to_owned(),
        });
    }
    Ok(())
}

fn candidate_directories(config: &ErrorLogConfig) -> Vec<PathBuf> {
    if let Some(directory) = &config.directory {
        return vec![directory.clone()];
    }
    let code = config.application_code.as_str();
    let mut candidates = Vec::new();
    push_env_directory(&mut candidates, &log_directory_env_key(code));
    push_env_directory(&mut candidates, SHARED_LOG_DIR_ENV);
    if cfg!(debug_assertions) {
        if let Some(home) = user_home_directory() {
            candidates.push(home.join(".sdkwork").join(code).join("dev").join("logs"));
        }
    } else if let Some(directory) = platform_log_directory(code) {
        candidates.push(directory);
    }
    if let Some(home) = user_home_directory() {
        candidates.push(home.join(".sdkwork").join(code).join("logs"));
    }
    candidates.push(std::env::temp_dir().join("sdkwork").join(code).join("logs"));
    candidates
}

fn push_env_directory(candidates: &mut Vec<PathBuf>, key: &str) {
    if let Ok(value) = std::env::var(key) {
        let trimmed = value.trim();
        if !trimmed.is_empty() {
            candidates.push(PathBuf::from(trimmed));
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn platform_log_directory(application_code: &str) -> Option<PathBuf> {
    if cfg!(target_os = "linux") {
        Some(Path::new("/var/log/sdkwork").join(application_code))
    } else {
        Some(Path::new("/Library/Logs/sdkwork").join(application_code))
    }
}

#[cfg(target_os = "windows")]
fn platform_log_directory(application_code: &str) -> Option<PathBuf> {
    std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .map(|root| root.join("sdkwork").join(application_code).join("Logs"))
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
fn platform_log_directory(_application_code: &str) -> Option<PathBuf> {
    None
}

fn user_home_directory() -> Option<PathBuf> {
    if let Some(home) = std::env::var_os("HOME") {
        if !home.is_empty() {
            return Some(PathBuf::from(home));
        }
    }
    std::env::var_os("USERPROFILE")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

fn environment_disables_error_log() -> bool {
    if let Ok(value) = std::env::var(ERROR_LOG_ENABLED_ENV) {
        return matches!(
            value.trim().to_ascii_lowercase().as_str(),
            "false" | "0" | "no" | "off" | "disabled"
        );
    }
    false
}

/// Normalizes an application code to lower kebab-case: the directory segment
/// and the env-key segment are both derived from it.
#[must_use]
pub fn sanitize_application_code(value: &str) -> String {
    let mut code = String::with_capacity(value.len());
    for character in value.trim().chars() {
        if character.is_ascii_alphanumeric() {
            code.push(character.to_ascii_lowercase());
        } else if !code.ends_with('-') {
            code.push('-');
        }
    }
    code.trim_matches('-').to_owned()
}

type FileLayer<S> = Filtered<
    tracing_subscriber::fmt::Layer<S, RedactingFormatFields, Format<Full>, RollingFileAppender>,
    LevelFilter,
    S,
>;

#[cfg(test)]
mod tests {
    use super::*;
    use tracing_subscriber::layer::SubscriberExt;
    use tracing_subscriber::Registry;

    fn unique_app_code(label: &str) -> String {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or_default();
        format!("test-{label}-{}-{nanos}", std::process::id())
    }

    fn temp_log_dir(label: &str) -> PathBuf {
        std::env::temp_dir()
            .join("sdkwork-error-log-tests")
            .join(unique_app_code(label))
    }

    #[test]
    fn sanitize_application_code_produces_kebab_case() {
        assert_eq!(
            "sdkwork-api-cloud-gateway",
            sanitize_application_code("SDKWork_API Cloud Gateway")
        );
        assert_eq!("api-gateway", sanitize_application_code("--api-gateway--"));
        assert_eq!("", sanitize_application_code("  "));
    }

    #[test]
    fn log_directory_env_key_is_derived_from_application_code() {
        assert_eq!(
            "SDKWORK_API_GATEWAY_LOG_DIR",
            log_directory_env_key("api-gateway")
        );
        assert_eq!(
            "SDKWORK_SDKWORK_API_CLOUD_GATEWAY_LOG_DIR",
            log_directory_env_key("sdkwork-api-cloud-gateway")
        );
    }

    #[test]
    fn resolves_explicit_directory() {
        let directory = temp_log_dir("explicit");
        let config = ErrorLogConfig::new(unique_app_code("explicit")).with_directory(&directory);
        assert_eq!(
            directory,
            resolve_error_log_directory(&config).expect("explicit directory resolves")
        );
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[test]
    fn resolves_per_application_env_directory() {
        let code = unique_app_code("env");
        let root = temp_log_dir("env");
        let directory = root.join("logs");
        std::env::set_var(log_directory_env_key(&code), &directory);
        let resolved = resolve_error_log_directory(&ErrorLogConfig::new(&code));
        std::env::remove_var(log_directory_env_key(&code));
        assert_eq!(directory, resolved.expect("env directory resolves"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn disabled_config_builds_no_layer() {
        let config = ErrorLogConfig::new(unique_app_code("disabled")).disabled();
        let layer = build_error_log_layer::<Registry>(&config).expect("disabled is not an error");
        assert!(layer.is_none());
    }

    #[test]
    fn rejects_path_in_file_name() {
        let config = ErrorLogConfig::new(unique_app_code("name")).with_file_name("../escape.log");
        match build_error_log_layer::<Registry>(&config) {
            Err(ErrorLogError::InvalidFileName { file_name }) => {
                assert_eq!("../escape.log", file_name)
            }
            Err(other) => panic!("expected InvalidFileName, got {other:?}"),
            Ok(_) => panic!("expected InvalidFileName, got an installed layer"),
        }
    }

    #[test]
    fn captures_only_error_events() {
        let directory = temp_log_dir("only-error");
        let config = ErrorLogConfig::new(unique_app_code("only-error")).with_directory(&directory);
        let layer = build_error_log_layer::<Registry>(&config)
            .expect("layer builds")
            .expect("layer enabled");
        let subscriber = tracing_subscriber::registry().with(layer);
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!("informational lifecycle event");
            tracing::warn!("recoverable anomaly");
            tracing::error!(failure = "database unavailable", "request failed");
        });

        let contents =
            std::fs::read_to_string(directory.join(ERROR_LOG_FILE_NAME)).expect("error.log exists");
        assert!(contents.contains("request failed"), "contents: {contents}");
        assert!(
            contents.contains("database unavailable"),
            "contents: {contents}"
        );
        assert!(!contents.contains("informational lifecycle event"));
        assert!(!contents.contains("recoverable anomaly"));
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[test]
    fn redacts_sensitive_error_fields() {
        let directory = temp_log_dir("redaction");
        let config = ErrorLogConfig::new(unique_app_code("redaction")).with_directory(&directory);
        let layer = build_error_log_layer::<Registry>(&config)
            .expect("layer builds")
            .expect("layer enabled");
        let subscriber = tracing_subscriber::registry().with(layer);
        tracing::subscriber::with_default(subscriber, || {
            tracing::error!(
                authorization = "Bearer super-secret-token",
                "upstream rejected the call"
            );
        });

        let contents =
            std::fs::read_to_string(directory.join(ERROR_LOG_FILE_NAME)).expect("error.log exists");
        assert!(contents.contains("upstream rejected the call"));
        assert!(
            !contents.contains("super-secret-token"),
            "contents: {contents}"
        );
        assert!(contents.contains("[REDACTED]"), "contents: {contents}");
        let _ = std::fs::remove_dir_all(&directory);
    }
}
