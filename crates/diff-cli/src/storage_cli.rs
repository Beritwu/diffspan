//! Read-only `diffspan storage` and `diffspan clean --preview` subcommands.
//!
//! Both subcommands are strictly read-only previews over
//! `diff_sdk::storage_scan`; they never create, modify, quarantine, or delete
//! user files. `diffspan clean` without `--preview` is refused with a clear
//! message and a non-zero exit code.

use std::process::ExitCode;

const STORAGE_USAGE: &str = "\
diffspan storage [PATH] [options]

Read-only storage scan and cleanup preview (default PATH: .).

OPTIONS:
  --residuals        include read-only app residual preview
  --agent-dirs       include recognized agent directory findings
  --no-agent-dirs    exclude recognized agent directory findings
  --worktrees        include linked Git worktree safety findings
  --no-worktrees     exclude linked Git worktree safety findings
  --redact-paths     redact host paths in the report
  --json             emit one JSON object on stdout
  --help, -h         show this help";

const CLEAN_USAGE: &str = "\
diffspan clean --preview [PATH] [options]

Read-only cleanup preview (default PATH: .). No files are modified.

OPTIONS:
  --preview          required: explicitly request the read-only preview
  --residuals        include read-only app residual preview
  --agent-dirs       include recognized agent directory findings
  --no-agent-dirs    exclude recognized agent directory findings
  --worktrees        include linked Git worktree safety findings
  --no-worktrees     exclude linked Git worktree safety findings
  --redact-paths     redact host paths in the report
  --json             emit one JSON object on stdout
  --help, -h         show this help";

/// Run the `storage` or `clean` subcommand with the remaining arguments.
pub fn run_subcommand(command: &str, args: &[String]) -> ExitCode {
    #[cfg(feature = "directory")]
    {
        imp::run(command, args)
    }
    #[cfg(not(feature = "directory"))]
    {
        let show_help = args.iter().any(|arg| arg == "--help" || arg == "-h");
        if show_help {
            println!(
                "{}",
                if command == "clean" {
                    CLEAN_USAGE
                } else {
                    STORAGE_USAGE
                }
            );
            return ExitCode::SUCCESS;
        }
        eprintln!(
            "diffspan {command}: storage subcommands require the `directory` feature in this build; no files were modified."
        );
        ExitCode::from(2)
    }
}

#[cfg(feature = "directory")]
mod imp {
    use super::{CLEAN_USAGE, STORAGE_USAGE};
    use std::io::Write as _;
    use std::path::PathBuf;
    use std::process::ExitCode;

    use diff_sdk::storage_scan::{scan_storage_readonly, StorageScanConfig};

    #[derive(Debug, Default)]
    struct ParsedArgs {
        path: Option<PathBuf>,
        residuals: bool,
        agent_dirs: bool,
        worktrees: bool,
        redact_paths: bool,
        json: bool,
        preview: bool,
        help: bool,
    }

    pub(super) fn run(command: &str, args: &[String]) -> ExitCode {
        let is_clean = command == "clean";
        let parsed = match parse_args(is_clean, args) {
            Ok(parsed) => parsed,
            Err(message) => {
                eprintln!("diffspan {command}: {message}");
                return ExitCode::from(2);
            }
        };
        if parsed.help {
            println!("{}", if is_clean { CLEAN_USAGE } else { STORAGE_USAGE });
            return ExitCode::SUCCESS;
        }
        if is_clean && !parsed.preview {
            eprintln!(
                "diffspan clean: only read-only `--preview` is enabled in this build; no files were modified. Re-run as `diffspan clean --preview [PATH]`."
            );
            return ExitCode::from(2);
        }

        let path = parsed.path.unwrap_or_else(|| PathBuf::from("."));
        if !path.exists() {
            eprintln!(
                "diffspan {command}: path does not exist: {}",
                path.display()
            );
            return ExitCode::from(2);
        }
        if !path.is_dir() {
            eprintln!(
                "diffspan {command}: path is not a directory: {}",
                path.display()
            );
            return ExitCode::from(2);
        }

        let mut config = StorageScanConfig::new(path);
        config.include_residuals = parsed.residuals;
        // Agent and worktree sections default on; the flags keep them
        // explicitly requestable and future-compatible.
        config.include_agent_dirs = parsed.agent_dirs;
        config.include_worktrees = parsed.worktrees;
        config.redact_paths = parsed.redact_paths;

        let report = match scan_storage_readonly(&config) {
            Ok(report) => report,
            Err(error) => {
                eprintln!("diffspan {command}: {error}");
                return ExitCode::from(1);
            }
        };

        let output = if parsed.json {
            match serde_json::to_string(&report) {
                Ok(json) => format!("{json}\n"),
                Err(error) => {
                    eprintln!("diffspan {command}: failed to serialize report: {error}");
                    return ExitCode::from(1);
                }
            }
        } else {
            report.render_text()
        };
        let stdout = std::io::stdout();
        let mut handle = stdout.lock();
        if let Err(error) = handle
            .write_all(output.as_bytes())
            .and_then(|()| handle.flush())
        {
            eprintln!("diffspan {command}: failed to write output: {error}");
            return ExitCode::from(1);
        }
        ExitCode::SUCCESS
    }

    fn parse_args(is_clean: bool, args: &[String]) -> Result<ParsedArgs, String> {
        let mut parsed = ParsedArgs {
            agent_dirs: true,
            worktrees: true,
            ..ParsedArgs::default()
        };
        let mut saw_agent_dirs = false;
        let mut saw_no_agent_dirs = false;
        let mut saw_worktrees = false;
        let mut saw_no_worktrees = false;
        let mut index = 0;
        while index < args.len() {
            let arg = args[index].as_str();
            match arg {
                "--help" | "-h" => {
                    parsed.help = true;
                }
                "--residuals" => parsed.residuals = true,
                "--agent-dirs" => {
                    saw_agent_dirs = true;
                    parsed.agent_dirs = true;
                }
                "--no-agent-dirs" => {
                    saw_no_agent_dirs = true;
                    parsed.agent_dirs = false;
                }
                "--worktrees" => {
                    saw_worktrees = true;
                    parsed.worktrees = true;
                }
                "--no-worktrees" => {
                    saw_no_worktrees = true;
                    parsed.worktrees = false;
                }
                "--redact-paths" => parsed.redact_paths = true,
                "--json" => parsed.json = true,
                "--preview" if is_clean => parsed.preview = true,
                "--preview" => {
                    return Err("`--preview` is only valid for `diffspan clean`".to_string())
                }
                other if other.starts_with('-') => {
                    return Err(format!("unknown option `{other}` (see --help)"));
                }
                path => {
                    if parsed.path.is_some() {
                        return Err("expected at most one PATH argument".to_string());
                    }
                    if path.trim().is_empty() {
                        return Err("PATH must not be empty".to_string());
                    }
                    parsed.path = Some(PathBuf::from(path));
                }
            }
            index += 1;
        }
        if saw_agent_dirs && saw_no_agent_dirs {
            return Err("cannot combine `--agent-dirs` and `--no-agent-dirs`".to_string());
        }
        if saw_worktrees && saw_no_worktrees {
            return Err("cannot combine `--worktrees` and `--no-worktrees`".to_string());
        }
        Ok(parsed)
    }
}
