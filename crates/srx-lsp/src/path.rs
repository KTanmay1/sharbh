//! `PATH` language-server discovery for the daily loop.

use crate::language::language_by_id;
use std::path::{Path, PathBuf};

/// Fail-closed sentence when `PATH` has no server for the language.
pub const PATH_MISS: &str =
    "No language server for this file is on PATH. Edit and commit still work.";
/// Fail-closed sentence when a caller supplies a language-server path.
pub const CALLER_PATH_REFUSED: &str = "Caller-supplied language server path is refused.";

/// Discovers the language-server binary for `language_id` on `PATH`.
pub fn discover_path_server(language_id: &str) -> Result<PathBuf, String> {
    discover_path_server_in(language_id, std::env::var_os("PATH").as_deref())
}

/// Discovers the language-server binary for `language_id` on `path_os`.
pub fn discover_path_server_in(
    language_id: &str,
    path_os: Option<&std::ffi::OsStr>,
) -> Result<PathBuf, String> {
    let Some(lang) = language_by_id(language_id) else {
        return Err(PATH_MISS.to_owned());
    };
    let Some(binary) = lang.lsp_binary else {
        return Err(PATH_MISS.to_owned());
    };
    find_on_path(binary, path_os).ok_or_else(|| PATH_MISS.to_owned())
}

/// Refuses a caller-supplied command or argument list.
pub fn refuse_caller_command(command: &str, args: &[String]) -> Result<(), String> {
    if !command.trim().is_empty() || !args.is_empty() {
        return Err(CALLER_PATH_REFUSED.to_owned());
    }
    Ok(())
}

fn find_on_path(binary: &str, path_os: Option<&std::ffi::OsStr>) -> Option<PathBuf> {
    if binary.is_empty() || Path::new(binary).components().count() > 1 {
        return None;
    }
    let path_os = path_os?;
    for dir in std::env::split_paths(path_os) {
        let full = dir.join(binary);
        if full.is_file() {
            return Some(full);
        }
    }
    None
}
