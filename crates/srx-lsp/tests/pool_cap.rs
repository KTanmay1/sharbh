//! Timed-path pool cap tests.

use srx_lsp::pool::MAX_ACTIVE_LSP_SESSIONS;

#[test]
fn timed_path_starts_at_most_one_language_server() {
    assert_eq!(MAX_ACTIVE_LSP_SESSIONS, 1);
}
