//! Supervises the out-of-process `srx-pair` LAN TLS front.
//!
//! `srxd` does not link `srx-pair` or `rustls`. Pair records stay in `srxd`.

use crate::DaemonError;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};

/// Holds the optional `srx-pair` child after LAN opt-in.
pub(crate) struct PairWorkerSupervisor {
    state_dir: PathBuf,
    child: Option<Child>,
}

impl PairWorkerSupervisor {
    pub(crate) fn new(state_dir: PathBuf) -> Self {
        Self {
            state_dir,
            child: None,
        }
    }

    /// Starts `srx-pair --lan` after explicit LAN opt-in.
    pub(crate) fn start_lan(&mut self) -> Result<(), DaemonError> {
        if self.child.is_some() {
            return Ok(());
        }
        let bin = crate::sup::locate_sibling_or_path("srx-pair")
            .ok_or_else(|| DaemonError::Io("srx-pair binary unavailable".to_owned()))?;
        let child = Command::new(bin)
            .arg("--lan")
            .arg("--state-dir")
            .arg(&self.state_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| DaemonError::Io(format!("spawn srx-pair failed: {e}")))?;
        self.child = Some(child);
        Ok(())
    }

    pub(crate) fn shutdown(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for PairWorkerSupervisor {
    fn drop(&mut self) {
        self.shutdown();
    }
}
