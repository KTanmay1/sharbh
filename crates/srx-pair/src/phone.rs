//! Host-side phone and tablet editor frames forwarded to `srxd`.

use srx_mobile::{MobileEditorFrameState, MobileRequest, MobileResponse};
use std::path::Path;
use std::sync::Mutex;

static FRAME_STATE: Mutex<Option<MobileEditorFrameState>> = Mutex::new(None);

/// Decodes one postcard mobile request and applies editor frames on the host.
pub fn handle_phone_bytes(state_dir: &Path, bytes: &[u8]) -> Result<Vec<u8>, String> {
    let req: MobileRequest =
        postcard::from_bytes(bytes).map_err(|e| format!("phone frame decode: {e}"))?;
    let MobileRequest::EditorFrame { frame } = req else {
        return crate::forward_phone_frame(state_dir, bytes);
    };
    let mut guard = FRAME_STATE
        .lock()
        .map_err(|_| "phone frame state lock poisoned".to_owned())?;
    let state = guard.get_or_insert_with(MobileEditorFrameState::new);
    let (response, viewport) = state
        .handle_request(frame)
        .map_err(|e| format!("phone editor frame: {e}"))?;
    postcard::to_allocvec(&MobileResponse::EditorFrameReply { response, viewport })
        .map_err(|e| format!("phone frame encode: {e}"))
}
