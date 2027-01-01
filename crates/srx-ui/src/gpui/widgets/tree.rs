//! Bounded virtual tree presentation helpers backed by `srx_kit::VirtualTreeModel`.

use srx_kit::VirtualTreeModel;

/// Computes clamped pixel indentation for a tree row at `depth`.
#[must_use]
pub fn clamped_tree_indent_px(base_px: f32, step_px: f32, depth: usize) -> f32 {
    let clamped = VirtualTreeModel::clamped_depth(depth.min(u8::MAX as usize) as u8);
    let base = if base_px.is_finite() {
        base_px.max(0.0)
    } else {
        0.0
    };
    let step = if step_px.is_finite() {
        step_px.max(0.0)
    } else {
        0.0
    };
    base + f32::from(clamped) * step
}

/// Returns a visible truncation banner when `shown < total`.
#[must_use]
pub fn tree_truncation_label(shown: usize, total: usize) -> Option<String> {
    if total > shown {
        Some(format!(
            "Showing {shown} of {total} entries (filter to narrow)"
        ))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tree_indent_and_truncation_bound_extreme_inputs() {
        assert_eq!(
            clamped_tree_indent_px(f32::NAN, 12.0, usize::MAX),
            12.0 * f32::from(VirtualTreeModel::clamped_depth(u8::MAX))
        );
        assert_eq!(clamped_tree_indent_px(-8.0, -4.0, usize::MAX), 0.0);
        assert!(clamped_tree_indent_px(8.0, f32::INFINITY, 5).is_finite());
        assert_eq!(tree_truncation_label(10, 10), None);
        assert!(tree_truncation_label(10, 20).is_some());
    }
}
