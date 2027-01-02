//! Custom GPUI `0.3.0` [`Element`] painting a [`crate::app_mode::DirectSurfaceBridge`] buffer
//! copied safely through `srx-pty-sys`'s atomic seqlock (`design/apps.md` §4).

use crate::app_mode::DirectSurfaceBridge;
use crate::gpui::tokens::hsla8;
use crate::gpui_app::SharbhDesktopView;
use gpui::{
    App, Bounds, Element, ElementId, GlobalElementId, InspectorElementId, LayoutId, Pixels, Style,
    Window, fill, point, px, relative, size,
};
use srx_icons::theme::Rgba8;
use std::cell::RefCell;
use std::panic::Location;
use std::rc::Rc;

/// Pre-painted snapshot copied out of `FrameBuf` for safe, lock-free quad painting.
pub struct DirectSurfacePrepaint {
    width: u32,
    height: u32,
    pixels: Vec<u8>,
}

/// Custom GPUI element rendering double-buffered RGBA8 pixels copied from `DirectSurfaceSlot`.
pub struct DirectSurfaceSlotElement {
    id: ElementId,
    bridge: Rc<RefCell<DirectSurfaceBridge>>,
    fallback_bg: Rgba8,
}

impl DirectSurfaceSlotElement {
    /// Creates a new GPUI element bound to `bridge`.
    #[must_use]
    pub fn new(
        id: impl Into<ElementId>,
        bridge: Rc<RefCell<DirectSurfaceBridge>>,
        fallback_bg: Rgba8,
    ) -> Self {
        Self {
            id: id.into(),
            bridge,
            fallback_bg,
        }
    }
}

fn sample_row_color(pixels: &[u8], width: u32, row: u32, fallback: Rgba8) -> Rgba8 {
    let row_bytes = usize::try_from(width).unwrap_or(0).saturating_mul(4);
    if row_bytes < 4 {
        return fallback;
    }
    let start = usize::try_from(row).unwrap_or(0).saturating_mul(row_bytes);
    if let Some(px_bytes) = pixels.get(start..start + 4) {
        Rgba8 {
            r: px_bytes[0],
            g: px_bytes[1],
            b: px_bytes[2],
            a: px_bytes[3],
        }
    } else {
        fallback
    }
}

impl Element for DirectSurfaceSlotElement {
    type RequestLayoutState = ();
    type PrepaintState = DirectSurfacePrepaint;

    fn id(&self) -> Option<ElementId> {
        Some(self.id.clone())
    }

    fn source_location(&self) -> Option<&'static Location<'static>> {
        None
    }

    fn request_layout(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&InspectorElementId>,
        window: &mut Window,
        cx: &mut App,
    ) -> (LayoutId, Self::RequestLayoutState) {
        let style = Style {
            size: size(relative(1.0).into(), relative(1.0).into()),
            ..Style::default()
        };
        (window.request_layout(style, [], cx), ())
    }

    fn prepaint(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&InspectorElementId>,
        _bounds: Bounds<Pixels>,
        _request_layout: &mut Self::RequestLayoutState,
        _window: &mut Window,
        _cx: &mut App,
    ) -> Self::PrepaintState {
        let mut bridge = self.bridge.borrow_mut();
        let _ = bridge.poll_latest_frame();
        let (width, height) = bridge.dimensions();
        let pixels = bridge.frame_bytes().to_vec();
        DirectSurfacePrepaint {
            width,
            height,
            pixels,
        }
    }

    fn paint(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&InspectorElementId>,
        bounds: Bounds<Pixels>,
        _request_layout: &mut Self::RequestLayoutState,
        prepaint: &mut Self::PrepaintState,
        window: &mut Window,
        _cx: &mut App,
    ) {
        window.paint_quad(fill(bounds, hsla8(self.fallback_bg)));
        if prepaint.width == 0 || prepaint.height == 0 || prepaint.pixels.len() < 4 {
            return;
        }
        let max_bands = prepaint.height.min(64);
        let band_h_px: f32 = f32::from(bounds.size.height) / (max_bands as f32).max(1.0);
        for band in 0..max_bands {
            let src_row = (band.saturating_mul(prepaint.height)) / max_bands.max(1);
            let color =
                sample_row_color(&prepaint.pixels, prepaint.width, src_row, self.fallback_bg);
            let y_off = f32::from(bounds.origin.y) + (band as f32) * band_h_px;
            let row_bounds = Bounds {
                origin: point(bounds.origin.x, px(y_off)),
                size: size(bounds.size.width, px(band_h_px.ceil())),
            };
            window.paint_quad(fill(row_bounds, hsla8(color)));
        }
    }
}

impl SharbhDesktopView {
    /// Attaches a safe seqlock-backed [`DirectSurfaceBridge`] for custom GPUI element painting.
    pub fn attach_direct_surface(&mut self, bridge: DirectSurfaceBridge) {
        self.direct_surface = Some(Rc::new(RefCell::new(bridge)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sample_row_color_reads_rgba8_and_falls_back_on_short_slice() {
        let fallback = Rgba8 {
            r: 1,
            g: 2,
            b: 3,
            a: 255,
        };
        let buf = [10u8, 20, 30, 255, 40, 50, 60, 255];
        assert_eq!(
            sample_row_color(&buf, 1, 1, fallback),
            Rgba8 {
                r: 40,
                g: 50,
                b: 60,
                a: 255,
            }
        );
        assert_eq!(sample_row_color(&buf, 1, 5, fallback), fallback);
        assert_eq!(sample_row_color(&[], 0, 0, fallback), fallback);
    }
}
