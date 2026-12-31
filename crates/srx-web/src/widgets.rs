//! Zero-JS, zero-inline-style HTML presenters backed by `srx-kit` Prangri widget models.

pub use crate::widgets_batch3::*;
pub use crate::widgets_batch4::*;
pub use crate::widgets_batch5::*;
pub use crate::widgets_batch6::*;
pub use crate::widgets_batch7::*;
pub use crate::widgets_batch8::*;
pub use crate::widgets_batch9::*;
pub use crate::widgets_batch10::*;
pub use crate::widgets_batch11::*;
pub use crate::widgets_batch12::*;

use srx_kit::{
    AccordionGroupModel, ActionListModel, CrumbTrailModel, DataTableModel, DialogSheetModel,
    MAX_PROGRESS_BPS, MAX_VISUAL_INDENT, OverflowBarItem, ProgressMeterModel, SelectModel,
    StatusToastBarModel, TextFieldModel, TextFieldValidation, ThemePickerModel, ToastSeverity,
    ToggleModel, TreeViewModel, pack_overflow_bar,
};

const MAX_OVERFLOW_ITEMS: usize = 64;
const MAX_ACTION_ITEMS: usize = 128;
const MAX_TOASTS: usize = 16;
const MAX_STATUS_SEGMENTS: usize = 32;
const MAX_TREE_ROWS: usize = 256;
const MAX_TABLE_COLUMNS: usize = 32;
const MAX_TABLE_ROWS: usize = 256;
const MAX_ACCORDION_SECTIONS: usize = 64;

pub(crate) fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            other => out.push(other),
        }
    }
    out
}

fn escape_clean_html(input: &str) -> String {
    let mut cleaned = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    for c in chars.by_ref() {
                        if ('@'..='~').contains(&c) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    let _ = chars.next();
                    while let Some(c) = chars.next() {
                        if c == '\x07' {
                            break;
                        }
                        if c == '\x1b' && chars.peek() == Some(&'\\') {
                            let _ = chars.next();
                            break;
                        }
                    }
                }
                _ => {}
            }
            continue;
        }
        if srx_kit::is_unsafe_ui_char(ch) {
            continue;
        }
        cleaned.push(ch);
    }
    escape_html(&cleaned)
}

const fn severity_class(severity: ToastSeverity) -> &'static str {
    match severity {
        ToastSeverity::Pass => "srx-widget-pass",
        ToastSeverity::Warn => "srx-widget-warn",
        ToastSeverity::Fail => "srx-widget-fail",
        ToastSeverity::Info => "srx-widget-info",
    }
}

/// Renders a [`ToggleModel`] as zero-JS semantic HTML with non-color ASCII marker.
#[must_use]
pub fn render_toggle_html(id: &str, model: &ToggleModel) -> String {
    let state_class = if model.is_disabled() {
        "srx-widget-muted"
    } else if model.is_invalid() {
        "srx-widget-fail"
    } else if model.is_checked() {
        "srx-widget-accent"
    } else {
        ""
    };
    let detail = model
        .detail()
        .filter(|d| !d.is_empty())
        .map(|d| {
            format!(
                " <span class=\"srx-widget-muted\">({})</span>",
                escape_clean_html(d)
            )
        })
        .unwrap_or_default();
    format!(
        "<span class=\"srx-widget srx-widget-toggle {state_class}\" data-widget-id=\"{id}\" role=\"switch\" aria-checked=\"{checked}\"><span class=\"srx-widget-marker\">{marker}</span> {label}{detail}</span>",
        id = escape_clean_html(id),
        checked = model.is_checked(),
        marker = escape_clean_html(model.marker()),
        label = escape_clean_html(model.label()),
    )
}

/// Renders a [`SelectModel`] trigger and bounded option list as zero-JS HTML.
#[must_use]
pub fn render_select_html(id: &str, model: &SelectModel) -> String {
    let chevron = if model.is_open() { "[^]" } else { "[v]" };
    let mut out = format!(
        "<div class=\"srx-widget srx-widget-select\" data-widget-id=\"{id}\"><div class=\"srx-widget-select-trigger\">{label}: {display} <span class=\"srx-widget-marker\">{chevron}</span></div>",
        id = escape_clean_html(id),
        label = escape_clean_html(model.label()),
        display = escape_clean_html(model.display_label()),
    );
    if model.is_open() && !model.is_disabled() {
        out.push_str("<ul class=\"srx-widget-select-list\" role=\"listbox\">");
        for (idx, item) in model.options().iter().take(8).enumerate() {
            let marker = if item.disabled {
                "[-]"
            } else if model.selected_index() == Some(idx) {
                "[*]"
            } else if model.focused_index() == Some(idx) {
                "[>]"
            } else {
                "[ ]"
            };
            let cls = if item.disabled {
                "srx-widget-muted"
            } else if model.selected_index() == Some(idx) {
                "srx-widget-accent"
            } else {
                ""
            };
            out.push_str(&format!(
                "<li class=\"{cls}\"><span class=\"srx-widget-marker\">{marker}</span> {}</li>",
                escape_clean_html(&item.label),
            ));
        }
        out.push_str("</ul>");
    }
    out.push_str("</div>");
    out
}

/// Renders a [`ThemePickerModel`] summary badge with CVD status tag.
#[must_use]
pub fn render_theme_picker_html(id: &str, model: &ThemePickerModel) -> String {
    let cvd_tag = if model.cvd_safe() {
        "[CVD:ON]"
    } else {
        "[CVD:OFF]"
    };
    let cvd_cls = if model.cvd_safe() {
        "srx-widget-accent"
    } else {
        "srx-widget-muted"
    };
    format!(
        "<div class=\"srx-widget srx-widget-theme-picker\" data-widget-id=\"{id}\"><span>{label}: {slug}</span> <span class=\"{cvd_cls}\">{cvd_tag}</span></div>",
        id = escape_clean_html(id),
        label = escape_clean_html(model.label()),
        slug = escape_clean_html(model.selected_theme().slug()),
    )
}

/// Renders an [`ActionListModel`] as a semantic zero-JS HTML list.
#[must_use]
pub fn render_action_list_html(id: &str, model: &ActionListModel) -> String {
    let mut out = format!(
        "<ul class=\"srx-widget srx-widget-actions\" data-widget-id=\"{id}\" aria-label=\"{label}\">",
        id = escape_clean_html(id),
        label = escape_clean_html(model.label()),
    );
    for idx in model.filtered_indices().into_iter().take(MAX_ACTION_ITEMS) {
        let Some(item) = model.items().get(idx) else {
            continue;
        };
        let cls = if item.disabled {
            "srx-widget-muted"
        } else if model.selection().contains(idx) {
            "srx-widget-accent"
        } else {
            ""
        };
        let detail = if item.detail.is_empty() {
            String::new()
        } else {
            format!(
                " <span class=\"srx-widget-muted\">{}</span>",
                escape_clean_html(&item.detail)
            )
        };
        out.push_str(&format!(
            "<li class=\"{cls}\">{}{}</li>",
            escape_clean_html(&item.label),
            detail
        ));
    }
    out.push_str("</ul>");
    out
}

/// Renders a tickless [`StatusToastBarModel`], suppressing toasts while `safety_sealed` is true.
#[must_use]
pub fn render_status_toast_bar_html(
    id: &str,
    model: &StatusToastBarModel,
    now_ms: u64,
    safety_sealed: bool,
) -> String {
    let mut out = format!(
        "<div class=\"srx-widget srx-widget-status-toast\" data-widget-id=\"{id}\">",
        id = escape_clean_html(id),
    );
    if !safety_sealed {
        for toast in model
            .toasts()
            .iter()
            .rev()
            .filter(|t| !t.is_expired_at(now_ms))
            .take(MAX_TOASTS)
        {
            out.push_str(&format!(
                "<div class=\"srx-widget-toast {cls}\" role=\"status\"><span class=\"srx-widget-marker\">{marker}</span> {msg}</div>",
                cls = severity_class(toast.severity),
                marker = escape_clean_html(toast.severity.marker()),
                msg = escape_clean_html(&toast.message),
            ));
        }
    }
    out.push_str("<div class=\"srx-widget-status-bar\">");
    for seg in model.segments().iter().take(MAX_STATUS_SEGMENTS) {
        out.push_str(&format!(
            "<span class=\"srx-widget-segment {cls}\"><span class=\"srx-widget-marker\">{marker}</span> {label}</span>",
            cls = severity_class(seg.severity),
            marker = escape_clean_html(seg.severity.marker()),
            label = escape_clean_html(&seg.label),
        ));
    }
    out.push_str("</div></div>");
    out
}

/// Renders a filtered [`TreeViewModel`] with clamped depth attribute.
#[must_use]
pub fn render_tree_view_html(id: &str, model: &TreeViewModel) -> String {
    let mut out = format!(
        "<ul class=\"srx-widget srx-widget-tree\" data-widget-id=\"{id}\" role=\"tree\">",
        id = escape_clean_html(id),
    );
    for idx in model
        .filtered_visible_indices()
        .into_iter()
        .take(MAX_TREE_ROWS)
    {
        let Some(node) = model.nodes().get(idx) else {
            continue;
        };
        let depth = node.visual_indent().min(MAX_VISUAL_INDENT);
        let marker = if node.is_branch {
            if node.expanded { "[-]" } else { "[+]" }
        } else {
            "*"
        };
        let cls = if node.disabled {
            "srx-widget-muted"
        } else if model.active_node() == Some(idx) {
            "srx-widget-accent"
        } else {
            ""
        };
        out.push_str(&format!(
            "<li class=\"srx-widget-tree-depth-{depth} {cls}\" role=\"treeitem\"><span class=\"srx-widget-marker\">{marker}</span> {}</li>",
            escape_clean_html(&node.label),
        ));
    }
    out.push_str("</ul>");
    out
}

/// Renders a [`ProgressMeterModel`] using semantic `<progress>` with zero inline styles.
#[must_use]
pub fn render_progress_meter_html(id: &str, model: &ProgressMeterModel) -> String {
    format!(
        "<div class=\"srx-widget srx-widget-progress\" data-widget-id=\"{id}\"><div class=\"srx-widget-progress-head\"><span>{label}</span> <span class=\"srx-widget-marker\">{bar}</span></div><progress class=\"srx-widget-progress-bar\" max=\"{max}\" value=\"{val}\"></progress></div>",
        id = escape_clean_html(id),
        label = escape_clean_html(model.label()),
        bar = escape_clean_html(&model.format_ascii_bar()),
        max = MAX_PROGRESS_BPS,
        val = model.value_bps().min(MAX_PROGRESS_BPS),
    )
}

/// Renders a folded [`CrumbTrailModel`] inside a semantic `<nav>` element.
#[must_use]
pub fn render_crumb_trail_html(id: &str, model: &CrumbTrailModel, max_chars: usize) -> String {
    format!(
        "<nav class=\"srx-widget srx-widget-crumbs\" data-widget-id=\"{id}\" aria-label=\"{label}\">{folded}</nav>",
        id = escape_clean_html(id),
        label = escape_clean_html(model.label()),
        folded = escape_clean_html(&model.format_folded(max_chars)),
    )
}

/// Renders a bounded [`DataTableModel`] as a semantic HTML `<table>`.
#[must_use]
pub fn render_data_table_html(id: &str, model: &DataTableModel, max_rows: usize) -> String {
    let (sort_col, sort_order) = model.sort_state();
    let mut out = format!(
        "<table class=\"srx-widget srx-widget-table\" data-widget-id=\"{id}\"><thead><tr>",
        id = escape_clean_html(id),
    );
    for (idx, col) in model.columns().iter().take(MAX_TABLE_COLUMNS).enumerate() {
        let marker = if sort_col == Some(idx) {
            sort_order.marker()
        } else {
            ""
        };
        out.push_str(&format!(
            "<th>{}{}</th>",
            escape_clean_html(&col.title),
            escape_clean_html(marker)
        ));
    }
    out.push_str("</tr></thead><tbody>");
    for (disp, &raw_idx) in model
        .display_order()
        .iter()
        .take(max_rows.min(MAX_TABLE_ROWS))
        .enumerate()
    {
        let Some(row) = model.rows().get(raw_idx) else {
            continue;
        };
        let cls = if row.disabled {
            "srx-widget-muted"
        } else if model.active_display_row() == Some(disp) {
            "srx-widget-accent"
        } else {
            ""
        };
        out.push_str(&format!("<tr class=\"{cls}\">"));
        for cell in row.cells.iter().take(MAX_TABLE_COLUMNS) {
            out.push_str(&format!("<td>{}</td>", escape_clean_html(cell)));
        }
        out.push_str("</tr>");
    }
    out.push_str("</tbody></table>");
    out
}

/// Renders a non-safety [`DialogSheetModel`], suppressing output while `safety_sealed` is true.
#[must_use]
pub fn render_dialog_sheet_html(
    id: &str,
    model: &DialogSheetModel,
    viewport_w: u32,
    safety_sealed: bool,
) -> String {
    if !model.is_visible(safety_sealed) {
        return String::new();
    }
    let sheet_cls = if model.is_bottom_sheet(viewport_w) {
        "srx-widget-sheet-bottom"
    } else {
        "srx-widget-sheet-modal"
    };
    format!(
        "<div class=\"srx-widget srx-widget-dialog {sheet_cls}\" data-widget-id=\"{id}\" role=\"dialog\"><h3>{title}</h3><p>{body}</p>{actions}</div>",
        id = escape_clean_html(id),
        title = escape_clean_html(model.title()),
        body = escape_clean_html(model.body()),
        actions = render_action_list_html(id, model.actions()),
    )
}

/// Renders an [`AccordionGroupModel`] using native zero-JS `<details>` / `<summary>` elements.
#[must_use]
pub fn render_accordion_group_html(id: &str, model: &AccordionGroupModel) -> String {
    let mut out = format!(
        "<div class=\"srx-widget srx-widget-accordion\" data-widget-id=\"{id}\">",
        id = escape_clean_html(id),
    );
    for sec in model.sections().iter().take(MAX_ACCORDION_SECTIONS) {
        let open_attr = if sec.expanded { " open" } else { "" };
        out.push_str(&format!(
            "<details class=\"srx-widget-accordion-item\"{open_attr}><summary>{}</summary><p>{}</p></details>",
            escape_clean_html(&sec.title),
            escape_clean_html(&sec.body),
        ));
    }
    out.push_str("</div>");
    out
}

/// Renders a [`TextFieldModel`] with preedit and validation status as read-only semantic HTML.
#[must_use]
pub fn render_text_field_html(id: &str, model: &TextFieldModel) -> String {
    let text_part = if model.text().is_empty() && model.preedit().is_empty() {
        format!(
            "<span class=\"srx-widget-muted\">{}</span>",
            escape_clean_html(model.placeholder())
        )
    } else {
        let preedit = if model.preedit().is_empty() {
            String::new()
        } else {
            format!(
                "<u class=\"srx-widget-accent\">{}</u>",
                escape_clean_html(model.preedit().text())
            )
        };
        format!("{}{}", escape_clean_html(model.text()), preedit)
    };
    let validation = match model.validation() {
        TextFieldValidation::Valid => String::new(),
        TextFieldValidation::Invalid { message } => format!(
            " <span class=\"srx-widget-fail\">[ERR: {}]</span>",
            escape_clean_html(message)
        ),
    };
    format!(
        "<div class=\"srx-widget srx-widget-field\" data-widget-id=\"{id}\"><span class=\"srx-widget-muted\">{label}:</span> {text_part}{validation}</div>",
        id = escape_clean_html(id),
        label = escape_clean_html(model.label()),
    )
}

/// Packs prioritized items inside `budget_px` via `srx_kit::pack_overflow_bar`.
#[must_use]
pub fn render_overflow_bar_html(
    id: &str,
    budget_px: u32,
    gap_px: u32,
    items: &[(OverflowBarItem, String)],
) -> String {
    let bounded = &items[..items.len().min(MAX_OVERFLOW_ITEMS)];
    let specs: Vec<OverflowBarItem> = bounded.iter().map(|(item, _)| *item).collect();
    let packed = pack_overflow_bar(budget_px, gap_px, &specs);
    let mut out = format!(
        "<div class=\"srx-widget srx-widget-overflow\" data-widget-id=\"{id}\">",
        id = escape_clean_html(id),
    );
    for idx in packed.visible_indices {
        if let Some((spec, label)) = bounded.get(idx) {
            out.push_str(&format!(
                "<span class=\"srx-widget-overflow-item\" data-item-id=\"{}\">{}</span>",
                escape_clean_html(spec.id),
                escape_clean_html(label),
            ));
        }
    }
    out.push_str("</div>");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use srx_icons::theme::ThemeId;
    use srx_kit::{
        AccordionSection, ActionItemModel, ActionListOrientation, CrumbSegment, StatusSegment,
        TableColumn, TableRow, ToastItem, TreeNodeModel,
    };

    #[test]
    fn html_presenters_escape_xss_and_emit_zero_js_or_inline_style() {
        let xss = "<script>alert(1)</script>\" onclick=\"x";
        let toggle = ToggleModel::checkbox(1, xss, true).with_detail(xss);
        let mut select = SelectModel::new(2, xss, xss, vec![ActionItemModel::new(1, xss, "")]);
        assert!(select.open_popup(false));
        let picker = ThemePickerModel::new(3, xss, ThemeId::SharbhDark, true);
        let actions = ActionListModel::new(
            4,
            xss,
            vec![ActionItemModel::new(1, xss, xss)],
            ActionListOrientation::Vertical,
        );
        let mut toast_bar = StatusToastBarModel::new(
            5,
            xss,
            vec![StatusSegment::new(1, xss, ToastSeverity::Pass)],
        );
        toast_bar.push_toast(ToastItem::new(1, xss, ToastSeverity::Info, 0, 5_000));
        let tree = TreeViewModel::new(6, xss, vec![TreeNodeModel::leaf(1, None, 0, xss)]);
        let meter = ProgressMeterModel::new(7, xss, 5_000);
        let crumbs = CrumbTrailModel::new(8, xss, vec![CrumbSegment::new(1, xss)]);
        let table = DataTableModel::new(
            9,
            xss,
            vec![TableColumn::new(1, xss, 12)],
            vec![TableRow::new(1, vec![xss.to_owned()])],
        );
        let sheet =
            DialogSheetModel::new(10, xss, xss, vec![ActionItemModel::new(1, xss, "")], true);
        let acc = AccordionGroupModel::new(
            11,
            xss,
            vec![AccordionSection::new(1, xss, xss, true)],
            true,
        );
        let mut field = TextFieldModel::new(12, xss, xss, 128);
        let _ = field.insert_str(xss);

        let rendered = [
            render_toggle_html(xss, &toggle),
            render_select_html(xss, &select),
            render_theme_picker_html(xss, &picker),
            render_action_list_html(xss, &actions),
            render_status_toast_bar_html(xss, &toast_bar, 100, false),
            render_tree_view_html(xss, &tree),
            render_progress_meter_html(xss, &meter),
            render_crumb_trail_html(xss, &crumbs, 80),
            render_data_table_html(xss, &table, 5),
            render_dialog_sheet_html(xss, &sheet, 1024, false),
            render_accordion_group_html(xss, &acc),
            render_text_field_html(xss, &field),
        ];

        for html in rendered {
            assert!(!html.contains("<script"), "unescaped script tag: {html}");
            assert!(!html.contains("style=\""), "inline style forbidden: {html}");
            assert!(!html.contains("\" onclick=\""), "unescaped attr: {html}");
        }

        assert!(render_progress_meter_html("p", &meter).contains("<progress "));
        assert!(render_progress_meter_html("p", &meter).contains("max=\"10000\""));
        assert!(
            !render_status_toast_bar_html("t", &toast_bar, 100, true).contains("role=\"status\"")
        );
        assert!(render_dialog_sheet_html("d", &sheet, 1024, true).is_empty());
    }

    #[test]
    fn overflow_bar_html_drops_low_priority_items_on_narrow_budget() {
        let items = vec![
            (
                OverflowBarItem {
                    id: "morph",
                    min_width_px: 80,
                    priority: 0,
                },
                "F2:BAL".to_owned(),
            ),
            (
                OverflowBarItem {
                    id: "hint",
                    min_width_px: 120,
                    priority: 9,
                },
                "Cmd+K".to_owned(),
            ),
        ];
        let narrow = render_overflow_bar_html("status", 100, 8, &items);
        assert!(narrow.contains("F2:BAL"));
        assert!(!narrow.contains("Cmd+K"));

        let wide = render_overflow_bar_html("status", 240, 8, &items);
        assert!(wide.contains("F2:BAL"));
        assert!(wide.contains("Cmd+K"));
    }

    #[test]
    fn core_html_presenters_strip_ansi_bidi_escape_xss_and_cap_collections() {
        let dirty =
            "\x1b[31mRed\x1b[0m\x1b]0;title\x07\u{202E}txt\x1b\n<img src=x><script>1</script>";

        let toggle = ToggleModel::checkbox(1, dirty, true).with_detail(dirty);
        let mut select =
            SelectModel::new(2, dirty, dirty, vec![ActionItemModel::new(1, dirty, "")]);
        assert!(select.open_popup(false));
        let picker = ThemePickerModel::new(3, dirty, ThemeId::SharbhDark, true);
        let actions = ActionListModel::new(
            4,
            dirty,
            (0..200)
                .map(|i| ActionItemModel::new(i, format!("{dirty}-{i}"), dirty))
                .collect(),
            ActionListOrientation::Vertical,
        );
        let mut bar = StatusToastBarModel::new(
            5,
            dirty,
            (0..60)
                .map(|i| StatusSegment::new(i, format!("{dirty}-{i}"), ToastSeverity::Pass))
                .collect(),
        );
        for i in 0..40 {
            bar.push_toast(ToastItem::new(
                i,
                format!("{dirty}-{i}"),
                ToastSeverity::Info,
                0,
                5_000,
            ));
        }
        let tree = TreeViewModel::new(
            6,
            dirty,
            (0..320)
                .map(|i| TreeNodeModel::leaf(i, None, 0, format!("{dirty}-{i}")))
                .collect(),
        );
        let meter = ProgressMeterModel::new(7, dirty, 5_000);
        let crumbs = CrumbTrailModel::new(8, dirty, vec![CrumbSegment::new(1, dirty)]);
        let table = DataTableModel::new(
            9,
            dirty,
            (0..50)
                .map(|i| TableColumn::new(i, format!("{dirty}-c{i}"), 8))
                .collect(),
            (0..320)
                .map(|i| TableRow::new(i, (0..50).map(|_| dirty.to_owned()).collect()))
                .collect(),
        );
        let sheet = DialogSheetModel::new(
            10,
            dirty,
            dirty,
            vec![ActionItemModel::new(1, dirty, "")],
            true,
        );
        let acc = AccordionGroupModel::new(
            11,
            dirty,
            (0..90)
                .map(|i| AccordionSection::new(i, format!("{dirty}-{i}"), dirty, true))
                .collect(),
            true,
        );
        let mut field = TextFieldModel::new(12, dirty, dirty, 128);
        let _ = field.insert_str(dirty);
        field.set_preedit(dirty, &[]);
        field.validate_with(|_| TextFieldValidation::Invalid {
            message: dirty.to_owned(),
        });
        let overflow_items: Vec<_> = (0..100)
            .map(|i| {
                (
                    OverflowBarItem {
                        id: dirty,
                        min_width_px: 1,
                        priority: i as u8,
                    },
                    format!("{dirty}-{i}"),
                )
            })
            .collect();

        let actions_html = render_action_list_html(dirty, &actions);
        let action_count = actions_html.matches("<li ").count();
        assert!(action_count > 0 && action_count <= MAX_ACTION_ITEMS);

        let toast_html = render_status_toast_bar_html(dirty, &bar, 100, false);
        let toast_count = toast_html.matches("role=\"status\"").count();
        assert!(toast_count > 0 && toast_count <= MAX_TOASTS);
        let seg_count = toast_html.matches("srx-widget-segment").count();
        assert!(seg_count > 0 && seg_count <= MAX_STATUS_SEGMENTS);

        let tree_html = render_tree_view_html(dirty, &tree);
        let tree_count = tree_html.matches("role=\"treeitem\"").count();
        assert!(tree_count > 0 && tree_count <= MAX_TREE_ROWS);

        let table_html = render_data_table_html(dirty, &table, 500);
        let th_count = table_html.matches("<th>").count();
        assert!(th_count > 0 && th_count <= MAX_TABLE_COLUMNS);
        let tr_count = table_html.matches("<tr ").count();
        assert!(tr_count > 0 && tr_count <= MAX_TABLE_ROWS);

        let acc_html = render_accordion_group_html(dirty, &acc);
        let acc_count = acc_html.matches("<details ").count();
        assert!(acc_count > 0 && acc_count <= MAX_ACCORDION_SECTIONS);

        let overflow_html = render_overflow_bar_html(dirty, 10_000, 1, &overflow_items);
        let overflow_count = overflow_html.matches("srx-widget-overflow-item").count();
        assert!(overflow_count > 0 && overflow_count <= MAX_OVERFLOW_ITEMS);

        for html in [
            render_toggle_html(dirty, &toggle),
            render_select_html(dirty, &select),
            render_theme_picker_html(dirty, &picker),
            actions_html,
            toast_html,
            tree_html,
            render_progress_meter_html(dirty, &meter),
            render_crumb_trail_html(dirty, &crumbs, 40),
            table_html,
            render_dialog_sheet_html(dirty, &sheet, 1024, false),
            acc_html,
            render_text_field_html(dirty, &field),
            overflow_html,
        ] {
            assert!(!html.contains('\x1b'));
            assert!(!html.contains('\u{202E}'));
            assert!(!html.contains('\n'));
            assert!(!html.contains("<img"));
            assert!(!html.contains("<script"));
            assert!(!html.contains("style="));
            assert!(html.contains("Redtxt"));
        }
    }
}
