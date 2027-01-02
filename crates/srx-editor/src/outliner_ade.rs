//! ADE `srx_proto::GraphQueryRow` projection helper kept out of pure `granth`.

use granth::outliner::{
    MAX_QUERY_TABLE_COLUMNS, MAX_QUERY_TABLE_ROWS, QueryTableColumn, QueryTableConfig,
    QueryTableProjectedRow, QueryTableProjection, format_epoch_ns_ymd, sanitize_table_cell,
};

fn format_priority_cell(priority: Option<u8>) -> &'static str {
    match priority {
        Some(1) => "[#A]",
        Some(2) => "[#B]",
        Some(3) => "[#C]",
        _ => "-",
    }
}

/// Projects and sorts query rows according to `config`, capped at [`MAX_QUERY_TABLE_ROWS`].
pub fn project_query_table(
    rows: &[srx_proto::GraphQueryRow],
    config: &QueryTableConfig,
) -> QueryTableProjection {
    let columns: Vec<QueryTableColumn> = if config.columns.is_empty() {
        QueryTableColumn::default_columns()
    } else {
        config
            .columns
            .iter()
            .copied()
            .take(MAX_QUERY_TABLE_COLUMNS)
            .collect()
    };
    let headers: Vec<String> = columns.iter().map(|c| c.header().to_owned()).collect();
    let mut ordered: Vec<&srx_proto::GraphQueryRow> =
        rows.iter().take(MAX_QUERY_TABLE_ROWS).collect();
    if let Some(sort_col) = config.sort_by {
        ordered.sort_by(|a, b| {
            let primary = match sort_col {
                QueryTableColumn::Page => a
                    .slug
                    .to_ascii_lowercase()
                    .cmp(&b.slug.to_ascii_lowercase()),
                QueryTableColumn::Task => a
                    .task_state
                    .as_deref()
                    .unwrap_or("ZZZ")
                    .cmp(b.task_state.as_deref().unwrap_or("ZZZ")),
                QueryTableColumn::Priority => a
                    .priority
                    .unwrap_or(u8::MAX)
                    .cmp(&b.priority.unwrap_or(u8::MAX)),
                QueryTableColumn::Due => a
                    .due_ns
                    .unwrap_or(i64::MAX)
                    .cmp(&b.due_ns.unwrap_or(i64::MAX)),
                QueryTableColumn::Block => a
                    .body_redacted
                    .to_ascii_lowercase()
                    .cmp(&b.body_redacted.to_ascii_lowercase()),
                QueryTableColumn::Path => a.rel_path.cmp(&b.rel_path),
                QueryTableColumn::Order => a.ord.cmp(&b.ord),
            };
            let directed = if config.sort_desc {
                primary.reverse()
            } else {
                primary
            };
            directed.then_with(|| a.slug.cmp(&b.slug).then_with(|| a.ord.cmp(&b.ord)))
        });
    }
    let projected_rows = ordered
        .into_iter()
        .map(|row| {
            let cells = columns
                .iter()
                .map(|col| match col {
                    QueryTableColumn::Page => sanitize_table_cell(&row.slug),
                    QueryTableColumn::Task => {
                        sanitize_table_cell(row.task_state.as_deref().unwrap_or("NOTE"))
                    }
                    QueryTableColumn::Priority => format_priority_cell(row.priority).to_owned(),
                    QueryTableColumn::Due => row
                        .due_ns
                        .map(format_epoch_ns_ymd)
                        .unwrap_or_else(|| "-".to_owned()),
                    QueryTableColumn::Block => sanitize_table_cell(&row.body_redacted),
                    QueryTableColumn::Path => sanitize_table_cell(&row.rel_path),
                    QueryTableColumn::Order => row.ord.to_string(),
                })
                .collect();
            QueryTableProjectedRow {
                slug: row.slug.clone(),
                rel_path: row.rel_path.clone(),
                ord: row.ord,
                cells,
            }
        })
        .collect();
    QueryTableProjection {
        columns,
        headers,
        rows: projected_rows,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use granth::outliner::{format_query_table_markdown, parse_outliner, parse_query_table_config};

    #[test]
    fn query_table_config_parses_logseq_properties_sorts_and_formats_markdown() {
        let doc = "- {{query (task TODO)}}\n  query-table:: true\n  query-properties:: [:page :priority :due :block]\n  query-sort-by:: priority\n  query-sort-desc:: false\n";
        let tree = parse_outliner("pages/q.md", true, doc);
        let cfg = parse_query_table_config(&tree.blocks[0]);
        assert!(cfg.enabled);
        assert_eq!(
            cfg.columns,
            vec![
                QueryTableColumn::Page,
                QueryTableColumn::Priority,
                QueryTableColumn::Due,
                QueryTableColumn::Block
            ]
        );
        assert_eq!(cfg.sort_by, Some(QueryTableColumn::Priority));
        assert!(!cfg.sort_desc);
        assert_eq!(format_epoch_ns_ymd(1_798_588_800_000_000_000), "2026-12-30");

        let rows = vec![
            srx_proto::GraphQueryRow {
                slug: "beta".to_owned(),
                rel_path: "pages/beta.md".to_owned(),
                ord: 1,
                body_redacted: "Task | pipe".to_owned(),
                task_state: Some("TODO".to_owned()),
                priority: None,
                due_ns: None,
                trust_rank: srx_proto::TrustRank::RepoUnverified,
            },
            srx_proto::GraphQueryRow {
                slug: "alpha".to_owned(),
                rel_path: "pages/alpha.md".to_owned(),
                ord: 0,
                body_redacted: "High prio".to_owned(),
                task_state: Some("TODO".to_owned()),
                priority: Some(1),
                due_ns: Some(1_798_588_800_000_000_000),
                trust_rank: srx_proto::TrustRank::RepoUnverified,
            },
            srx_proto::GraphQueryRow {
                slug: "gamma".to_owned(),
                rel_path: "pages/gamma.md".to_owned(),
                ord: 2,
                body_redacted: "Med prio".to_owned(),
                task_state: Some("DOING".to_owned()),
                priority: Some(2),
                due_ns: None,
                trust_rank: srx_proto::TrustRank::RepoUnverified,
            },
        ];
        let asc = project_query_table(&rows, &cfg);
        assert_eq!(asc.rows[0].slug, "alpha");
        assert_eq!(asc.rows[1].slug, "gamma");
        assert_eq!(asc.rows[2].slug, "beta");
        assert_eq!(asc.rows[0].cells[1], "[#A]");
        assert_eq!(asc.rows[0].cells[2], "2026-12-30");
        let md = format_query_table_markdown(&asc);
        assert!(md.contains("| Page | Priority | Due | Block |\n"));
        assert!(md.contains("Task \\| pipe"));

        let mut desc_cfg = cfg;
        desc_cfg.sort_desc = true;
        let desc = project_query_table(&rows, &desc_cfg);
        assert_eq!(desc.rows[0].slug, "beta");
        assert_eq!(desc.rows[2].slug, "alpha");
    }
}
