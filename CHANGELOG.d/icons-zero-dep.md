section: Changed

* Remove the `serde` dependency from `srx-icons` so the leaf crate links zero external crates.
* Drop the unused `Serialize` and `Deserialize` derives from `ColorToken`, `Rgb`, `ThemeVariant`, `IconMode`, and `GlyphGroup`.
* Add `tests/leaf.rs` to enforce the zero-dependency rule and the 20 KiB static-table budget.
