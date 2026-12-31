section: Security

* Require a `srx-verify` receipt and a `srx-oracle` receipt for one tree before any path returns `Ship` (#1529).
* Add `--oracle-db` and related flags to `srx verify gate`. A missing or broken receipt gives `Hold` or `Block`.
* Add `srx-verify run --full` and the `complete` field, so a partial scan cannot support `Ship`.
