section: Fixed
* Move the split-tier viewport commands from `srx browser` to `srx viewport`. Two commands had the name `browser`, so debug builds of `srx` stopped at startup, and other builds did not accept `srx browser navigate`.
* `srx browser` now controls only isolated profiles. For viewports, use `srx viewport open` and `srx viewport close`.
