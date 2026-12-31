section: Fixed
* When `srx-web` or `srx-bots` is absent in a packaged install, `srx up`, `srx web`, and `srx bots` state that it is not part of this package yet. Before, they told the user only to run `cargo build`.
