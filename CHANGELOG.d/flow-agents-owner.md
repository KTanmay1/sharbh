section: Fixed
* Stop `srx-flow doctor` from reporting false agent drift in Prangri, Shulni, and Mandrh. Each of these repos renders its own agent files. `srx-flow agents render` and `srx-flow agents check` now refuse to run there and name `cargo xtask agents`, so they cannot overwrite those files.
