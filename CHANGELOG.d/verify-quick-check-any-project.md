section: Fixed
* The agent can now change files in a project that has no known check, such as a Go, Java, HTML, or document project, or a Node project without a test script. Earlier the quick check ran `cargo check`, failed, and the correct edit was dropped. The answer now says that no check is known.
