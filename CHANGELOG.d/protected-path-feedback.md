section: Fixed
* If the agent tries to change a protected file, for example `Cargo.toml`, the chat now names the file and says that it was not written. Before, you read only the answer of the model, which could say that the change was made (Refs #2138).
