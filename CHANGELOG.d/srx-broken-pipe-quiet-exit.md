section: Fixed
* `srx doctor | head` and other commands now exit without noise when the reader closes the pipe early. Before, `srx` stopped with a panic message. The exit code is `141`, the same as for other command-line tools that lose their output pipe.
