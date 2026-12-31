section: Fixed
* Stop `write_file` from overwriting a file that changed since the model read it in the same turn. The tool refuses the write and asks the model to read the file again. After two refusals for a file, the tool writes it. A file the model did not read this turn is still written, as before.
