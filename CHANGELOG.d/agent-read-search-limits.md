section: Fixed
* The agent can now read lines and find search matches after the first 256 KiB of a file, up to 1 MiB.
* The agent now learns when a search, file list, or file read does not show everything, and when a start line is past the end of the file. Earlier it got a short or empty result without a word.
