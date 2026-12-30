section: Fixed
* The agent can now read all of a long command output, search result, or file. Earlier it saw only the first 512 characters of a result over 4 KiB, and each try to read the rest failed.
