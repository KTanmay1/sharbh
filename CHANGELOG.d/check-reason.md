section: Fixed
* When the quick check rejects an agent change, `srx` now shows a short reason: the first error lines, a timeout, or a tool that cannot start. Before, it showed only the raw JSON result.
* The reason has a size limit, has no terminal escapes, and has its secrets redacted.
