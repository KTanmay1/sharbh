section: Fixed
* The terminal app restores the terminal when it gets `SIGTERM` or `SIGHUP`. Before, the shell stayed without echo and without Ctrl-C.
