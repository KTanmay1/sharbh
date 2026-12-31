section: Fixed
* Stop a command soon after an interrupt in a chat turn. The command and its child processes now stop within about one second. Before, the command continued to its timeout, so the interrupt did not stop it.
* Show the turn's closing notes in `srx chat` and `srx -p` text output. The reply now shows `Turn interrupted.` after an interrupt, and the Quick Check and apply notes after a streamed turn. Before, these two clients printed only the streamed tokens and dropped the closing notes, which the turn text still held.
