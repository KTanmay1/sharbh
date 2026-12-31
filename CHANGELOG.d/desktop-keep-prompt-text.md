section: Fixed
* The desktop chat keeps the typed text when `srxd` did not accept the message, and puts it back in the text box of the same session. A message that is too large is refused before it is sent.
* When the connection stops after `srxd` accepted the message, the text box stays empty and the desktop asks for a reload, so that the same work does not run two times.
