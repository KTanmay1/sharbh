section: Fixed
* The web outliner editor no longer damages a note when you save it. It keeps the byte-order mark, the joiners inside emoji, and other invisible characters, and it keeps the line ends of the file. Before, each save changed the line ends to CRLF.
* A note with a NUL character opens read-only in the web editor, because a browser cannot keep that character.
