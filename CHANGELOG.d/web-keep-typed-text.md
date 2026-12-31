section: Fixed
* The web hub gives a typed chat message back when the session expired, when `srxd` does not answer, or when the message is refused. Before, the text was lost.
* A note edit that loses against a change in another tab is shown in the conflict message.
* When `srxd` is not available, the web pages say so, name `srx daemon start`, and use status 503. The socket path goes only to the server log.
