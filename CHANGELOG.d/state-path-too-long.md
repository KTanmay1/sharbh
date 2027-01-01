section: Fixed
* If the path of the state folder is too long for a socket, `srxd` now says so and names the limit before it makes a database. Before, it made four databases and then stopped with a `SUN_LEN` error (Refs #2256).
