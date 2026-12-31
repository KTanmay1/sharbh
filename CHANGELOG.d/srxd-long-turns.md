section: Fixed
* A chat turn no longer stops after two minutes while the model works. `srxd` stops it only after 600 seconds without progress. Before, the answer ended in the middle and the edits of the turn were lost.
* A model server that accepts a request and then stays silent gives a clear message and exit code 1.
