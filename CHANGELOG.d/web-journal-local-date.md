section: Fixed
* The web app now opens the journal of the local day of the server, the same as the command line. Before, it used the UTC day, so a user in India got the journal of the day before until 05:30.
* The command line and the web app now use the daylight saving time of the moment for the journal date. Before, the command line could be one day off near midnight in summer.
