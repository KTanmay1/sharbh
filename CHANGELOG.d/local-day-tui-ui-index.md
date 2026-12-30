section: Fixed
* The terminal app and the desktop app now open the journal of the local day, like the command line and the web app.
* The template date `<% today %>` in the terminal app and the desktop app now uses the local day, not the UTC day.
* Note queries with `today`, `yesterday`, `tomorrow`, or a day offset such as `+7d` now start from the local day, with daylight saving time.
