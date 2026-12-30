section: Fixed
* Read the cron fields of `srx schedule` in the local time of the computer, like standard cron. Earlier they were read as UTC, so in India a job for 09:00 ran at 14:30.
* A schedule that you moved to UTC by hand must go back to local time.
* At the end of daylight saving time, a job with one daily time runs one time. At the start, a job in the skipped hour does not run on that day.
* On Windows the fields are still read as UTC.
