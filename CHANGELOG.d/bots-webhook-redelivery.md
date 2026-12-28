section: Fixed
* `srx bots webhook drain` no longer loses a webhook when it cannot reach the configured `srxd`. A later drain delivers it, and one failing webhook does not block the others in the batch.
* `srx bots webhook drain` no longer drops a webhook after a transient storage or rate-limit error; a later drain retries it. A forged webhook is still rejected.
* `srx bots routine resume` exits with code 75 while a drain dispatches a step of the run. Try again after the claim ends, at most 120 seconds later.