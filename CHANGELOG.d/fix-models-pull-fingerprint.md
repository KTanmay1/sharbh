section: Fixed
* `srx models pull` now saves a local endpoint only when a model engine answers there. Earlier it saved any program on port 11434, 8080, 1234, or 8000, for example a web page or Jenkins.
* When Ollama runs without a local model, `srx models pull` now says so and gives the next step. Earlier it said that the endpoint was ready.
