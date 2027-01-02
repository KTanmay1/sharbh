section: Fixed
* Add one truthful line when the model stops an answer at the output token limit (OpenAI `finish_reason` length or Anthropic `stop_reason` max_tokens). The partial answer stays and the turn still reports success.
