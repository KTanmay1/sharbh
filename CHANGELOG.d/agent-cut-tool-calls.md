section: Fixed
* When a model reply is cut off in the middle of an action, the agent now asks one more time and then says clearly that the step did not run. Earlier the user got the broken JSON text as the answer.
* When a model asks for more than 16 actions in one reply, the agent now tells the model that the rest did not run. Earlier it dropped them without a word.
