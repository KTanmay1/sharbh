section: Fixed
* Workspace search now folds case for non-ASCII letters, so a query like `CAFÉ` matches `café` and `MÜNCHEN` matches `München`. Earlier it folded only ASCII letters, so an accented or umlaut query in a different case found nothing.
