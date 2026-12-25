# Contributing

One person maintains this project, so the rules are short.

- **Issues are welcome.** Say what you ran, what you expected and what happened. Add
  the output of `mnemogate doctor --client claude-code`. Remove private paths,
  names, hosts and folder names from it first, and do not paste private notes.
- **Pull requests are not accepted by default.** Open an issue first. A pull request
  without an agreed issue is closed without a review.
- **There is no promised response time.**
- **Report a way past the gate in private.** [SECURITY.md](SECURITY.md) says how.

The MIT licence lets you fork the project and change it as you like.

## Run the tests

You need Python 3.12 or newer and a copy of this repository. Run the commands in its
top folder.

```sh
python -m pip install pytest
python -m pytest          # the short run
python -m pytest -m ""    # everything
```
