# Help with sanctum-hands

Thank you. The [guide of the organisation](https://github.com/sanctum-haus/.github/blob/main/CONTRIBUTING.md) has the general part. This page has what is special here.

## Set up and test

You need a Mac with macOS 14 or newer, and Xcode 16 or newer. For the proof you also need [Lean 4](https://lean-lang.org/install/).

```sh
make test    # the Swift tests. They need no permission and touch no app
make lean    # the proof
```

## Rules for a change

- **A new gate or a changed gate** needs a test that fails without it, and the same rule in `constitution/HandsLaw.lean`.
- **A new app in the list** needs its bundle name and its signer, and a reason why a program should use it.
- **No real names:** use made-up chats, people and teams in the tests.

## License of your change

Your change is published under the [license of this project](LICENSE). You keep your copyright.
