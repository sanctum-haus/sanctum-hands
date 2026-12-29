# Sanctum Hands

> **What it is:** a small Mac app that lets an AI agent click and type in 1 app, for 1 to 3 minutes, after your Touch ID.
> **Start here:** build it, install it, then run `sanctum hands status`. The steps are below.

An agent that may use your Mac can usually use all of it. Hands turns that around. Nothing is allowed until your finger says so, and then only 1 app, for a short time, with a log.

## What it does

- **Your finger opens it.** Each permission needs Touch ID. It lasts 60 seconds, and never more than 180.
- **1 app at a time.** The list is compiled into the app: Xcode, Mail, Notes, Safari and WhatsApp. Safari is tied to 1 exact website, and WhatsApp to 1 exact chat.
- **Some apps are never allowed.** System Settings, password managers, terminals, Finder and automation apps are refused, also after Touch ID.
- **Password fields stay closed.** Hands does not read or fill a field that macOS or the page marks as a password or a code, and it does not press a button that shows one.
- **Each action is written down first.** If the log cannot be written, the action does not happen. The text that was typed is never in the log.

Hands has no Full Disk Access, and it opens no network port. It listens on a socket that only your own account can open, and each call needs a token.

**What it does not do:** while a permission is open, each program of your account that can read the token can use it too, in the same app and until the same end. [SECURITY.md](SECURITY.md) has all the limits.

## Build and install

You need a Mac with Touch ID, macOS 14 or newer, and Xcode 16 or newer.

```sh
git clone https://github.com/sanctum-haus/sanctum-hands
cd sanctum-hands
make test
make sign
bash scripts/install-hands.sh
```

The last command asks for your password, because the app belongs to root after that. So no program of yours can change it.

Then open System Settings, Privacy & Security, Accessibility, and switch on "Sanctum Hands".

**Your own signature:** without a signing name, `make sign` signs for this Mac only. Then macOS asks you for the permission again after each new build. If you have a Developer ID, write 1 line into a file `house.mk`:

```make
SIGN_ID = Developer ID Application: Your Name (TEAMID)
```

## Use it

The commands come with the [Sanctum tool](https://github.com/sanctum-haus/sanctum-cli):

```sh
sanctum hands arm com.apple.Notes --ttl 60
sanctum hands tree
sanctum hands act @ax3 click
sanctum hands disarm
```

## Switch it off

```sh
bash scripts/kill-hands.sh
```

This stops the app, takes its permission away, and removes its socket. It works also when Hands does not answer.

## Change the list of apps

The list is in `Sources/SanctumHandsCore/AppList.swift`. Add the bundle name and the signer of your app, then build and install again. The list is part of the app on purpose: a setting in a file could be changed by the agent.

## How it is checked

[SPEC.md](SPEC.md) names the 7 gates in their order. The rules are also written as 13 theorems in [constitution/HandsLaw.lean](constitution/HandsLaw.lean), and Lean 4 checks the proof. The proof covers the rules, not the Swift code. The tests cover the code.

## License

[FSL-1.1-Apache-2.0](LICENSE): free to use, change and share, but not to sell as a competing product. Each version becomes Apache 2.0 after 2 years.
