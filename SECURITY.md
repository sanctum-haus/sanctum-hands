# Security

This program can click and type in other apps. So a way around 1 of its 7 gates is a security problem, also when it looks small.

## Report it in private

- [Write a private report](https://github.com/sanctum-haus/sanctum-hands/security/advisories/new) on GitHub.
- Or send an email to security@sanctum.run.

Please do not open a public issue.

Tell us the commit, your version of macOS, the steps, and what an attacker gets.

## What happens then

The [security page of the organisation](https://github.com/sanctum-haus/.github/blob/main/SECURITY.md#what-happens-then) has our goals: an answer in 3 working days, an assessment in 7, and a repair in 90 days or less.

## What it protects, and what it does not

- **It protects** your Mac from a program that has the token of Hands, as long as no lease is open.
- **It does not protect** an open lease from your other programs. While a lease is open, each program of your account that can read the token can use it, in the same app and until the same end.
- **It does not protect** you from what you approve. After Touch ID, the caller can use that 1 app for up to 3 minutes, inside the limits of [SPEC.md](SPEC.md).
- **It does not protect** a Mac on which somebody already has root.
