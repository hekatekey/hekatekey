# Security policy

Hekatekey is an identity server: a vulnerability in it is a vulnerability in
every application that trusts it. Please report security issues privately.

## Reporting

- Email admin@hekatekey.dev, or use GitHub's private vulnerability reporting ("Report a vulnerability" on
  the repository's Security tab).
- Do not open a public issue, pull request or discussion for a suspected
  vulnerability.
- Include what you found, how to reproduce it, the affected version or
  commit, and its impact as you understand it.

We aim to acknowledge a report within three working days and to agree on a
disclosure timeline with you. We credit reporters who want to be credited.

## Scope

In scope: everything in this repository — authentication and session
handling, token issuance and verification, the seal and key handling, the
storage layer, and the `hekatekey` binary.

Out of scope: vulnerabilities in dependencies with no Hekatekey-specific
impact (report them upstream), deployments that ignore the documented
settings (for example listing untrusted networks in `trustedProxies`, or
serving over plain HTTP with `secureCookies` off), and denial of service by
sheer request volume.

## Supported versions

Hekatekey has not had a stable release yet; fixes land on `main`.
