# Security policy

## Reporting a vulnerability

Please **do not open a public issue** for security problems.

Report them privately through GitHub's security advisories:
**Security → Advisories → Report a vulnerability** on this repository
(<https://github.com/Yuwoii/cf-waf-watch/security/advisories/new>).

Include what you found, how to reproduce it and what an attacker could do with it. Fixes are released on `main`.

## Scope

In scope, for example:

- the API token or the webhook URL ending up in a log line, an error message or an alert;
- the token or an alert being sent to any host other than `api.cloudflare.com` and the webhook's own, for example by
  following a redirect;
- a request to the watched site that makes an alert mention people, show a link or change its layout;
- a request that forges a log line;
- a request that suppresses alerts about its sender, or that stops the watcher, other than through the limits listed
  in the README.

Out of scope: Cloudflare, Discord and Slack themselves, and attacks that need someone who can already write to the
`.env` file, the state volume or the Docker socket.
