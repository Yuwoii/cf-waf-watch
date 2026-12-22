# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

First public version, rewritten from a script in a private project the author runs.
[docs/design.md](docs/design.md#changes-from-the-original) lists what changed.

### Added

- Alerts for managed rule hits, blocked traffic, and request spikes per IP and per hostname, in windows of five minutes.
- Discord and Slack webhooks. Text that a visitor can choose is cleaned and shown as inline code.
- Cooldown per IP and hostname, exclusion of addresses and ranges, and a summary when more than ten sources stand out.
- A limit of 20,000 stored cooldowns, so that an attack from very many addresses cannot exhaust the memory.
- Catch-up of up to an hour after downtime, with one cursor for WAF events and one for traffic.
- `--test`, `--replay START END` and `--healthcheck`.
- Docker image and Compose file: uid 1000, read-only root filesystem, no capabilities, no ports.
