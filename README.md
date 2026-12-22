# cf-waf-watch

[![CI](https://github.com/Yuwoii/cf-waf-watch/actions/workflows/ci.yml/badge.svg)](https://github.com/Yuwoii/cf-waf-watch/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Get a Discord or Slack message when someone trips the WAF, or floods your site, on a Cloudflare **Free** zone.

A small Python program reads Cloudflare's GraphQL analytics every five minutes and posts to one webhook. It uses only
the Python standard library (3.12 or newer), keeps its state in one JSON file and opens no ports.

## What it does

It looks at your traffic in five-minute windows and alerts when, within one window:

| Alert | Condition | Default |
|---|---|---|
| Managed rule hit | an IP matches a Cloudflare managed rule at least once (exceptions below) | always on |
| WAF blocking traffic | an IP causes at least `WAF_MIN_EVENTS` block or challenge events | 5 |
| Request spike from an IP | an IP sends at least `IP_REQ_THRESHOLD` requests | 300 |
| Traffic spike on a hostname | a hostname receives at least `HOST_REQ_THRESHOLD` requests | 1000 |

- After an alert, the same kind of alert about the same IP or hostname stays quiet for `COOLDOWN_SECONDS` (six hours).
  A managed rule hit still gets through if the earlier alert was only about ordinary blocks.
- WAF events that let the visitor through do not count: a rule that was skipped or allowed the request, or a challenge
  that was solved or bypassed. The exception is a managed rule in log mode, which does alert.
- After downtime it catches up on the last hour.
- An alert counts as sent only when the webhook accepted it. Otherwise the window is checked again every five minutes,
  for up to an hour.
- In a large attack, each window yields at most ten detailed alerts about WAF events, ten about IPs and ten about
  hostnames, each with one message summing up the rest. The log names every source.
- It tells you when it has failed to read Cloudflare three times in a row, and when it recovers.

## What it does not do

- It does not block anything or change any Cloudflare setting. It needs only read access.
- It is not real time. Expect an alert roughly 2 to 7 minutes after the traffic, plus the time to query and send.
- It watches one zone and posts to one webhook. For a second zone, use a second checkout and set
  `COMPOSE_PROJECT_NAME` in its `.env` to another name. Without that, Compose commands in the second checkout act on
  the first watcher.
- It is not a log archive. It stores only its position, a failure count and the cooldowns, whose
  keys contain IPs and hostnames.

## How it works

```mermaid
flowchart LR
    cf[(Cloudflare GraphQL<br/>analytics)] -- "5-minute windows,<br/>2 min behind" --> w
    subgraph container [cf-waf-watch container]
        w[watcher] --> d["detect<br/>(thresholds)"] --> n["notifier<br/>(Discord or Slack)"]
        w <--> s[("/state/state.json<br/>cursors + cooldowns")]
    end
    n -- webhook --> chat([Your channel])
```

Windows start at :00, :05, :10 and so on (UTC). The watcher waits `INGEST_LAG_SECONDS` after a window closes, because
Cloudflare's analytics arrive a little late. Firewall events and traffic are read separately, so a problem with one
does not stop alerts from the other. Details: [docs/design.md](docs/design.md).

## Quick start

You need Docker with Compose v2, a zone on Cloudflare, and a Discord or Slack channel where you may add a webhook.

**1. Create a Cloudflare API token.** See [Token setup](#token-setup).

**2. Create a webhook.**

- Discord: channel settings → **Integrations** → **Webhooks** → **New Webhook** → **Copy Webhook URL**.
- Slack: create an app at <https://api.slack.com/apps>, turn on **Incoming Webhooks**, then **Add New Webhook to
  Workspace** and copy the URL.

Treat the URL like a password: anyone who has it can post to your channel.

**3. Configure.**

```sh
git clone https://github.com/Yuwoii/cf-waf-watch.git && cd cf-waf-watch
cp .env.example .env && chmod 600 .env
```

Open `.env` in an editor and fill in `CF_API_TOKEN`, `CF_ZONE_ID` and one webhook URL.

**4. Test, then start.**

```sh
docker compose build
docker compose run --rm cf-waf-watch --test
docker compose up -d
docker compose logs -f
```

`--test` tries every query the watcher uses and posts one message to your channel. It exits with 1 if anything fails.

There is no tagged release yet, so there is no prebuilt image; build it as shown.

**Later:**

```sh
docker compose up -d     # apply a changed .env (a plain restart does not)
docker compose down      # stop and remove; add -v to delete the state as well
git pull && docker compose build && docker compose up -d      # update
```

## Token setup

The token needs two read permissions on the zone you want to watch, and nothing else:

| Scope | Permission | Access |
|---|---|---|
| Zone | Zone | Read |
| Zone | Analytics | Read |

1. In the Cloudflare dashboard, open **My Profile → API Tokens** for a token tied to your user, or the account's
   **Account API tokens** page for one owned by the account. Choose **Create Token → Create Custom Token**.
2. Add the two permissions above.
3. Under **Zone Resources**, choose **Include → Specific zone →** your zone.
4. Create the token and copy it into `CF_API_TOKEN`. Cloudflare shows it only once.
5. The zone's **Overview** page shows the Zone ID (`CF_ZONE_ID`) and the Account ID (`CF_ACCOUNT_ID`, optional).

To check that a token is active, use the endpoint that matches its kind. An account-owned token is reported as invalid
by the user endpoint even when it works.

```bash
read -rs CF_API_TOKEN      # paste the token; it is not echoed or saved in the shell history

# token created under My Profile
curl -s -H "Authorization: Bearer $CF_API_TOKEN" https://api.cloudflare.com/client/v4/user/tokens/verify

# token created on the Account API tokens page
curl -s -H "Authorization: Bearer $CF_API_TOKEN" \
  https://api.cloudflare.com/client/v4/accounts/<account-id>/tokens/verify
```

"Active" says nothing about permissions; `--test` checks those.

## Configuration

Settings are environment variables, read from `.env` by Compose. They are checked at start, and all problems are
reported together. An empty value means the default.

| Variable | Default | Meaning |
|---|---|---|
| `CF_API_TOKEN` | (required) | Cloudflare API token, see above |
| `CF_ZONE_ID` | (required) | the zone to watch (32 hex characters) |
| `DISCORD_WEBHOOK_URL` | | set exactly one of these two |
| `SLACK_WEBHOOK_URL` | | set exactly one of these two |
| `CF_ACCOUNT_ID` | | with `CF_ZONE_NAME`, adds a link to the zone's security events |
| `CF_ZONE_NAME` | | the zone's domain, e.g. `example.com` |
| `WAF_MIN_EVENTS` | `5` | block or challenge events from one IP per window |
| `IP_REQ_THRESHOLD` | `300` | requests from one IP per window |
| `HOST_REQ_THRESHOLD` | `1000` | requests to one hostname per window |
| `COOLDOWN_SECONDS` | `21600` | quiet time per IP or hostname after an alert |
| `EXCLUDE_IPS` | | comma-separated IPv4/IPv6 addresses or CIDR ranges that never cause an IP alert |
| `INGEST_LAG_SECONDS` | `120` | how long to wait for Cloudflare's data, 0 to 900 |
| `STATE_FILE` | `/state/state.json` | state file; its directory must be writable. The Compose file sets this |

Requests from excluded addresses still count towards a hostname's total. The default thresholds suit a small site;
raise them if normal traffic sets them off. With `COOLDOWN_SECONDS=0`, alerts can repeat when a window is retried.

## Commands

Without an option the program watches until stopped; that is what `docker compose up -d` starts. For the others, use
`docker compose run --rm cf-waf-watch <option>`.

| Option | What it does |
|---|---|
| `--test` | check Cloudflare access and post a test message |
| `--replay START END` | check a past period, e.g. `2026-01-01T10:00:00Z 2026-01-01T11:00:00Z` |
| `--healthcheck` | used by Docker: exit 0 if healthy, 1 if not |

`--replay` posts **real alerts** to your webhook. It ignores the running watcher's cooldowns and leaves the state file
alone, but `COOLDOWN_SECONDS` applies within the replay: an IP or hostname that stands out in several windows is
normally reported only in the first. The period may be up to six hours long and must still be inside Cloudflare's
retention for your plan.

The container turns unhealthy when the watcher has stopped working through its loop, or when a check has failed three
times in a row. If the webhook was deleted, only `docker ps` shows it, and only after an alert has failed to go out
three times, five minutes apart. Docker then needs about three more minutes to change the status.

## Troubleshooting

| Message | Meaning |
|---|---|
| `configuration: ...` | A setting is missing or invalid. `docker compose up -d` reports success even so, and the container keeps restarting; `docker compose logs` shows this message. |
| `Cloudflare returned no zone for CF_ZONE_ID` | The token lacks Zone Read or Analytics Read on this zone, or the ID is wrong. Cloudflare sends an empty list in this case, not an error. |
| `Unauthorized`, `not authorized` | The token is wrong or expired, or lacks a permission. See [Token setup](#token-setup). |
| `does not have access to the path` | Your plan does not offer a dataset or field that the watcher needs. Please open an issue naming the path. |
| `webhook refused the message (HTTP 404)` | The webhook was deleted. Create a new one. |
| `result limit reached` | So much happened in one window that Cloudflare's row limit cut the data. For WAF events the counts are minimums; for requests some IPs or hostnames are missing. |
| `too many cooldowns, dropping ...` | So many sources caused alerts that not all can be remembered. The ones dropped can cause another alert before `COOLDOWN_SECONDS` is over. |
| `skipped ... older than the catch-up limit` | The watcher was down, or failing, for over an hour. Use `--replay` for the gap. |

## Security

- **Hostile text.** Paths, hostnames and rule names in an alert can be chosen by an attacker. They are cut to a fixed
  length, control and invisible characters are replaced, and the text is shown as inline code, so that they cannot mention people,
  add links or change the layout. User agents are counted but not shown.
- **Secrets.** The API token and the webhook URL are removed from every log line. Redirects are refused, so neither
  the token nor an alert can be forwarded to another host.
- **Container.** The image runs as uid 1000. The Compose file adds a read-only root filesystem, drops all
  capabilities and publishes no ports. The program needs outbound HTTPS to `api.cloudflare.com` and your webhook's host.

To report a vulnerability, see [SECURITY.md](SECURITY.md).

## Limitations

- Cloudflare samples analytics on busy zones. Request counts are then estimates, and WAF events are counted as returned,
  so the real number can be higher. One request can also cause several WAF events.
- Each window is judged on its own. Activity spread thinly over several windows can stay under every threshold.
- IPv6 is counted per address. A client that rotates addresses within its network can stay under the IP thresholds.
- At most 20,000 cooldowns are kept, to limit memory. In an attack from very many addresses the oldest are dropped, so
  alerts can repeat early.
- Events that Cloudflare delivers later than `INGEST_LAG_SECONDS` are missed.
- If alerts cannot be delivered for over an hour, the oldest windows are dropped, with a line in the log.
- If a connection breaks after the webhook accepted a message, that alert can arrive twice.
- The program depends on what Cloudflare offers on the Free plan today. Both datasets worked on a Free zone in the original
  program, but this version sorts and filters the traffic data in ways that have not been tried there yet.

**What has been tested:** the test suite uses synthetic data and fake servers. This version has not yet been run
against a live Cloudflare zone, Discord or Slack.

## Development

```sh
python3.12 -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
ruff check . && ruff format --check .
pytest            # no network access needed
```

## AI authorship

Claude (Anthropic) wrote most of the code, tests and documentation in this repository. It was extracted from a private
project that the author designed and runs. The author has not yet reviewed the code line by line.

This project is not affiliated with Cloudflare, Discord or Slack.

## License

[MIT](LICENSE) © 2026 Yuwoii
