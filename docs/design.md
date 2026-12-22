# Design

A rewrite of a 222-line script from a private project the author runs. The purpose is unchanged; the deliberate
differences are listed under [Changes from the original](#changes-from-the-original).

## File layout

```
cf_waf_watch/__init__.py       __version__ = "0.1.0"
cf_waf_watch/__main__.py       argument parsing, wiring, signals, exit codes
cf_waf_watch/config.py         Config, load_config, logging with redaction
cf_waf_watch/transport.py      post_json: one HTTPS POST without redirects
cf_waf_watch/cloudflare.py     Cloudflare client: queries, row limits, error messages
cf_waf_watch/detect.py         pure functions: rows in, Alerts out
cf_waf_watch/notify.py         Alert model, sanitising, Discord and Slack notifiers
cf_waf_watch/watcher.py        state file, windows, main loop, replay, test, healthcheck
tests/                         one test_<module>.py per module, conftest.py, fixtures/*.json
scripts/scrub_check.py         checks the tree and history for private details
scripts/check_image.sh         the container checks of the CI section, also usable locally
pyproject.toml                 metadata, requires-python >=3.12, no dependencies, ruff and pytest settings (`pythonpath = ["."]`)
requirements-dev.txt           pinned pytest and ruff
Dockerfile  docker-compose.yml  .env.example  .dockerignore  .gitignore
README.md  CHANGELOG.md  SECURITY.md  LICENSE  docs/design.md
.github/                       workflows/ci.yml, workflows/release.yml, dependabot.yml, ISSUE_TEMPLATE/
```

Imports go one way: `__main__` → `watcher` → `cloudflare`, `detect`, `notify` → `transport`; `config` imports none of
them.

## Command line

`python -m cf_waf_watch [--test | --replay START END | --healthcheck]`; the options are mutually exclusive.

| Exit code | When |
|---|---|
| 0 | success, healthy, or stopped by SIGTERM/SIGINT |
| 1 | `--test` or `--replay` failed in any part; unhealthy |
| 2 | invalid configuration or arguments, or state directory not writable |

`--healthcheck` reads only `STATE_FILE`; it must work without the other variables. `--test` and `--replay` never read
or write the state file and do not check that it is writable.

## Configuration

```python
class ConfigError(Exception): ...  # .problems: list[str]


@dataclass(frozen=True)
class Config:
    api_token: str = field(repr=False)
    zone_id: str
    webhook_kind: Literal["discord", "slack"]
    webhook_url: str = field(repr=False)
    account_id: str | None
    zone_name: str | None
    waf_min_events: int
    ip_req_threshold: int
    host_req_threshold: int
    cooldown_seconds: int
    exclude: tuple[IPv4Network | IPv6Network, ...]
    ingest_lag_seconds: int
    state_file: Path

    @property
    def events_url(self) -> str | None: ...  # https://dash.cloudflare.com/<account>/<zone name>/security/events
    @property
    def secrets(self) -> list[str]: ...  # what setup_logging must remove
    def excluded(self, ip: str) -> bool: ...


def state_file(env: Mapping[str, str]) -> Path: ...  # all that --healthcheck needs
def load_config(env: Mapping[str, str]) -> Config: ...
def setup_logging(secrets: Iterable[str]) -> None: ...
```

Names and defaults are in the README table. Values are stripped, and empty means unset. `load_config` collects every
problem and raises once. A message names the variable and the rule, never the value of the token or a webhook URL.

| Variable | Rule |
|---|---|
| `CF_API_TOKEN` | required, printable ASCII, no whitespace |
| `CF_ZONE_ID`, `CF_ACCOUNT_ID` | 32 hex characters, lower-cased |
| `CF_ZONE_NAME` | hostname with at least one dot, lower-cased |
| webhook URLs | exactly one set; `https`, printable ASCII, no whitespace, with a host and a valid port if any, no user name or password. The host is not restricted, so compatible services work |
| `WAF_MIN_EVENTS`, `*_THRESHOLD` | integer ≥ 1 |
| `COOLDOWN_SECONDS` | integer ≥ 0 (0 = no cooldown) |
| `INGEST_LAG_SECONDS` | integer 0 to 900 |
| `STATE_FILE` | a path that ends in a file name |
| `EXCLUDE_IPS` | each item parsed with `ip_network(item, strict=False)`; an invalid item is an error |

`events_url` is `None` unless both account ID and zone name are set. If only one is set, log a warning.

Logs go to stdout as `<UTC time>Z LEVEL message`. The formatter runs over the **finished** line, including any
traceback: it replaces each secret with `[redacted]`, longest first, and then escapes control characters except the line
breaks of a traceback (also invisible characters, bidi controls and lone surrogates). Secrets are the token, the webhook URL, and the URL's path and query. A path or query shorter
than 8 characters is not used as a secret: redacting `/` would ruin every line. Hostnames from Cloudflare are logged
with `%r`.

## Transport

```python
MAX_BODY = 16 * 1024 * 1024


class TransportError(Exception): ...  # DNS, TLS, timeout, broken connection; message holds no URL


class ResponseTooLarge(TransportError): ...


@dataclass(frozen=True)
class Response:
    status: int
    headers: Mapping[str, str]  # keys lower-cased
    body: bytes


Post = Callable[[str, Mapping[str, str], object, float], Response]  # url, headers, payload, timeout


def post_json(url: str, headers: Mapping[str, str], payload: object, timeout: float) -> Response: ...
```

`post_json` uses `urllib` with an opener that does not follow redirects, because the default one copies the
`Authorization` header to the new host. The opener does not even read `Location`, because `urllib` raises a plain
`ValueError` when that is malformed. Every HTTP status, 3xx to 5xx included, returns a `Response`. It sets
`Content-Type: application/json` and `User-Agent: cf-waf-watch/<version>`. The client and the notifiers take a `Post`
argument, which is how tests avoid the network.

It reads at most `MAX_BODY` bytes and raises `ResponseTooLarge` beyond that. Rows contain paths and user agents chosen by
the client, so 10,000 requests with very long ones could otherwise exhaust the container's memory. `OSError` and
`http.client.HTTPException`, raised while connecting or while reading the body, become a `TransportError` that names
only the exception class. `read(n)` does not complain when the connection breaks early, so the length is compared with
`Content-Length`.

The limit is 16 MiB because one character outside the Basic Multilingual Plane makes Python store the whole decoded text
with four bytes per character. A 33 MiB response of that kind exceeded the container's 256 MiB in a test.
At just under 16 MiB per response, seven full responses peaked at 160 MiB.

## Cloudflare client

```python
WAF_LIMIT = 10_000
GROUP_LIMIT = 5_000


class CloudflareError(Exception): ...


@dataclass(frozen=True)
class Window:
    start: datetime  # aware UTC, whole seconds; start inclusive, end exclusive
    end: datetime


@dataclass(frozen=True)
class Rows:
    rows: list[dict]
    truncated: bool


class Cloudflare:
    def __init__(self, token: str, zone_id: str, post: Post = post_json): ...
    def firewall_events(self, w: Window) -> Rows: ...
    def requests_by_ip(self, w: Window) -> Rows: ...
    def requests_by_host(self, w: Window) -> Rows: ...
    def requests_of_ip(self, w: Window, ip: str) -> Rows: ...
```

Endpoint `https://api.cloudflare.com/client/v4/graphql`, timeout 30 s, one dataset node per request. Each query is
`{ viewer { zones(filter: {zoneTag: "…"}) { <node> } } }` with these nodes:

```graphql
# firewall_events
firewallEventsAdaptive(limit: 10000, filter: {datetime_geq: "…", datetime_lt: "…"}, orderBy: [datetime_ASC]) {
  datetime clientIP clientRequestHTTPHost clientRequestPath action source description
  clientCountryName clientASNDescription clientAsn userAgent }

# requests_by_ip
httpRequestsAdaptiveGroups(limit: 5000, filter: {datetime_geq: "…", datetime_lt: "…"}, orderBy: [count_DESC]) {
  count dimensions { clientIP clientCountryName } }

# requests_by_host: the same with
  count dimensions { clientRequestHTTPHost }

# requests_of_ip: the same, with clientIP: "…" added to the filter, and
  count dimensions { clientRequestHTTPHost edgeResponseStatus clientRequestPath }
```

Timestamps are `YYYY-MM-DDTHH:MM:SSZ`. Write values as string literals with `json.dumps`; the IP must first pass
`ipaddress.ip_address`. Do not use other datasets or ASN fields on the request dataset: on the Free plan
`firewallEventsAdaptiveGroups` and `httpRequests1mGroups` answer "does not have access to the path", and `clientAsn`
and `clientASNDescription` are denied on `httpRequestsAdaptiveGroups`.

**Row limits.**

- `firewall_events`: when a response holds `WAF_LIMIT` rows, discard it, split the window in half and query both
  halves. Split at most twice (four quarters, seven requests). If a quarter is still full, keep its rows and return
  `truncated=True`. Rows stay in time order.
- `firewall_events`: `ResponseTooLarge` counts as a full page and is split the same way. A quarter that is still too large
  is queried once more with `limit: 100` and marked truncated (at most eleven requests in all). 100 rows fit into
  `MAX_BODY` even with 160 KB each. If that fails too, it is a `CloudflareError`.
- A window of one second cannot be split; it is treated like a quarter.
- Cut every text value to 300 characters while the JSON is parsed (`object_hook`), so that long texts never pile up.
- The grouped queries are sorted by count, so a full page loses only the smallest groups. Set `truncated` when the
  page is full. For the two overview queries the watcher warns only if the last row also reaches the threshold.

**Errors.** Everything that goes wrong becomes a `CloudflareError` with a one-line message of at most 300 characters:

- `errors` in the body, at any HTTP status and even beside `data`: the first error's `message`;
- a non-200 status without such a body: `Cloudflare answered HTTP <status>`;
- invalid JSON or an unexpected shape: `unexpected response from Cloudflare`;
- `zones` is an empty list: `Cloudflare returned no zone for CF_ZONE_ID. The token needs Zone Read and Analytics Read
  on this zone (see "Token setup" in the README), or the zone ID is wrong.`;
- `TransportError`: its message.

The client does not retry. The window stays open and is queried again on the next pass, five minutes later.

Cloudflare allows 300 GraphQL queries per user in five minutes. A normal pass needs three. A full catch-up needs 36, plus
splits and up to ten detail queries per window. If the limit is reached anyway, the error is handled like any other
and the next pass continues at the cursor.

## Alerts and notifiers

```python
@dataclass(frozen=True)
class Untrusted:
    text: str  # anything that came from Cloudflare except a validated IP or a number


Line = tuple[str | Untrusted, ...]  # plain str = text written in our source code, an IP or a number


@dataclass(frozen=True)
class Field:
    name: str
    lines: tuple[Line, ...]
    inline: bool = False


@dataclass(frozen=True)
class Alert:
    title: str  # never contains untrusted text
    severity: Literal["critical", "warning", "info", "ok"]
    fields: tuple[Field, ...] = ()
    cooldown_keys: tuple[str, ...] = ()  # recorded once the alert is delivered
    log_text: str = ""  # short description for the log


class DeliveryError(Exception): ...


class Notifier(Protocol):
    def send(self, alert: Alert) -> None: ...  # returns only if the webhook accepted it


class DiscordNotifier:  # and SlackNotifier, same constructor
    def __init__(
        self, url: str, events_url: str | None, post: Post = post_json, sleep: Callable[[float], object] = time.sleep
    ): ...


def clean(text: str, limit: int = 100) -> str: ...
def render_discord(alert: Alert, events_url: str | None, now: datetime) -> dict: ...
def render_slack(alert: Alert, events_url: str | None) -> dict: ...
```

### Sanitising

`clean`, in this order:

1. replace each character in Unicode category C* (controls, bidi and zero-width characters, surrogates, unassigned),
   Zl or Zp with U+FFFD;
2. replace each backtick with `'`;
3. collapse whitespace runs to one space and strip;
4. cut to `limit` characters, ending in `…` when cut;
5. return `(empty)` if nothing is left.

An `Untrusted` part is always rendered as inline code: a backtick, the cleaned text, a backtick. For Slack, `&`, `<`
and `>` become `&amp;`, `&lt;` and `&gt;` **after** cutting, so an entity is never split. Plain strings are escaped
for Slack too. No field contains a bare IP: Slack would turn `:100:` inside an IPv6 address into an emoji. IPs appear in
titles, where `emoji` is false, and in the capped summary, where they are code.

A field value is built from whole lines. If the next line would exceed the platform's limit, stop and add
`… N more`. Never cut a rendered string.

### Payloads

Discord:

```json
{
  "username": "cf-waf-watch",
  "allowed_mentions": {"parse": []},
  "embeds": [{
    "title": "Managed rule hit: 192.0.2.10",
    "color": 15158332,
    "url": "https://dash.cloudflare.com/…",
    "timestamp": "2026-01-01T10:07:03Z",
    "fields": [{"name": "Paths", "value": "`/wp-login.php` ×12", "inline": false}]
  }]
}
```

Limits: title 256, field name 256, field value 1024, 25 fields, 6000 in total. Discord says only "characters"; count UTF-16 units, which is never too few. Colours:
critical `0xE74C3C`, warning `0xE67E22`, info `0x95A5A6`, ok `0x2ECC71`. Leave out `url` when there is none.

Slack:

```json
{
  "text": "Managed rule hit: 192.0.2.10",
  "unfurl_links": false,
  "unfurl_media": false,
  "blocks": [
    {"type": "header", "text": {"type": "plain_text", "text": "Managed rule hit: 192.0.2.10", "emoji": false}},
    {"type": "section", "text": {"type": "mrkdwn", "verbatim": true, "text": "*Paths*\n`/wp-login.php` ×12"}},
    {"type": "section", "text": {"type": "mrkdwn", "verbatim": true, "text": "<https://dash.cloudflare.com/…|Security events>"}}
  ]
}
```

Limits: header 150, section text 3000. One section per field; severity has no colour. Leave out the last block when
there is no URL.

### Delivery

Both notifiers share this logic. Timeout 15 s, at most three attempts per payload.

| Result | Action |
|---|---|
| 2xx | delivered |
| 429 | wait `Retry-After` seconds, clamped to 1–30 (2 if missing or not a number), then retry |
| 5xx, `TransportError` | wait 2 s, then retry |
| 400, 413 | the content was refused: send the alert once more with its title and no fields. If that fails, `DeliveryError` |
| other 3xx, 4xx | `DeliveryError` at once: `webhook refused the message (HTTP <status>)` |
| attempts used up | `DeliveryError` |

The title-only step matters: otherwise text chosen by an attacker that a platform rejects could suppress the alert.
Do not wait after the last attempt. Never log the response body.

The Discord notifier sets `wait=true` in the URL's query. According to Discord's documentation, a message that could not
be saved is otherwise not reported as an error.

## Detection

Pure functions: no clock, no I/O.

```python
def waf_alerts(rows: Rows, w: Window, cfg: Config, cooling: Callable[[str], bool]) -> list[Alert]: ...


@dataclass(frozen=True)
class IpSpike:
    ip: str
    country: str
    count: int


def ip_spikes(rows: Rows, cfg: Config, cooling: Callable[[str], bool]) -> list[IpSpike]: ...  # largest first
def ip_spike_alert(spike: IpSpike, detail: Rows | None, w: Window) -> Alert: ...
def host_spike_alerts(rows: Rows, w: Window, cfg: Config, cooling: Callable[[str], bool]) -> list[Alert]: ...
def cap(alerts: list[Alert], label: str) -> list[Alert]: ...


MAX_ALERTS = 10
```

IPs are normalised with `ipaddress` before grouping, comparing and building keys. A row whose IP does not parse is
skipped. Missing or null text is treated as `unknown`; a value of any other unexpected type is converted with `str`.

**WAF.** Actions are compared in lower case with underscores removed, because Cloudflare writes the same action both ways
(`managed_challenge` and `managedchallenge`) in different products. An event is *passed* if its action is `allow`,
`skip`, `bypass`, `log` or `rewrite`, or ends in `solved`, `bypassed`, `skipped` or `withheld`. Every other action, unknown ones included, is *mitigated*. An event is *managed*
if its source is `firewallManaged` and it is mitigated or its action is `log`. Other events are ignored. Per IP that is
not excluded:

- any managed event → severity critical, key `managed:<ip>`. The title is `Exploit attempt blocked: <ip>` if every
  managed event has the action `block`, else `Managed rule hit: <ip>`. Delivery records `managed:<ip>` **and**
  `waf:<ip>`.
- else at least `waf_min_events` mitigated events → severity warning, key `waf:<ip>`, title
  `WAF blocking traffic: <ip>`.

If the key is cooling, log it at INFO and send nothing. Fields: Source (country, AS number, AS name), Events (total and
count per action), Window (date and times of the first and last event, UTC), Hosts, Rules and Paths (top 5 each, actions too;
a rule with no description shows the event's source), and User agents (number of distinct values, plus
`(rotating, likely a scanner)` above 3). With `truncated`, write the total as `at least N`. Order: critical first,
then by event count.

**Traffic.** Counts for the same IP or host are added up before comparing. An IP that is not excluded with at least
`ip_req_threshold` requests → `Request spike from <ip>`, warning, key `ip:<ip>`; fields Requests, Window, Country,
Hosts (top 5), Edge status (top 5), Top paths (top 8). With `detail=None`, or a detail query without rows, the last three are left out. A host with at
least `host_req_threshold` → `Traffic spike on a hostname`, warning, key `host:<lower-case host>`, with the host in a
field. Excluded IPs count towards hosts. Thresholds are never scaled: a window is at most five minutes long.

**Cap.** `cap` keeps the first ten alerts and replaces the rest with one: `N more <label>`, the highest severity among
them, a field listing the first ten `log_text`s (as `Untrusted`), and all their cooldown keys. The watcher logs the
`log_text` of every capped alert, since the summary silences sources it does not list. For IP spikes, cap
before fetching details, so there are at most ten detail queries per window; build the capped remainder with
`detail=None`. IP and host spikes are capped separately. The labels are `sources tripping the WAF`,
`IPs with request spikes` and `hostnames with traffic spikes`.

## State

```json
{
  "version": 1,
  "heartbeat": 1767261900.0,
  "checks": {
    "waf":     {"cursor": 1767261600, "failures": 0, "failure_notified": false},
    "traffic": {"cursor": 1767261600, "failures": 0, "failure_notified": false}
  },
  "cooldowns": {"waf:192.0.2.10": 1767261723.4}
}
```

Times are Unix seconds; a cursor is a multiple of 300 and marks the end of the last finished window.

- Load once at start and keep the state in memory. A missing file means a fresh start. Unreadable JSON, another
  version or a wrong shape (including a non-finite number or a cursor that is not a multiple of 300): log a warning and
  start fresh.
- Save by writing `<file>.tmp` in the same directory, flush, `fsync`, `os.replace`. Mode 0600.
- Every save sets the heartbeat. Save at start, after each delivered alert, after each finished or failed window, and
  before each sleep.
- If the save at start fails, exit 2, before any alert is sent. A later failure is logged and the program goes on in
  memory; the old heartbeat then turns the container unhealthy.
- Drop expired cooldowns on save. A key is cooling while `0 <= now - recorded < cooldown_seconds`; a time in the
  future counts as expired.
- Keep at most `MAX_COOLDOWNS = 20_000` and drop the oldest beyond that, with a warning in the log. One managed rule hit
  is enough for two keys, so a client that rotates IPv6 addresses could otherwise fill the memory that the watcher
  shares with the health check, which loads the same file. Dropping a key can repeat an alert, at the usual limit of
  eleven messages per kind and window, but never suppress one. The limit also applies to a replay, which has no file.

Healthy means that the file is readable, the heartbeat is at most 900 s old and no check has `failures >= 3`.
Otherwise print one line with the reason and exit 1.

## Main loop

```python
WINDOW = 300
MAX_CATCHUP = 3600


class Watcher:
    def __init__(
        self,
        cfg: Config,
        cf: Cloudflare,
        notifier: Notifier,
        stop: threading.Event,
        now: Callable[[], float] = time.time,
    ): ...
    def run_pass(self) -> float: ...  # do all due work, return seconds until the next pass
    def start(self) -> None: ...  # load the state and prove that it can be saved, else StateError
    def run_forever(self) -> None: ...  # start, then passes until stop is set
    def replay(self, start: datetime, end: datetime) -> bool: ...
    def test(self) -> bool: ...


def healthcheck(state_file: Path, now: float) -> tuple[bool, str]: ...
```

In one pass, with `ready = floor((now - lag) / 300) * 300`, do this for `waf`, then for `traffic`:

1. No cursor: set it to `ready - 300`, so the first pass checks one window.
2. Cursor more than 3600 s ahead of `ready`: the clock was moved back. Log a warning and set it to `ready`. If it is
   ahead by less, there is nothing to do yet.
3. Cursor older than `ready - 3600`: log `skipped <from>..<to>, older than the catch-up limit` as a warning and move it
   to `ready - 3600`.
4. While the cursor is before `ready`: query and evaluate `[cursor, cursor + 300)`, deliver the alerts in order, move
   the cursor and set `failures` to 0. Record an alert's cooldown keys right after its delivery. Log one line per
   window with the number of rows and alerts.
5. On `CloudflareError` or `DeliveryError`: log it, add 1 to `failures`, leave the cursor alone and go on to the next
   check. Alerts already sent for this window are in cooldown and are not repeated on the retry (with
   `COOLDOWN_SECONDS=0` they are).

An unexpected exception in a check is handled like step 5 but logged with its traceback, so that one odd row cannot
stop the program. Its message goes to the log only; the failure notice below names just the exception class. If only the detail query for an IP spike fails, log it and send the alert without details.

After the checks, for each one: if `failures >= 3` and `failure_notified` is false, send
`cf-waf-watch cannot complete the <waf|traffic> check` (info, last error as `Untrusted`) and set the flag. If
`failures == 0` and the flag is set, send `cf-waf-watch recovered: <check>` (ok) and clear it. The flag changes only if
the delivery worked, so a notice is tried again on the next pass. A failed notice does not add to `failures`.

`run_pass` returns `ready + 300 + lag - now`, at least 1 and at most 300, with `now` read again at the end of the pass.
The upper limit matters if the clock was moved back during the pass. `run_forever` waits
with `stop.wait(seconds)`. SIGTERM and SIGINT set `stop`; it is also checked before each window and each alert. A window
interrupted this way stays open: its cursor does not move and it does not count as a failure, and neither does an error
that occurs once `stop` is set. The notifier's `sleep` is `stop.wait`, so a shutdown is not held up by a retry pause.
The signal handler sets `stop` from a new thread, because it can interrupt `stop.wait()` while that holds the event's
own lock.

**Replay.** Both times need an offset or `Z` and are converted to UTC; whole seconds; `start < end <= now`; at most six
hours. Otherwise exit 2. Split the period into windows of 300 s from `start` (the last may be shorter), run both checks
with an empty in-memory cooldown table and send real alerts. Stop at the first error, or when `stop` is set, and return
`False`. Print the totals and, after an error, the start of the window that failed, so that the replay can be resumed.

**Test.** Run all four queries on the latest finished window and log the result of each; `requests_of_ip` uses 192.0.2.1
and normally returns no rows. This way `--test` shows whether the plan accepts every query, even on a quiet zone. Then
send `cf-waf-watch test message` whatever the outcome, with a field saying whether Cloudflare access works, and the
zone name if set. Return `True` only if all queries and the message worked.

## Changes from the original

| Original behaviour | Here |
|---|---|
| An empty zone list raised `IndexError` | a message naming the two missing permissions |
| The cooldown was recorded before sending; a failed delivery lost the alert for six hours | recorded after delivery; the window is retried |
| Firewall rows beyond 10,000 were dropped silently | the window is split; anything still cut is logged and marked `at least` |
| Traffic was grouped by IP, host, path and status with a limit of 5,000 and no order, so a varied attack could push itself out of the result | overview queries sorted by count, details only for the offenders |
| After downtime one window of up to an hour was checked with thresholds scaled up, which could hide a short spike | always five-minute windows, thresholds never scaled |
| A short `POLL_SECONDS` made the thresholds stricter, a long one diluted them | setting removed; there is one pass per window |
| A traffic query failure repeated the WAF check for the same window, and both shared one cursor | one cursor per check |
| `allow`, `skip`, `log` and solved challenges counted as blocks | ignored, except managed rules in log mode |
| "Exploit attempt blocked" was shown even when nothing was blocked | title depends on the action |
| A managed rule hit was silenced by an earlier alert about ordinary blocks | separate cooldown keys |
| One message per IP without a limit | ten per check and window, then one summary |
| `EXCLUDE_IPS` compared strings, so other spellings of an IPv6 address did not match | parsed addresses and CIDR ranges |
| Webhook: 5xx not retried, `Retry-After` not limited, three 429s gave up without a log line | see [Delivery](#delivery) |
| Backticks, newlines and links in paths and hosts were passed on | see [Sanitising](#sanitising) |
| Redirects were followed with the token attached | redirects refused |
| Failure counter in memory; the failure notice was tried once | kept in state and retried until delivered |
| State saved after a failed poll with only the heartbeat to show for it | still saved, but failures are recorded and make the container unhealthy |
| An unwritable state file was noticed only after alerts had gone out, repeating them on every restart | checked first |
| `--replay` printed times with another UTC offset as if they were UTC | converted; times without an offset are refused |
| Discord was not asked to confirm that it had saved a message | asked with `wait=true` |
| `--test` exited 0 when delivery failed and did not contact Cloudflare | checks both and exits 1 |
| SIGTERM was not handled as PID 1 | clean stop |
| The webhook was set in `DISCORD_ALERT_WEBHOOK`, Discord only | `DISCORD_WEBHOOK_URL` or `SLACK_WEBHOOK_URL` |
| `CF_ZONE_NAME` had a default, so `CF_ACCOUNT_ID` alone gave the dashboard link | no default; the link needs both |
| Hostnames that differ only in upper and lower case were counted apart | counted together, shown in lower case |
| The hostname was part of the title of a traffic spike alert | in a field, as untrusted text |
| Rows were grouped by whatever text the IP field held | rows whose IP does not parse are skipped |
| `--replay` accepted a period of any length | at most six hours |
| The number of stored cooldowns was not limited | at most 20,000; the oldest are dropped |

## Container

`python:3.15-alpine`, one stage, no `pip install`: copy `cf_waf_watch/` and `LICENSE` to `/app`. Set
`PYTHONDONTWRITEBYTECODE=1`, `PYTHONUNBUFFERED=1` and `STATE_FILE=/state/state.json`. Create `/state` owned by
1000:1000, `VOLUME /state`, `USER 1000:1000`, `WORKDIR /app`,
`ENTRYPOINT ["python", "-m", "cf_waf_watch"]`, and OCI labels like the image labels in the release workflow.

Compose: service and project name `cf-waf-watch`, no `container_name` (it would stop a second instance); image `ghcr.io/yuwoii/cf-waf-watch:${CF_WAF_WATCH_VERSION:-latest}`
with `build: .`; `env_file: .env`; `STATE_FILE` fixed under `environment`; named volume `state:/state` with the
bind-mount alternative in a comment; `restart: unless-stopped`, `read_only: true`, `cap_drop: [ALL]`,
`no-new-privileges:true`, `mem_limit: 256m`, `pids_limit: 32`, json-file logs 3 × 10 MB, no ports. Health check:
`["CMD", "python", "-m", "cf_waf_watch", "--healthcheck"]`, interval 60 s, timeout 10 s, start period 30 s, retries 3.

## Tests

`pytest`, no network: `conftest.py` replaces `socket.socket.connect` with a function that fails, except for loopback.
Fixtures imitate the response shapes above and use only 192.0.2.0/24, 198.51.100.0/24, 2001:db8::/32, `example.com`
and made-up IDs. Each fixture file has a top-level `"_comment": "synthetic, not recorded from a real zone"`.

- **config:** defaults; all problems in one error; empty equals unset; neither and both webhooks; the token and URL
  never appear in an error, `repr` or log line, including a traceback; a webhook URL with the path `/` leaves other
  slashes in the log alone.
- **transport** (loopback `http.server`): a redirect is returned and the target gets no request; 4xx and 5xx return a
  `Response`; a refused connection and a body cut short give a `TransportError` without the URL; a body over the limit
  gives `ResponseTooLarge` (patch `MAX_BODY` to a small value); a redirect with a malformed
  `Location` is still a `Response`.
- **cloudflare:** each query contains the expected node, filter and order; every row of the error list, including the
  empty zone list; splitting at the limit yields no lost or doubled rows; still full after two splits → `truncated`,
  seven requests; too-large responses → split, then `limit: 100`; long text values are cut.
- **detect:** just below and at each threshold; ignored, unknown and log-mode actions, with and without underscores; both managed titles; managed
  hit while `waf:` is cooling; excluded IPv6 in another spelling and by CIDR; null fields; unparsable IP; 11 offenders
  → ten alerts plus one carrying the remaining keys.
- **notify:** for both platforms, hostile strings (backticks, newlines, `@everyone`, `<!channel>`, `<@U0EXAMPLE>`,
  `[x](https://example.com)`, a bare URL, bidi and zero-width characters, 10,000 characters, 4-byte characters):
  outside the escaped code span no untrusted character appears, and every platform limit holds, the 6000 total
  included. Every row of the delivery table, with recorded sleeps.
- **watcher** (fake clock, client and notifier): first pass; aligned windows; catch-up of 12 windows; gap over an
  hour; clock moved back; failed delivery on the second of three alerts, then retry sends only two; one check failing
  while the other moves on; failure notice once, retried if undelivered, then recovery; corrupt state; restart keeps
  cursor and cooldowns; the oldest cooldowns dropped above the limit; `stop` set between two alerts leaves the window
  open; a lag above 300 s; unwritable state sends nothing; `--test` runs all four queries and fails if any does;
  replay leaves the state file alone; health in each case.
- **command line:** exit codes; `main` with a fake `Post`: Discord and Slack each get their own payload with the
  events link, secrets are redacted, and a signal cuts a retry pause short; `--healthcheck` with only `STATE_FILE`
  set; SIGTERM ends a subprocess with 0. That subprocess is a small helper script in `tests/` that calls `main` with a
  fake `Post`, so it contacts nobody.
- **scrub check:** in a temporary repository, GitHub's own commit addresses pass and another address is found.

A test must fail when its fix is reverted. Check that by hand for the cooldown, split and sanitising tests.

## CI

`ci.yml` runs on pushes to `main`, on pull requests and through `workflow_call`, with `permissions: contents: read`:

- **test:** Python 3.12 (oldest supported) and 3.15 (the image), `pip install -r requirements-dev.txt`, `ruff check .`, `ruff format --check .`, `pytest`.
- **scrub:** checkout with `fetch-depth: 0`, then `python scripts/scrub_check.py --history` with
  `SCRUB_PRIVATE_PATTERNS` from the secret of that name. Add `--require-private` only on a push to `main` of this
  repository (a fork has no secret) whose actor is not `dependabot[bot]`.
- **compose:** copy `.env.example` to `.env`, then `docker compose config --quiet`.
- **docker:** build the image without pushing and load it. Then run `scripts/check_image.sh`: with `--read-only --cap-drop ALL --network none`: no
  configuration → exit 2 and a message naming the missing variables; `--healthcheck` on an empty volume → exit 1;
  `id -u` prints 1000; and `/state` is writable.

`release.yml` runs on tags `v*.*.*`: CI, then an amd64 and arm64 image to GHCR (`packages: write` on that job only),
then a GitHub release from the matching CHANGELOG section (`contents: write` on that job only). Dependabot covers
`github-actions`, `pip` and `docker`, monthly. Use the current major version of each action.

## Not verified against live services

`orderBy: [count_DESC]` and the `clientIP` filter on `httpRequestsAdaptiveGroups` have not been tried with a Free-plan
token; the original used neither. Cloudflare's own documentation shows the sort on this dataset. Before the first release, run `--test` with a real token: it exercises both. If the
plan refuses either, the fallback is the original's single grouped query, with a warning whenever the page is full.

Also unconfirmed: the exact spelling of the less common firewall actions, and whether the dashboard link in `events_url`
still opens the events page directly. Cloudflare's documentation says that adaptive datasets keep at least 31 days on
every plan, while the author's experience was a shorter period, so the README gives no number.
