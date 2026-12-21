# overwing-responder

Carries out, on your side and with your own credentials, what an
[Overwing Harrier](https://overwing.ai/harrier) incident asks for: disable an identity, block an
address. A signed webhook comes in, one of your own commands runs, and a report goes back so the
incident shows how long containment took.

Overwing never holds your credentials and never runs anything on your systems. It asks, in the
webhook, and only when you have switched the response step on for your account. This program is
what answers. It runs inside your environment, so the whole of it is here to read before you run
it: two files, no dependencies.

The guide is [Harrier against an intrusion run by agents](https://overwing.ai/harrier/intrusion-response).

## Get it

With Node 22.18 or later (the sources run as they are; there is no build step):

```
git clone https://github.com/frod27/overwing-responder
cd overwing-responder
cp sample/config.example.json config.json      # then make the rules yours
node src/cli.ts check --config config.json
```

## Run it

```
node src/cli.ts test  --config config.json --webhook sample/webhook.example.json   # what a webhook would lead to; runs nothing
node src/cli.ts test  --config config.json --webhook sample/notice.example.json    # the same for one of Harrier's notices
OVERWING_WEBHOOK_SECRET=... OVERWING_API_KEY=... node src/cli.ts serve --config config.json
```

- `OVERWING_WEBHOOK_SECRET`: the secret of your Overwing webhook. Required. A request whose
  signature does not match it is refused.
- `OVERWING_API_KEY`: used only to report back what was done. Make a key of scope `respond` for it: that key can report on incidents and do nothing else. The key that sends events (`swarm`) cannot report, because it sits where an intruder would find it.
  Without it the responder acts and logs, and reports nothing.
- `OVERWING_RESPONDER_NAME`: a name for this responder in the reports.

The secret and the key are for the responder alone. A command it runs is never given them.

It listens on `127.0.0.1:8790` unless the config says otherwise. Put it behind whatever already
terminates TLS for you, and set your Overwing webhook to that address. Then switch the response
step on:

```
curl -X PUT https://overwing.ai/api/v1/swarm/config \
  -H "Authorization: Bearer $OVERWING_API_KEY" -H "Content-Type: application/json" \
  -d '{"response": {"enabled": true, "minSeverity": "critical"}}'
```

## The config

```json
{
  "dry_run": true,
  "min_severity": "critical",
  "max_actions_per_hour": 10,
  "state_file": "overwing-responder-state.json",
  "pass_env": ["AWS_PROFILE", "AWS_REGION"],
  "allow_private_sources": false,
  "protect": ["arn:aws:iam::\\d{12}:user/break-glass", "ip:(::ffff:)?198\\.51\\.100\\.7"],
  "rules": [
    {
      "name": "quarantine an IAM user",
      "action": "revoke_identity",
      "detectors": ["decoy_touch"],
      "match": "arn:aws:iam::\\d{12}:user/([A-Za-z0-9+=,.@_-]{1,64})",
      "run": ["aws", "iam", "put-user-policy", "--user-name", "{1}", "--policy-name", "overwing-quarantine", "--policy-document", "file://sample/deny-all.json"]
    }
  ]
}
```

A rule says: for this action, when the target matches this expression in full, run this command.
`{target}` is the whole target and `{1}` to `{9}` are the expression's groups. The first rule that
matches wins. The actions Overwing can ask for are `revoke_identity`, `block_source`,
`rotate_secrets` and `quarantine_surface`.

| Field | Default | What it is |
|---|---|---|
| `listen` | `127.0.0.1`, port `8790` | Where the responder listens: `{ "host": ..., "port": ... }`. |
| `overwing_url` | `https://overwing.ai` | Where reports go. |
| `dry_run` | `true` | Nothing is run. Each step is logged and reported as what would have run. |
| `min_severity` | `critical` | `critical`, or `high` to act on high and critical incidents. |
| `approved_min_severity` | the same as `min_severity` | From which severity an action somebody approved on the incident is acted on: `low`, `medium`, `high` or `critical`, never above `min_severity`. See "An action somebody approved". |
| `max_actions_per_hour` | `10` | How many actions may be taken in an hour. 100 at most. |
| `command_timeout_seconds` | `30` | How long a command may take. 300 at most. |
| `state_file` | `overwing-responder-state.json` | The file the responder keeps its memory in. A relative path is taken from the folder of the config file. `null` keeps the memory in the process only: see the warning below. |
| `pass_env` | `[]` | Names of environment variables a command may see, besides `PATH`, `HOME`, `LANG` and `TZ`. |
| `on_notice` | `null` | A command of your own, as a list of arguments, run when one of Harrier's notices arrives. `null` runs nothing. See "Harrier's other webhooks". |
| `allow_private_sources` | `false` | Lets `block_source` act on private, loopback and unspecified addresses. |
| `protect` | `[]` | Regular expressions. A target that matches one, in full, is never acted on. |
| `rules` | none; required | The rules: `name`, `action`, `match`, `run`, and optionally `detectors`. With no rule, nothing is ever run. |

A field the responder does not know is an error, so a misspelt one is not silently ignored.
`node src/cli.ts check --config config.json` prints what the config amounts to.

### An action somebody approved: `approved_min_severity`

In your Overwing account you can say, action by action, who decides: your responder is asked at
once, or only once somebody has approved that target on the incident (in the dashboard, or with a
key of scope `approve`). An approved action arrives like any other, marked `"approved": true`:

```json
{ "action": "revoke_identity", "surface": null, "actors": ["arn:aws:iam::111122223333:user/svc-reports"], "detectors": ["sweep"], "reason": "...", "approved": true }
```

To the responder it is an action like any other. The same rules answer it, a target in `protect`
is never acted on, a rule that names `detectors` answers it only if they are its own, and it counts
against the hourly cap. The one thing an approval can change is the severity it takes:

- `min_severity` is the bar for what nobody approved. It stands in for a person: with nobody
  looking, only a severe incident is acted on.
- `approved_min_severity` is the bar for what somebody did approve. It is the same as
  `min_severity` unless you set it, so a responder whose config says nothing about approvals acts
  on exactly the incidents it acted on before approvals existed.
- Set it lower, and an approved action is acted on where an unapproved one is not. A sweep alone
  is a `medium` incident: with `"min_severity": "critical"` and `"approved_min_severity":
  "medium"`, nothing is done about it by itself, and the one identity that was approved is
  disabled, if one of your rules answers it. Everything else in that webhook that nobody approved
  is left alone.

An approved action below `approved_min_severity` is not acted on, and the responder says so: it
reports the step as `skipped` with the reason, once for that target on that incident, so whoever
approved it can see on the incident that nothing was done and why. (Once while the responder
runs, and only with `OVERWING_API_KEY` set: after a restart it says it again, and a report that
did not get through is sent again at the next webhook.)

A step that waits for the hourly cap is held to these bars again when its turn comes, with the
config as it is then. Raise a bar and restart, and what was queued under the lower one is not
run: it is reported as `skipped`, with the reason.

`sample/webhook.approved.example.json` is such a webhook. Try it against your config:

```
node src/cli.ts test --config config.json --webhook sample/webhook.approved.example.json
```

With the sample config, lowering the bar is not enough to act on it: the sample's two rules
answer what a touched decoy found (`"detectors": ["decoy_touch"]`), and this approval is of a
sweep. The step is skipped for want of a rule until you write one that answers it.

Know what an approval is before you lower this bar. The responder cannot check one: it sees a
signed webhook that says an action was approved. In your Overwing account an approval is made by
a person signed in, or by a key of scope `approve`, and it rests on the incident's evidence, which
for most findings is events your own senders reported. So:

- Whoever holds a key that sends events can make an incident name any identity, and a person in a
  hurry can approve it.
- Whoever holds both a key of scope `approve` and a key that sends events can have a responder
  with a lowered bar act on a name of their choosing, with nobody looking.
- Whoever holds your webhook secret could always make the responder act, by sending a webhook
  that says `critical`. Lowering this bar gives them nothing they did not have.

That makes `protect` matter more, not less: list the identities and addresses that must never be
acted on, whoever says so.

### A rule for some detectors only: `detectors`

Each action in a webhook may say which of Harrier's detectors it comes from:

```json
{ "action": "revoke_identity", "surface": null, "actors": ["arn:aws:iam::111122223333:user/svc-reports"], "detectors": ["decoy_touch"], "reason": "..." }
```

A rule with `detectors` matches only an action whose detectors are all in the rule's list. The
rule above quarantines an IAM user when the request comes from a touched decoy (`decoy_touch`).
It does not match a request that comes from `sweep`, nor one that comes from `decoy_touch` and
`sweep` together: to answer both, list both. An action that names no detectors does not match a
rule that has `detectors`. A rule without `detectors` matches whatever the action comes from.
The names are Harrier's own, such as `decoy_credential`, `decoy_touch` and `sweep`.

Overwing may name one identity in two actions, each from its own detector. A target is still
acted on once for an incident: by the first rule that answers it, and not again when a later
webhook names it from another detector. So if you give one action two rules, a strict one for
`decoy_touch` and a milder one for the rest, an identity the milder rule has handled is not
handed to the strict rule later in the same incident.

### What a command is given: `pass_env`

A command is run with `PATH`, `HOME`, `LANG` and `TZ` from the responder's environment, when they
are set, and with the variables `pass_env` names. It is given nothing else of that environment,
and never `OVERWING_WEBHOOK_SECRET` or `OVERWING_API_KEY`: a config that lists either is refused.

If a command reads its settings or its credentials from the environment, list those variables:
`AWS_PROFILE` and `AWS_REGION`, for example, or `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` and
`AWS_SESSION_TOKEN`. Files under your home directory are found as before, because `HOME` is
passed. This is about what a command is handed. A command still runs as the responder's user,
with whatever that user can read.

### Blocking an address: `block_source`, `allow_private_sources`, `protect`

For `block_source`, a target is acted on only when it is `ip:` followed by one IPv4 or IPv6
address. A range (`ip:0.0.0.0/0`), a name (`ip:unknown`) or anything else is skipped, and the
report says why.

The address a decoy key was tried from can be your own: a NAT gateway, a proxy, a load balancer.
Blocking it would cut off your own traffic. So unless `allow_private_sources` is `true`, the
responder does not block an address that is:

- unspecified: `0.0.0.0/8`, `::`
- loopback: `127.0.0.0/8`, `::1`
- private: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`, `fec0::/10`
- shared or link-local: `100.64.0.0/10`, `169.254.0.0/16`, `fe80::/10`, and any address with a zone (`fe80::1%eth0`)
- any of the IPv4 ranges above written as IPv6, such as `::ffff:10.0.0.1`

That default cannot know your public addresses. Put your own egress addresses in `protect`: the
addresses your traffic leaves from, such as NAT gateways, proxies, VPN exits and office networks.

`protect` is matched against the target as it is written. The responder does not compare
addresses by value, and one address can be written in more than one way, so write each
expression for the spellings your systems report. In the config above,
`"ip:(::ffff:)?198\\.51\\.100\\.7"` covers `198.51.100.7` as it is and as `::ffff:198.51.100.7`,
the form in which a log often gives an IPv4 address.

### What it remembers: `state_file`

The responder remembers three things: which targets it acted on for which incident (for seven
days), when the actions of the last hour were decided (they count against
`max_actions_per_hour`), and which steps wait for that cap. It keeps them in `state_file`, which
by default is `overwing-responder-state.json` in the folder of the config file.

- The file is written before a webhook is answered and before a command starts. It is written as
  a new file and renamed over the old one, so it is never half written, and only the responder's
  user can read it (mode 0600).
- It holds incidents, targets and times, and for a step that waits, the incident's severity and
  whether the action was approved. It never holds a command: what runs is decided from the config
  each time.
- A missing file is an empty memory. A file that cannot be read as the responder's state stops
  `serve` from starting, with a message that names the file: repair it, or move it away to start
  with an empty memory. `serve` also writes the file once as it starts, and does not start if it
  cannot.
- A step that was decided, but whose command had not started when the responder stopped, stays in
  the file as queued and is run after the next start, like any other queued step. A command that
  was running when the responder stopped is not run again: check that one by hand.
- While `dry_run` is on, the file is read and nothing is added to it. What was only rehearsed
  does not count as done, and does not use the hourly cap, once you turn `dry_run` off.
- If the file cannot be written while the responder serves, it logs `state_save_failed` and goes
  on with the memory it has. Fix the cause before the next restart.
- One responder to a state file.

**`"state_file": null` keeps the memory in the process only.** After a restart the responder has
forgotten what it did: a webhook replayed within five minutes of the restart runs again, the
hourly cap starts from zero, and the steps that waited for the cap are lost. Use it only for a
responder that stays in `dry_run`.

### The hourly cap and the queue

At most `max_actions_per_hour` actions are taken in an hour. A step over the cap is not dropped.
It is reported as `skipped`, with a reason that says it is queued, and it waits. The responder
looks at the cap once a minute and runs what waits, oldest first, as room appears. It reports
each of those steps again when it runs it.

- A step that has waited more than 24 hours is not run. It is reported as `skipped`, with that
  reason.
- A queued step is checked again when its turn comes, against the config as it is then:
  `protect`, the rules, `dry_run`, and the severity the responder acts from (`min_severity`, or
  `approved_min_severity` for an action that was approved). A step queued by a release before 0.4
  does not say what its severity was, and is not held to that last one.
- Going back to a release before 0.4 with steps still queued: that release does not hold a queued
  step to either bar. Empty `pending` first if any of them was let in by a lowered bar.
- At most 1,000 steps wait at one time. Past that, a step is reported as `skipped` and is not
  queued.
- A queued step runs when its turn comes even if the incident was closed in the meantime. To
  cancel what is queued, stop the responder, set `pending` to `[]` in the state file, and start
  it again.

## Harrier's other webhooks

Harrier sends your webhook five more signed events. They are about your account, not about an
incident, and they ask for nothing. The responder checks each as it checks an incident's webhook
(the signature, and that it is less than five minutes old), answers `200`, and writes one line to
its log: `"event": "notice"`, the type, and the notice's fields. It plans no step, runs none of
your rules and reports nothing back.

| Webhook | What it says | What to do when you see it |
|---|---|---|
| `swarm.allowance` | Your account has used most of the month's events (`"state": "warning"`), or an event was refused for the allowance (`"state": "refused"`). | At `refused`, Harrier is no longer storing what you send, except events that touch a decoy. Send less, or raise the allowance, and find out what sent so much: using up an allowance is one way to stop being watched. |
| `swarm.scan_truncated` | More events arrived in a scan's window than a scan reads. The oldest were not looked at. | Find the sender that is flooding. It may be a fault of your own, or somebody burying what they did. |
| `swarm.long_look_truncated` | The same for the long look, over many hours. | The same. |
| `swarm.connector_quiet` | A connector that was delivering (`aws`, `okta`, `entra`, `google-workspace`) has delivered nothing for `quiet_for_hours`. | Check that its delivery stream, rule, event hook or job still exists and still runs. A feed that was cut says nothing of its own end: this notice is the only sign of it. |
| `swarm.connector_resumed` | That connector has delivered again. | Nothing was stored between `quiet_from` and `quiet_to`: read that span in the source's own log. One record and nothing accepted is what a delivery made up to end the silence would look like. |

A signed webhook of a type this version does not know is accepted the same way: answered `200`
and logged as `"event": "unknown_type"`. An endpoint that refuses what it does not handle makes
the sender count a failure and try less often, and a notice that a connector went quiet is given
up on after five failed tries. Only a request whose signature does not match, or that is more than
five minutes old, is refused.

Of a notice, the log keeps each field whose value is a number or a short string with no line
break in it. Anything else in it is left out.

### A command of your own for notices: `on_notice`

A line in a log is easy to miss. `on_notice` names one command to run when a notice arrives: a
script that pages somebody, or posts to a channel.

```json
"on_notice": ["/usr/local/bin/tell-oncall", "--from", "overwing-harrier"]
```

The notice is added after your arguments, as arguments: its type, then `created_at=...`, then each
field as `name=value`. For a connector gone quiet the command above is run as:

```
/usr/local/bin/tell-oncall --from overwing-harrier swarm.connector_quiet created_at=2026-12-08T11:00:00.000Z connector=okta last_delivery_at=2026-12-07T10:00:00.000Z quiet_for_hours=25 quiet_after_hours=24
```

- It is a list of arguments, run with no shell, as a rule's command is. Nothing of the notice is
  put inside an argument you wrote, so `on_notice` takes no placeholders, and nothing that is
  added can be read as an option: each begins with a fixed word or a field's name.
- With `dry_run` on it is not run: the log says what would have run (`"event": "notice_command"`,
  `"status": "dry_run"`).
- It is run once for a notice. The same notice arriving again within ten minutes is logged and
  the command is not run again. This is remembered in the process only.
- At most `max_actions_per_hour` of these commands run in an hour, counted apart from the actions
  taken for incidents. One over the cap is not run and not queued; the notice is still in the log.
- It is given the same environment as a rule's command, has `command_timeout_seconds` to finish,
  and what it did is logged and not reported to Overwing.

## What keeps it from doing more than it was asked

- A request is refused unless its signature matches your webhook secret, and unless it is less
  than five minutes old. A request of more than 1 MB is refused.
- Nothing runs unless Overwing asked (`response.requested`), the incident is at or above
  `min_severity`, and one of your rules matches the target in full. With no rule, nothing runs. A
  severity the responder does not know counts as the lowest.
- An action somebody approved on the incident is held to `approved_min_severity` instead, which is
  `min_severity` unless you set it lower. Only an action marked exactly `"approved": true` counts,
  and it is held to every other rule here like any other action.
- A rule that has `detectors` answers only an action whose detectors are all in its list.
- A command is a list of arguments, run with no shell. A target can fill an argument. It cannot
  choose the program, cannot be an option (a target that starts with `-` is refused), and cannot
  carry a line break.
- What a target fills cannot turn an argument into an option either. If an argument starts with
  `-` once it is filled, and the rule did not write that `-` itself, the step is skipped and the
  report says why. An argument the rule begins with `-`, such as `--reason={target}`, is your own
  option and is allowed. If a value may rightly begin with `-`, write the option and its value as
  one argument, as in `--user-name={1}`.
- A command is given `PATH`, `HOME`, `LANG`, `TZ` and the variables `pass_env` names. It is never
  given the webhook secret or the API key.
- `block_source` acts only on `ip:` followed by one address, and not on a private, loopback or
  unspecified address unless `allow_private_sources` is set.
- A target that matches `protect` is never acted on.
- A target is acted on once for an incident, by the first rule that answers it, however often the
  webhook repeats and whether or not the responder was restarted in between. This is remembered
  for seven days.
- At most `max_actions_per_hour` actions (no config can set it above 100), and a restart does not
  reset the count. A step over the cap waits its turn and is not run after 24 hours. Each command
  has `command_timeout_seconds` to finish.
- The state file never holds a command. A step read from it is run only as your config allows at
  that moment, with the command your own rule names.
- `dry_run` is on until you turn it off: every step is logged and reported as what would have run.
- Reports go to your `overwing_url` and nowhere else, whatever a webhook says.
- A notice, or a webhook of a type the responder does not know, leads to no step. The one command
  a notice can lead to is the one you named in `on_notice`, with the notice as its last arguments.

`npm test` covers each of these.

## What it sends back

One line for each target: the action, the target, `done`, `failed`, `skipped` or `dry_run`, and
the rule's name with the command's exit code, or the reason it was skipped. When a command fails,
the last line it wrote to standard error is added, cut to 300 characters. Nothing else of a
command's output is sent.

A step that waits for the hourly cap is reported twice: as `skipped` when it is queued, and again
when it is run or given up on.

## Changes in 0.4

- An action somebody approved on the incident (`"approved": true`) can be held to a lower severity
  than the rest: `approved_min_severity`. It is the same as `min_severity` unless you set it, so
  a config that does not set it acts on the incidents it acted on before. The next two points are
  what does change for such a config.
- An approved action that is below that bar is reported as `skipped`, with the reason, once for
  the target. It used to be dropped with nothing said.
- A step that waited for the hourly cap is held to `min_severity` (and an approved one to
  `approved_min_severity`) as the config stands when it runs. It used to be held only to the
  rules and the `protect` list of that moment.
- `sample/webhook.approved.example.json` is a webhook with an approved action, for `test`.

## Changes in 0.3

- Harrier's five notices about your account are logged, each as one line. They were already answered
  `200`, with nothing in the log to show that one had come.
- A signed webhook of a type the responder does not know is logged as `unknown_type`.
- `on_notice` names a command of your own to run when a notice arrives. Off unless set.
- `test` says what a saved notice would lead to. It used to end with an error for anything that
  was not an incident's webhook.

## Changes in 0.2

- A command no longer inherits the responder's environment. List what it needs in `pass_env`.
- The responder keeps a state file beside the config. Its user must be able to write there, or
  `state_file` must point somewhere it can.
- A step over the hourly cap is queued and run later. It used to be dropped.
- `block_source` acts only on `ip:` followed by one address, and by default not on a private one.
- A step is skipped when what the target fills would make an argument start with `-`.
- A rule may be limited to some detectors with `detectors`.
- A webhook may be up to 1 MB. The limit was 256 KB.

## License

MIT.
