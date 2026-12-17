# AVM Event Relay v5.0.0

A Python 3.10+ poll/stage/drain utility. It reads AVM events from a Block
Manager and delivers each event to a loopback HTTP webhook. It needs no
wallet or key. One SQLite database represents one source, DApp/account,
event name and webhook; choose a fresh database for a different stream.

    python3 relay.py state.db init --source https://shellnet.ackinacki.org/graphql \
      --sink http://127.0.0.1:8080/events --address '<dapp_id>:<account_id>' \
      --event wallet.callback --from 1796436970 --overlap 120
    python3 relay.py state.db poll --through 1796437050
    python3 relay.py state.db drain --limit 20
    python3 relay.py state.db status

Replace the address and times with the exact source you intend. The time
range is inclusive and must be bounded. For testing, the GraphQL source
can also be an explicit HTTP loopback literal. The webhook accepts only
literal loopback HTTP, with no redirects, proxies, credentials, or
external hosts. Run from a directory where only the intended user can
read the database. Do not mix streams or edit checkpoint files by hand.

## What survives a restart

- Poll validates the page order, identity, scope and range. It writes the
  whole bounded scan and its time checkpoint in one SQLite transaction.
  A partial fetch or conflicting duplicate is not checkpointed.
- Drain claims the oldest pending event. An HTTP error stops the batch,
  leaving that event pending. Acknowledgment (HTTP 2xx) is recorded
  durably. A crash or timeout **after the receiver accepted but before
  local commit** can cause a repeat. The receiver must persist/deduplicate
  the stable Idempotency-Key atomically with its effect. This is
  at-least-once delivery for staged events, not exactly-once.
- A repeated poll rescans the configured overlap and can discover events
  indexed late. A later-indexed event can arrive out of chronological
  order. Late events outside that overlap require a deliberate backfill:

      python3 relay.py state.db backfill --from 1796436970 --through 1796437000

  Backfill does not move the primary checkpoint; it shares deduplication
  with ordinary polls. It does not prove a missing event never existed.
  This runner does not attest finality, and the checkpoint is not a
  completeness watermark. See the [SDK event paging notes](https://github.com/gosh-sh/avm-sdk/blob/072352bac1c682505625d60ed6b92ce6618db63c/docs/network.md#read-accounts-and-events).

No background processes or polling schedule are started by these commands.
Run another poll and drain when appropriate. If the bounded page limit
is reached, shorten the time range; no progress is committed for that
window. There is no automatic outbox pruning.

## Read-only backlog diagnosis

    python3 relay.py state.db inspect --limit 20
    python3 relay.py --version

Run `inspect` without any network access to see which staged event will be
delivered next, how much is queued, and any recorded delivery failures for
the oldest pending events. The sample is ordered by staging order, capped
at 100, and includes IDs but no event payloads, endpoints or wallet details.
`source_kind` distinguishes Shellnet configuration from a local fixture; it
does not authenticate the provenance of any event.

A caught HTTP error or connection failure increments a counter for that
event without marking it delivered or skipping it. Older databases may
lack this history. A zero counter means **no failure was recorded**, not
that no attempt occurred: crashes and earlier-version attempts are not
counted. An HTTP timeout does not prove the receiver had no effect. Fix
the loopback receiver and run `drain` again; the ID remains the same. No
automated retry policy, skip or pruning is introduced.

## Check a backlog budget without delivering events

    python3 relay.py state.db gate --max-pending 50 --max-failed-pending 0

Exit 0 when both supplied limits are met, 1 when a threshold is exceeded,
and 2 for invalid input or unreadable state. Limits are inclusive.
The optional failure threshold counts pending events with a recorded
HTTP failure, not attempts or previously delivered events. The command
reads one SQLite snapshot, does not contact the receiver, and neither
drains nor reschedules events.

## Test

    python3 -m unittest discover -s tests -v

The test suite uses real loopback HTTP, including a refused request,
pagination failure, late events, and a hard process exit after a 2xx.
The public Shellnet read attempted in this environment returned HTTP
403; live compatibility is not claimed. No external webhook was used.

The optional `gate --max-pending-bytes N` limit counts UTF-8 bytes of pending
payloads in the same read-only SQLite snapshot. Delivered records, SQLite
overhead, and unobserved receiver state are excluded. The gate returns an
over-budget result when the byte limit is exceeded, not when it is equaled.
