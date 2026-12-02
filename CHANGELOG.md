# Changelog

## Unreleased

### Scheduler

* A failed handover is retried before the next scheduled one: after 1 minute, then 2, 4, 8 and so on, up to 30 minutes apart (`RETRY_DELAY_MIN_SECONDS`, `RETRY_DELAY_MAX_SECONDS`). Version 2.0.0 waited for the next scheduled handover, up to 12 hours later.
* A retry reuses the broadcast already created for the slot, so a failed bind no longer leaves one more broadcast on the channel for each attempt. Binding the stream is now a step of its own (`bind_persistent_stream`).
* If the reply to creating a broadcast is lost, the next try looks for an upcoming broadcast with the slot's title before creating another (`find_upcoming_broadcast`). An error while setting the description or thumbnail no longer loses a broadcast that was already created.
* A setup that finishes after the START time, for example after a slow stop, is taken live straight away. Before, START was missed and nothing went live until the next handover.
* A broadcast that failed to end at STOP is ended at the next retry or just before the next one goes live. Before, it was forgotten once the next one went live and could run past 12 hours.
* A retry that runs after the slot's start time keeps the slot's title and goes live straight away, with up to `RETRY_GO_LIVE_ATTEMPTS` go-live calls. If OBS has stopped, it is started again first.
* If the START event comes while the setup is still failing, the setup is tried at once instead of waiting for the next retry.
* If OBS is still streaming when the stream key is set, it is stopped first, because OBS refuses new stream settings while streaming.
* No retry starts within 15 minutes of the next scheduled stop (`RETRY_QUIET_SECONDS`), so a slow retry cannot run into the next handover.

## 2.0.0 (2026-12-02)

A rewrite of `stopstarter.py`. The folder layout and `passwords.txt` format are unchanged.

### YouTube

* Every HTTP request has a timeout, with automatic retry and backoff.
* Access tokens are refreshed before they expire, not after a 401.
* One persistent stream is reused for every broadcast (`REUSE_STREAM`, found by `STREAM_NAME`). Version 1 created a new stream and key each cycle.
* The monitor stream is turned off, so a broadcast goes from ready straight to live (`DISABLE_MONITOR_STREAM`). A transition that has already happened counts as success.
* Broadcast listing asks for 50 results. The default of 5 could miss the running broadcast.
* A broadcast running under an older name is picked up at start (`PREVIOUS_BROADCAST_NAMES`).
* Broadcast privacy is a setting (`BROADCAST_PRIVACY`).
* The go-live call is sent a little early so the broadcast starts on the scheduled second (`GO_LIVE_LEAD_SECONDS`).

### OBS WebSocket

* Replies are matched to their request by ID. Before, the unread reply to `StopStream` could be taken as the answer to the next request, so a running stream could read as stopped.
* Incoming data is buffered, so a message split across network reads, or two messages in one read, are handled.
* Data that arrives with the HTTP upgrade reply is kept. Before, OBS's Hello could be dropped and the connection failed.
* Messages sent in several frames are joined, pings are answered and close frames are handled.
* A read that times out part-way through a frame no longer loses the part already received.
* A socket error marks the connection as lost at once. Before, waiting on a closed socket could spin at full CPU until the deadline.
* The 16-bit frame length boundary is 65536, not 65516.
* The script waits for OBS to open at start, so it can be launched first.

### Scheduler

* A failed go-live is logged and the script keeps running. Version 1 called `exit(1)`.
* The `sleep(0)` busy-wait before an event is gone.
* A stop time in the last seconds of a minute no longer builds an invalid time.
* An event cannot fire twice.
* Ctrl-C exits cleanly and leaves the stream running.

### Other

* Timestamped logging to the console and a rotating `logs/stopstarter.log`.
* Each broadcast that goes live is noted in `logs/streams.jsonl`.
* MIT license added.

Several of the OBS WebSocket faults were reported by EmbryoSpace in #3.

## 1.0 (2025-09-07)

First public version.
