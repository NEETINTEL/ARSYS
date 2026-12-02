# Changelog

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
