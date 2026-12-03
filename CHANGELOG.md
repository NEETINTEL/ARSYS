# Changelog

## Unreleased

### Scheduler

* A failed handover is retried before the next scheduled one: after 1 minute, then 2, 4, 8 and so on, up to 30 minutes apart (`RETRY_DELAY_MIN_SECONDS`, `RETRY_DELAY_MAX_SECONDS`). Version 2.0.0 waited for the next scheduled handover, up to 12 hours later.
* A retry reuses the broadcast already created for the slot, so a failed bind no longer leaves one more broadcast on the channel for each attempt. Binding the stream is now a step of its own (`bind_persistent_stream`).
* If the reply to creating a broadcast is lost, the next try looks for an upcoming broadcast with the slot's title before creating another (`find_upcoming_broadcast`), through every page of the list. If that lookup fails as well, nothing is created until a lookup works. A broadcast found this way is given its description and thumbnail. An error while setting the description or thumbnail no longer loses a broadcast that was already created.
* The request that creates a broadcast is no longer sent again on its own when the reply times out, arrives damaged or is a server error. Before, one slow reply could create up to five broadcasts in a single call.
* The slot is worked out from the STOP's scheduled time, not from the clock once the stop has finished. Before, a stop that ran past the START time moved the slot, and its title, to the next day, and nothing went live for 12 hours.
* A setup that finishes after the START time, for example after a slow stop, is taken live straight away. Before, START was missed and nothing went live until the next handover.
* A broadcast created less than two minutes before its slot's start time, or after it, is scheduled five minutes ahead. YouTube refuses a start time that has passed by the time the request arrives, and a request can take over a minute to get through. The broadcast still goes live straight away.
* A broadcast that failed to end at STOP is ended at the next retry or just before the next one goes live. If it is still running once the next one is live, ending it is tried again at the retry intervals for up to 24 hours (`RETRY_END_GIVE_UP_SECONDS`), unless it turns out to have ended or never to have been live. Before, it was forgotten once the next one went live and could run past 12 hours.
* A broadcast whose go-live was sent but never confirmed is ended at the next STOP, in case YouTube did take it live. Before, it was left as it was and could stay live alongside the next one.
* An unexpected error while ending a broadcast no longer stops the handover. Before, the next broadcast was not created and nothing went live until the handover after that.
* A retry that runs after the slot's start time keeps the slot's title and goes live straight away, with up to `RETRY_GO_LIVE_ATTEMPTS` go-live calls. If OBS reports that it has stopped, it is started again first.
* If the START event comes while the setup is still failing, the setup is tried at once instead of waiting for the next retry.
* If OBS is still streaming when the stream key is set, it is stopped first, because OBS refuses new stream settings while streaming.
* If OBS can't be restarted but YouTube is still receiving its stream, the handover goes ahead without the restart, as it did in 2.0.0. This covers a WebSocket that can't be reached, an OBS that does not answer and one that streams on through a stop. With one stream reused the key never changes, so an OBS left running feeds the new broadcast. YouTube's word is not taken within `OBS_STOP_SETTLE_SECONDS` of telling OBS to stop, when it can still report a stream that has just ended as active. Keep that setting at least a minute shorter than the time from a stop time to its start time, and longer than any Stream Delay set in OBS.
* A start whose reply from OBS is lost counts as a start if OBS is then streaming.
* No retry starts within 15 minutes of the next scheduled stop (`RETRY_QUIET_SECONDS`), and one whose setup has run into those 15 minutes does not go live. This keeps a slow retry from running into the next handover. If one runs past the stop all the same, the stop is done as soon as the retry ends.
* A retry that raises an error backs off like any other failed retry, and a retry delay set to 0 or less does not retry without pause.

### Other

* At start-up the broadcast to take over is looked for among the live ones first, then among those that have not started, each asked for by status, as well as in the plain list used before. Of several live broadcasts the one that started last is taken. Before, the first unfinished broadcast with the name in the plain list was taken. That list holds 50 of all the channel's broadcasts in no documented order, so an old broadcast that never started could be taken ahead of the live one, or the live one missed, and it was then not ended at the next STOP. Asking by status was suggested by EmbryoSpace in #3.
* The description file is read as UTF-8, with or without a byte-order mark, and in the system's own encoding only if that fails. Before, Windows read it in its own encoding, and a UTF-8 description with an emoji in it failed to load.
* An error reply from YouTube whose body is not in Google's usual shape is handled like any other error. Before, it raised an exception.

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
