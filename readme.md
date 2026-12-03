## Introduction

YouTube allows a channel to stream 24 hours a day but will not necessarily archive any stream that goes past 12 hours. For channels with 24/7 use cases, most have chosen to maintain continuous streams at the expense of making the content available to rewatch later on. However, the option to archive continuous streaming didn't really exist, since stopping and starting a stream every 12 hours, day after day is not really feasible for most – and even for those who can do it, it's something that's been difficult to do consistently, for lack of an automated solution up until this point.

The Automated Relay SYStem (ARSYS) represents a solution to that end. Created primarily using Anthropic's Claude AI, it's a relatively lightweight script that ends and starts a new YouTube livestream every 12 hours and has been successfully tested and implemented on the [NEET INTEL YouTube channel](https://www.youtube.com/@neetintel/streams) _(beginning with the 250901A stream)_.

## What it does

Twice a day, at times you set, ARSYS:

1. tells OBS to stop streaming and ends the current YouTube broadcast,
2. creates the next broadcast with your title, description and a thumbnail,
3. starts OBS again on the same stream key, and
4. takes the new broadcast live at the scheduled time.

Each broadcast stays under 12 hours, so YouTube archives all of them.

If creating or binding the broadcast, starting OBS or going live fails, it is tried again after 1 minute, then 2, 4, 8 and so on, up to 30 minutes apart, until it works or the next handover is close. A retry reuses the broadcast already created for that slot rather than creating another. If the old broadcast fails to end, ending it is tried again at each retry, just before the new one goes live and, if it is still running after that, at the same intervals for up to 24 hours. If OBS can't be restarted but YouTube is still receiving its stream, the handover goes ahead without the restart.

## Requirements

* Python 3.8 or newer with the `requests` package (`pip install requests`)
* A YouTube channel with live streaming enabled, and a Google Cloud project with the YouTube Data API v3 enabled
* OBS 28 or newer, which includes obs-websocket 5. For OBS 27.2.4 and up, install the [obs-websocket](https://github.com/obsproject/obs-websocket) plugin

## Setup

1. Put `stopstarter.py` in a folder of its own.
2. Create a `passwords/` folder next to it with two files (see [passwords/readme.md](passwords/readme.md)):
   * `client_secrets.json`, the OAuth client downloaded from the Google Cloud Console
   * `passwords.txt`, with your YouTube refresh token and the OBS WebSocket port and password
3. Optional: a `script_files/stopstarter_description.txt` with the description every broadcast gets.
4. Optional: a `thumbnails/` folder of `.jpg` or `.png` images. One is picked at random for each broadcast.
5. Set the options at the top of `stopstarter.py` (see below).
6. Start OBS, then run `python3 stopstarter.py`. It can also be started first and will wait for OBS.

Everything in `passwords/`, `thumbnails/`, `script_files/` and `logs/` is ignored by git, so your keys stay out of any fork you push.

## Configuration

All of it is at the top of `stopstarter.py`.

| Setting | Default | What it does |
|---|---|---|
| `BROADCAST_NAME` | `"LIVESTREAM"` | Start of every broadcast title. The date and an `A` (00:00 UTC) or `B` (12:00 UTC) follow it, such as `LIVESTREAM 261203A` |
| `PREVIOUS_BROADCAST_NAMES` | `[]` | Older names, so a broadcast still running under one is picked up at start |
| `STREAM_NAME` | `"LIVESTREAM"` | Title of the one YouTube stream (and stream key) that is reused for every broadcast |
| `BROADCAST_PRIVACY` | `"public"` | `"public"`, `"unlisted"` or `"private"` |
| `SCHEDULE_SETS` | 11:56 to 12:00 and 23:56 to 00:00 | Pairs of stop time and start time, in UTC |
| `GO_LIVE_LEAD_SECONDS` | `2` | How early the go-live call is sent, so the broadcast lands on the scheduled second |
| `YOUTUBE_CATEGORY_ID` | `"28"` | 28 is Science & Technology, 25 is News & Politics |
| `REUSE_STREAM` | `True` | Reuse one stream and key. Off, a new stream is made each time the script is started, then used until it is closed |
| `DISABLE_MONITOR_STREAM` | `True` | Go from ready straight to live, with no testing stage |
| `RETRY_DELAY_MIN_SECONDS` | `60` | Wait before the first retry of a failed handover. It doubles after each failed retry |
| `RETRY_DELAY_MAX_SECONDS` | `1800` | Longest wait between retries |
| `RETRY_GO_LIVE_ATTEMPTS` | `5` | Go-live calls in each retry. The scheduled go-live makes 30 |
| `RETRY_QUIET_SECONDS` | `900` | No retry starts this close to the next scheduled stop, and one that has run into this time does not go live |
| `RETRY_END_GIVE_UP_SECONDS` | `86400` | How long ending a broadcast that will not end is tried before giving up |
| `OBS_STOP_SETTLE_SECONDS` | `150` | How long after OBS is told to stop before YouTube's word that the stream is active is trusted again. Keep it at least a minute shorter than the time from a stop time to its start time, and longer than any Stream Delay set in OBS |

Logs go to the console and to `logs/stopstarter.log`. Each broadcast that goes live is also noted in `logs/streams.jsonl`.

## What changed in version 2

Version 2 is a rewrite of the same single file. The folder layout and `passwords.txt` are unchanged, so it can replace the old script in place. The full list is in [CHANGELOG.md](CHANGELOG.md). In short:

* Every YouTube request has a timeout and retries, so a hung connection can no longer stall the schedule.
* A failed go-live is logged and the script keeps running. Version 1 exited.
* One persistent stream and key are reused. Version 1 created a new stream every cycle.
* The OBS WebSocket client was rewritten: replies are matched to their requests, and messages that arrive split or joined are read correctly.
* Timestamped logging to a rotating file.

## Known limits

* No retry starts in the last 15 minutes before the next scheduled stop. A handover still failing by then is given up, and the next one starts fresh.
* A broadcast created for a handover that never went live is left on the channel as "upcoming" and has to be deleted by hand.
* If OBS goes on streaming for longer than `OBS_STOP_SETTLE_SECONDS` after it is told to stop and then stops by itself, the next broadcast can go live and then lose its stream until the next handover, as in version 2.0.0. A Stream Delay longer than that setting does this, and so does an OBS that is busy for minutes before it carries out the stop.
* The handover in progress is kept in memory only. If the script is restarted between a stop and the go-live after it, or while a failed handover is being retried, nothing goes live until the next handover.

## Credits

Written mostly with Anthropic's Claude. Thanks to [PaulusParssinen](https://github.com/PaulusParssinen) for the `.gitignore` that keeps secrets out of the repository, and to [EmbryoSpace](https://github.com/EmbryoSpace) for finding the OBS WebSocket faults fixed in version 2 ([#3](https://github.com/NEETINTEL/ARSYS/pull/3)).

Feedback, issues and pull requests are welcome.

## License

MIT. See [LICENSE](LICENSE).
