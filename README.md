# SailPoint Log Viewer

A small, local, Splunk-like tool for reading SailPoint logs. It runs on your laptop, reads
log files from a folder (for example a mapped network drive to the SailPoint server), and
gives you search, field filters, a timeline, stats tables and charts in your browser.

It is plain Python with **no extra packages**, so it runs the same way on any laptop that has
Python 3.8 or newer (Windows, macOS or Linux).

## Quick start (Windows)

1. Install Python 3 from <https://www.python.org/downloads/> if it isn't there yet
   (`run.bat` finds it even if it's not on PATH).
2. Copy this whole folder to the laptop (e.g. `C:\Tools\SailPointLogViewer`).
3. Double-click **`run.bat`**. A browser tab opens at `http://127.0.0.1:8765/`.
4. In **Log sources** on the left, choose what to read:
   * **Open file…**: pick one or more log files (the normal Windows file picker).
   * **Open folder…**: pick a folder; every log file in it (and its sub-folders) is read, and
     new files that appear there later are picked up on **Refresh** / **Follow**.
   * or type a path and press **Add path**: a mapped drive `Z:\logs`, a UNC path
     `\\sailpoint-server\share\logs`, or a single file `Z:\logs\sailpoint.log`.
5. Search. Tick **Follow** to pick up new lines every few seconds while the logs grow.

### Logs from a Docker container (SailPoint running in Docker on this PC)

Click **Browse…** and pick the container under **Running Docker containers**, or type
`docker:iiq-app` (your container's name) in the box and press **Add**. The viewer then reads:

* the container's console output (`docker logs`): Tomcat **and** IdentityIQ messages, because the
  IIQ image logs to the console. Shown as `sourcetype=docker:console`.
* every log file in the Tomcat logs folder inside the container (`/usr/local/tomcat/logs`):
  `catalina.*.log` (`sourcetype=tomcat:catalina`), `localhost_access_log.*.txt`
  (`sourcetype=tomcat:access`, with `status`, `method`, `path`, `clientip` fields), and the others.
  New files (e.g. tomorrow's `catalina` file) are picked up on **Refresh** / **Follow**.

To read an extra folder inside the container: `docker:iiq-app:/opt/other/logs`.

It only uses read-only docker commands (`docker ps`, `docker logs`, and `docker exec` running
`find`, `stat` and `tail`); it never stops, restarts or changes the container. Docker Desktop must
be running. Tomcat writes most lines both to the console and to `catalina.*.log`, so you can
narrow to one with `sourcetype=docker:console` or `sourcetype=tomcat:*`.

Useful searches for Tomcat:

```
sourcetype=tomcat:access status>=500 | stats count by path
sourcetype=tomcat:access | timechart span=5m count by status
sourcetype=docker:console level=ERROR | table _time logger message
SEVERE OR level=ERROR | top exception
```

You can also start it from a terminal and index a folder right away:

```
python app.py "Z:\logs"
python app.py --port 9000 --no-browser
python app.py --data D:\slv-index        # keep the index somewhere else
```

macOS / Linux: `./run.sh` or `python3 app.py /path/to/logs`.

Press **Ctrl+C** in the console window to stop it.

## Is it safe?

* **Read-only on your logs.** Log files are only ever opened for reading. The app never
  writes, moves, renames or deletes anything in the log folder or on the SailPoint server.
  "Remove" and "Clear index" only remove entries from the app's own index.
* **Stays on your laptop.** The app makes no internet or network calls of its own, has no
  telemetry, and loads no external scripts, fonts or CDNs. The only network traffic is your
  laptop reading the files you point it at (for a mapped drive, the normal Windows file share).
  For a Docker source it runs only read-only `docker` commands on this PC (see below).
* **Only you can reach it.** The web page is served on `127.0.0.1` (this laptop only, not
  your network). The app opens your browser with a private start-up link; that browser then
  gets a secure cookie, and every request also needs the page's key. Other websites open in
  your browser, and other people signed in to the same PC, can't use it. Requests for other
  host names are refused. The key is stored in your own `.sailpoint_log_viewer\key` file.
* **Safe with hostile log text.** Log lines are always shown as plain text, CSV exports defuse
  values that Excel would run as formulas, and the Docker option accepts only plain container
  names and folders (no shell commands).
* **Doesn't block the server's logging.** On Windows, files are opened so the program writing
  the log can keep appending, renaming and rotating it while the viewer reads.
* **Where data is kept.** A searchable copy of the indexed events is stored in
  `%USERPROFILE%\.sailpoint_log_viewer\index.db` (or the `--data` folder). Logs can contain
  identity data, so treat that folder like the logs themselves. Use **Clear index** or delete
  the folder when you no longer need it. Files you upload by drag-and-drop are copied to
  `...\.sailpoint_log_viewer\uploads` and deleted again when you remove them or clear the index.
* The code is short and readable (`slv/` folder) if your security team wants to review it.

## What it reads

| Log | Example | Notes |
| --- | --- | --- |
| IdentityIQ (log4j / log4j2) | `2026-12-20T10:15:01,123  WARN http-nio-8080-exec-3 sailpoint.api.Aggregator:412 - …` | Stack traces are kept with the line they belong to |
| Tomcat / catalina | `20-Dec-2026 10:15:01.123 SEVERE [main] org.apache… …` | SEVERE becomes ERROR, WARNING becomes WARN |
| Tomcat access log | `10.0.0.5 - user [20/Dec/2026:19:51:02 +0000] "POST /identityiq/… HTTP/1.1" 500 -` | 4xx = WARN, 5xx = ERROR |
| Docker console | `docker logs --timestamps` output | via `docker:CONTAINER` |
| IQService and other timestamped logs | `12/20/2026 10:05:00 AM : ERROR : …` | UTF-16 files are handled |
| Rotated / compressed | `sailpoint.log.1`, `*.gz` | |
| JSON / JSON lines | Identity Security Cloud audit or search exports | Nested keys become fields like `actor.name` |
| CSV | exports from ISC search or reports | Each column becomes a field |

Files picked up in a folder (and its sub-folders): `*.log`, `*.log.*`, `*.txt`, `*.out`, `*.err`,
`*.json`, `*.jsonl`, `*.ndjson`, `*.csv`, `*.gz`.

Automatic fields: `level thread logger message source sourcetype`, plus
`component` (e.g. `connector`, `task`, `api` from `sailpoint.connector.LDAPConnector`), `class`,
`line`, `exception`, `root_cause` (last "Caused by:" in a stack trace), and every `key=value`
pair found in a message (e.g. `application="Active Directory"`, `identity=jdoe`).

## Searching

Type in the search box and press **Enter** (Shift+Enter for a new line, Ctrl+↑/↓ for history).
Click **Search help** in the app for the full list with clickable examples.

```
level=ERROR                                     all errors
timeout                                         events containing "timeout"
"Read timed out"                                exact phrase
logger=sailpoint.connector*                     wildcards with *
level=ERROR NOT component=web                   AND is implied, NOT / OR / ( ) work
duration>20000                                  numbers compare as numbers (also 20000ms)
exception=*                                     events that have the field
```

Commands after `|`:

```
| stats count by application, exception         | stats count dc(identity) avg(duration) by application
| top limit=20 exception                        | rare logger
| timechart span=15m count by level             | table _time level logger message
| sort -count    | head 50    | tail 20         | dedup exception     | reverse
| rex "Aggregated (?<accounts>\d+) accounts"    | where accounts > 1000
```

Handy ones for IdentityIQ:

```
level=ERROR | stats count by component, exception | sort -count
root_cause=* | top limit=20 root_cause
component=connector level=ERROR | stats count by application
sailpoint.task* level=ERROR | table _time logger message
level=ERROR OR level=WARN | timechart count by level
```

In the UI:
* **File view** (default) shows the lines like the log file itself, oldest at the top and newest at
  the bottom, with the date and level on the left. **Event list** shows one card per event with
  its fields. Click a file under Log sources to open just that file.
* Click a field on the left to see its top values, then click a value to filter on it
  (Shift+click to exclude it).
* Click an event's ▸ to see all its fields with **+ / −** filter buttons and
  **Show events around this one** (±1 minute in the same file).
* Drag across the timeline to zoom in; **Zoom out** goes back.
* **Save search** keeps searches in the local index; **Export CSV** saves the current results.

## Times and time zones

Times are shown exactly as written in each log, with no time-zone conversion (a `Z` or `+0000`
suffix is ignored). That keeps all logs from one server on the same clock. For example, the
IdentityIQ Docker container writes everything in UTC, so its times are UTC even though your
laptop may be on another zone.

"Last 15 minutes" etc. count back from the **newest event in the index** by default
(the **from latest event** box). Untick it to count back from your laptop's clock instead,
which is handy for live logs written in the same zone as your laptop.

## Tips and troubleshooting

* **Mapped drive not found:** mapped drive letters belong to your Windows session. If you start
  the app "as administrator" it can't see them; start it normally or use the UNC path
  (`\\server\share\logs`).
* **Big folders:** the first index of a large folder over the network takes a while (about
  60 MB in 10 seconds on a local disk, slower over the network). After that **Refresh** / **Follow** only reads the new
  bytes at the end of each file.
* **"This browser hasn't been opened with the app's start-up link":** start it with `run.bat`
  (it opens the right link) or copy the link printed in the console window.
* **Port in use:** it tries 8765 and then the next free port, or use `--port`.
* **Start over:** **Clear index**, or delete the `.sailpoint_log_viewer` folder.
* A `samples` folder with made-up logs is included so you can try it without real data:
  `python app.py samples`.

## Project layout

```
app.py            start-up / command line
run.bat, run.sh   double-click launchers
slv/parsers.py    log formats -> events and fields
slv/store.py      read-only file reading, incremental follow, SQLite index
slv/docker_src.py read-only access to a Docker container's logs
slv/search.py     search language and | commands
slv/server.py     local web server (127.0.0.1 only)
slv/static/       the web page (HTML, CSS, JavaScript; no external libraries)
```
