# pathwatch

A tiny hop-by-hop network path monitor with a self-refreshing visual report. It helps answer
"is my connection to host X dropping, and where?", in the spirit of ThousandEyes / NetBeez / PingPlotter,
with no dependencies beyond Python 3 and the system `traceroute`. (Only the optional Claude AI evaluation needs one
extra package; see Setup.)

## Screenshots

Taken from a real run with **Mask IPs** and **Hide owners** on (addresses show as `LAN-1`, `PUB-2`, `TARGET`; owners as
"network (hidden)").

![Live path and stats](docs/overview.png)

The live path shows every router seen at each hop. Green is answering now, red is an alternate router (here, the ISP
load-balancing at hops 6-9, which is why they flap), and a flap counter shows when each hop last changed.

![Path timeline and SSH connect time](docs/timeline.png)

One column per traceroute and one row per hop, with SSH-port connect time below. The red rows at the bottom are hops that
ignore traceroute, which is normal; the SSH connect line shows the connection itself is healthy.

![AI evaluation](docs/ai-evaluation.png)

The optional AI evaluation reads a summary of the same data and gives a verdict, likely causes and suggested fixes.

## What it does

- Every 30 s runs `traceroute` to the target (per-hop router IPs, loss, RTT).
- Every 5 s times a TCP connect to the target port (default 22, so it measures what SSH needs).
- Writes everything to `pathwatch.jsonl` and regenerates a single-file `report.html`; the page refreshes itself every 30 s
  (paused while a dialog is open).
- Looks up the owner/ASN of public hops, and can optionally ask an AI model to troubleshoot what it sees.

## Setup

The collector and report use only the Python standard library. The **Claude** AI provider also needs the `anthropic`
package, so use a virtual environment. OpenAI and Grok need nothing extra, and without AI you don't need a venv at all:

```
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

Then run everything with `.venv/bin/python pathwatch.py ...` instead of `python3 pathwatch.py ...` (or `source
.venv/bin/activate` once per terminal). The collector has to be started from the venv for Claude evaluations to work;
if it was started with the system Python, restart it.

## Usage

```
python3 pathwatch.py run HOST [--port 22] [--trace-interval 30] [--tcp-interval 5] [--hours 24]
                              [--no-asn] [--no-serve] [--web-port 8765]
python3 pathwatch.py report          # rebuild report.html from the saved log
python3 pathwatch.py serve           # serve the report with settings / AI / PDF, without collecting
python3 pathwatch.py analyze         # optional: AI evaluation from the command line (see below)
```

`run` also starts a small local web server and prints its address (default `http://127.0.0.1:8765/`; `--web-port` to
change, `--no-serve` to turn it off). Open that address while `run` is going. The plain `report.html` file still works
by double-click, but the settings, AI and one-click PDF features need the server. Stop with Ctrl-C; history is
appended to, so restarting keeps the data.

## The report

- **Live path**: one column per hop, with every router seen at that hop. Green is answering now, red is an
  alternate router not answering now (typically ISP load balancing), amber is a hop that went silent. Shows
  when each hop last flapped and how many times.
- **Path timeline**: one column per traceroute, one row per hop. Blue marks a hop that answered from a
  different router than usual.
- **Connect time**: SSH-port connect latency over time, with a red line at every failure.
- **Route changes** and a **per-hop summary** (loss, average and max RTT).

## Reading it

Many routers rate-limit or ignore traceroute, so a red or silent middle hop only matters if the hops after it
and the destination are also failing. Load-balanced paths can flap constantly without anything being wrong.
A real problem is when the SSH-port connect fails and the path shows the same moment.

## Hop owners / ASNs

For every **public** hop, pathwatch shows the AS number and owner (for example `AS4637 Telstra Global`) in the
live path, the per-hop table and the heatmap tooltips. Private (RFC 1918) addresses show nothing, and the ISP's
carrier-grade NAT range (100.64.0.0/10) is labelled "ISP-internal".

Lookups use [Team Cymru's IP-to-ASN whois](https://www.team-cymru.com/ip-asn-mapping) (bulk, one query for new
IPs only, cached in `pathwatch.asn.json`). Only public IPs are ever sent; private ones never leave your machine.
Use `run --no-asn` to turn lookups off.

## AI evaluation (optional)

The easiest way is the blue **Run AI Troubleshooting / Evaluation** button in the report (see the next section).
From the command line, `analyze` does the same thing. It builds a compact text summary of the collected data (connect-time statistics, failure runs, per-hop loss,
RTT, owners and flaps), sends it to a model you choose, and saves the answer to `analysis.md` / `analysis.json`.
The report shows it in an **AI evaluation** box near the top (it stays there until you run a new one). It is opt-in:
nothing is sent unless you run it, and you are asked to confirm first.

```
python3 pathwatch.py analyze --dry-run                    # print exactly what would be sent; send nothing
python3 pathwatch.py analyze                              # Claude (default), asks for confirmation first
python3 pathwatch.py analyze --provider openai --redact   # OpenAI, with all IPs and the target name masked
python3 pathwatch.py analyze --redact --redact-owners     # also hide AS owner names
python3 pathwatch.py analyze --provider grok --hours 24 --notes "double NAT, Wi-Fi extender"
```

| Provider | Key | Default model | Needs |
|---|---|---|---|
| `claude` | `ANTHROPIC_API_KEY`, or `ant auth login` | `claude-opus-5-5` | `pip install -r requirements.txt` (in the venv) |
| `openai` | `OPENAI_API_KEY` | `gpt-6.2-sol` | nothing extra |
| `grok` | `XAI_API_KEY` | `grok-4.7` | nothing extra |

- **Keys** (command line) come from the environment (`--key-env NAME` to use another variable), then from a key saved
  in the report's Settings, otherwise a hidden prompt. They are never written to the report or the log. See the
  next section for how the Settings dialog stores them.
- **Privacy:** the summary contains hop IP addresses, owner names, timings and your `--notes` text. `--redact` replaces
  every IP and the target name with labels (`LAN-1`, `PUB-3`, `TARGET`). AS numbers and owner names stay by default
  so the model can reason about transit networks, but they do reveal your ISP; `--redact-owners` hides them too. Always check `--dry-run` first, and check your
  organisation's policy before sending network data to an external service.
- **Models and endpoints** change often; override with `--model` and `--base-url`. OpenAI and xAI are called through
  the Responses API.
- The evaluation is AI-generated. It is told to stay grounded in the numbers and to say so when nothing is wrong, but
  it can still be mistaken; treat it as a second opinion next to the charts.

## Settings, masking and PDF (in the report)

With the report open from the local server you get four buttons at the top right:

- **Run AI Troubleshooting / Evaluation** (blue) shows what will be sent (provider, model, size, what is masked),
  asks you to confirm, then runs the evaluation and shows the result in the AI box at the top. If something goes wrong
  the dialog shows `FAILED:` with the reason, and the terminal running pathwatch prints it too. The same button
  appears in the AI box until you have run one.

- **Mask IPs** hides every IP address and the target name on screen (LAN-1, PUB-2, TARGET, ...), handy for screenshots.
- **⚙ Settings** is where you pick the AI provider and model, paste an API key (Save key does not send anything),
  choose how much history to summarise, add notes, and decide what gets masked. **Preview** shows the exact text
  that would be sent, and **Run evaluation** is the same confirm-then-send flow as the blue button.
- **PDF** downloads the report as one continuous page, with options to mask IPs, hide network owners (ASN names)
  and leave out the AI evaluation. It uses headless Chrome/Chromium/Edge if installed (set `PATHWATCH_CHROME` to
  point at one); otherwise it falls back to the browser's print dialog, which can also save as PDF.

API keys: by default a key you paste is kept in memory only and forgotten when pathwatch stops. Tick "Remember on
this computer" to save it in `~/.config/pathwatch/settings.json` (folder `0700`, file `0600`), which is outside the
project folder, so it can't be committed. Keys are never shown again, logged, or put in the report. A key from the
provider's environment variable (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `XAI_API_KEY`) is also picked up.

The server listens on 127.0.0.1 only, checks the Host and Origin headers, and requires a per-run secret on every
change request, so other web pages in your browser can't use it.

## Troubleshooting

- **"The Claude provider needs the Anthropic SDK"**: the collector isn't running from the venv. See Setup.
- **Settings are greyed out / yellow notice**: the report was opened as a plain file. Open the address `run` prints.
- **`FAILED: ...` after Send**: the message is the provider's reason (bad key, unknown model, rate limit). Fix it in
  Settings; models and endpoints change, so the model name and base URL can be overridden there.
- **Port 8765 busy**: pathwatch uses the next free port and prints it; or choose one with `--web-port`.

## Notes

- Tested on macOS (uses the system `traceroute`; flags may differ on other platforms).
- Collected data (`pathwatch.jsonl`, `pathwatch.meta.json`, `pathwatch.asn.json`, `report.html`, `analysis.*`) contains
  IP addresses of your network and the target, so it is git-ignored. Don't commit it to a public repo.
