# pathwatch

A tiny hop-by-hop network path monitor with a self-refreshing visual report. It helps answer
"is my connection to host X dropping, and where?", in the spirit of ThousandEyes / NetBeez / PingPlotter,
with no dependencies beyond Python 3 and the system `traceroute`.

## What it does

- Every 30 s runs `traceroute` to the target (per-hop router IPs, loss, RTT).
- Every 5 s times a TCP connect to the target port (default 22, so it measures what SSH needs).
- Writes everything to `pathwatch.jsonl` and regenerates a single-file `report.html` that refreshes itself.

## Usage

```
python3 pathwatch.py run HOST [--port 22] [--trace-interval 30] [--tcp-interval 5] [--hours 24]
python3 pathwatch.py report          # rebuild report.html from the saved log
```

Open `report.html` in a browser while `run` is going. Stop with Ctrl-C; history is appended to,
so restarting keeps the data.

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

## Notes

- Tested on macOS (uses the system `traceroute`; flags may differ on other platforms).
- Collected data (`pathwatch.jsonl`, `pathwatch.meta.json`, `report.html`) contains IP addresses of your
  network and the target, so it is git-ignored. Don't commit it to a public repo.
