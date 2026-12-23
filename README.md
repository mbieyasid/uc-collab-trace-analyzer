# UC Collab Trace Analyzer

A Claude skill and a standalone Python tool for Cisco UC and contact center engineers. It reads SIP traces, draws SIP ladders that highlight where a call failed, links call legs end to end, and helps find the root cause of voice and video problems.

![Example ladder: 200 OK never ACKed, BYE after 32 s](examples/ladder_ack_timeout.png)

## What it reads

| Source | Format |
|---|---|
| Wireshark | `.pcap` / `.pcapng`: SIP over UDP/TCP, plus RTP stats (loss, jitter, gaps) |
| Cisco CUBE | `debug ccsip messages` |
| Cisco CUCM | SDL traces (SIPHandler), TCP and UDP formats |
| CBA/Oracle FCSDK gateway | `messages.log` (mobile/WebRTC to SIP) |
| Other | Expressway logs, CVP/VVB logs, or SIP text pasted from anywhere |

## What it produces

- **`report.md`** with:
  - a table of calls
  - automatic findings per call (ERR/WARN/INFO)
  - Mermaid ladders
  - end-to-end ladders for legs linked by Cisco-Guid/Session-ID
  - SIP trunk health from CUCM `SIPPingResult`
  - RTP stats
  - the raw log text of every flagged message
- **`ladder_*.png` / `.svg`** images for each call:
  - red rows are failures: 4xx/5xx/6xx, 200 OK never ACKed, codec or SRTP mismatch, private IP in SDP
  - orange rows show who ended the call (first BYE/CANCEL, with its Q.850 cause) and retransmissions
- **`calls.json`** with:
  - headers and parsed SDP
  - the raw SIP text
  - the log reference (file:line, or pcap frame)
  - the original log line before each message
  - an `evidence` list ready to drop into a document or spreadsheet

### Automatic checks

- Error responses with Q.850 mapping
- Retransmissions
- 200 OK without ACK (32-second drop)
- Session timer drops (15/30 minutes)
- 491 glare
- 401/407 loops
- SIP over UDP larger than 1300 bytes
- Private IP in SDP
- Hold/inactive media
- Codec mismatch
- DTMF (RFC 2833) negotiation
- SRTP mismatch
- H.264 profile and bandwidth
- BFCP content sharing
- One-way RTP

## Use as a Claude skill

Copy `SKILL.md` into your skills, or upload this folder as a skill. When you give Claude a trace, the skill tells it to:
1. Run the analyzer.
2. Correlate across components: CUCM nodes, VVB/MIVR, CVP, FCSDK `traffic.log`, and recording.
3. Check the findings itself against the raw messages.
4. Ask whether you want the report as a **Doc** (RCA write-up) or a **Spreadsheet** (tracking).

Every finding in the report comes with the original log text and a ladder that highlights the failure point.

The skill's instructions are written in Bahasa Indonesia. Claude answers in the language you use.

## Use from the command line

```bash
pip install dpkt cairosvg      # dpkt for pcap, cairosvg for PNG ladders (both optional for text logs)
python3 scripts/sip_trace.py <file...> -o trace_out [options]
```

| Option | Purpose |
|---|---|
| `--local CUBE` | Label for the box that wrote a text log (`CUBE`, `CUCM-N3`, ...) |
| `--name 10.1.1.1=CUCM` | Show a name instead of an IP in ladders (repeatable) |
| `--match <ANI/DN/GUID>` | Keep only calls whose headers contain this text, plus their linked legs (repeatable) |
| `--call <text>` | Keep only Call-IDs containing this text |
| `--mask` | Mask phone numbers and IP octets in the report, for sharing outside the team |
| `--all` | List OPTIONS/REGISTER dialogs one by one instead of a summary table |
| `--max-img N` / `--no-img` | Limit or turn off ladder images (calls with failures are drawn first) |

Examples, using the synthetic samples in `examples/`:

```bash
python3 scripts/sip_trace.py examples/sample_ack_timeout.pcap -o out1 --name 10.10.1.5=CUCM --name 203.0.113.10=ITSP
python3 scripts/sip_trace.py examples/sample_cube_488.log -o out2 --local CUBE --name 10.30.0.9=CUCM --name 198.51.100.7=ITSP
```

`examples/report_ack_timeout.md` and `examples/ladder_cube_488.png` show what comes out.

Requirements: Python 3.9 or newer. The script and the copy embedded in `SKILL.md` are the same code.

## Limits

- SIP over TLS in a pcap is encrypted and can't be read. Use the box's own SIP debug or CUCM/Expressway traces instead.
- One CUCM SDL file covers one node. A leg handled on another node needs that node's trace.
- Server logs can prove *who* ended a call. *Why* often needs more data, such as RTP from the media path or client-side logs.

## Privacy

Traces from production systems contain phone numbers, IP addresses and sometimes customer names. Run with `--mask` before sharing a report. Don't commit real customer traces to this repository: the files in `examples/` are synthetic, using documentation IP ranges.
