# UC Collab Trace Analyzer

A Claude skill and a standalone Python tool for Cisco UC and contact center engineers. It reads SIP traces, draws SIP ladders that highlight where a call failed, links call legs end to end, and helps find the root cause of voice and video problems.

[![Demo: Claude finds why a call drops after 32 seconds. The 200 OK never gets an ACK, and the finding quotes the raw log line.](docs/demo.gif)](docs/demo.mp4?raw=true)

*Click the preview to download the full video with sound (31 s, 1.2 MB). The call shown is synthetic.*

A ladder made by the tool:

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

## Install

The repository is three things at once:
- a Claude plugin marketplace: `.claude-plugin/marketplace.json`, named `mbieyasid-uc-tools`
- a plugin: `.claude-plugin/plugin.json`
- an [Agent Skills](https://agentskills.io) skill folder: `skills/uc-collab-trace-analyzer/`

The skill folder holds `SKILL.md`, which has the analyzer script embedded, and `scripts/sip_trace.py`, a copy of that script. `dist/uc-collab-trace-analyzer.zip` is the same skill folder packed for upload. Rebuild it whenever `SKILL.md` changes.

### Claude (claude.ai web and desktop)

You need "Code execution and file creation" turned on (Settings › Capabilities), because the skill runs Python. On Team and Enterprise plans, an owner may need to allow plugins, skills and marketplaces first.

**Option A: Add marketplace.** Use this to receive updates when the repository changes.
1. Go to **claude.ai/plugins** (in older layouts: **Customize › Plugins**), then **Add › Add marketplace**.
2. Enter `https://github.com/mbieyasid/uc-collab-trace-analyzer`.
3. Find **UC Collab Trace Analyzer** in that marketplace, add it, and make sure it's turned on.

**Option B: Upload the ZIP.** Use this for a one-off copy that doesn't update.
1. Download [`dist/uc-collab-trace-analyzer.zip`](dist/uc-collab-trace-analyzer.zip): open it on GitHub, then select the download button.
2. Go to **claude.ai/plugins**, then **Add › Upload plugin**, and choose the ZIP.

Don't use GitHub's green "Download ZIP" button for this. Its folder is named `uc-collab-trace-analyzer-main` and holds the whole repository, which isn't what the upload expects.

Either way, give Claude a trace and describe the problem, or type `/` and pick the skill. See [Claude's skills guide](https://claude.com/docs/skills/how-to) for more.

### Claude Code

Install from the marketplace, inside a Claude Code session:

```
/plugin marketplace add mbieyasid/uc-collab-trace-analyzer
/plugin install uc-collab-trace-analyzer@mbieyasid-uc-tools
```

Claude Code 2.1.275 or later can do both in one step: `/plugin install uc-collab-trace-analyzer --marketplace mbieyasid/uc-collab-trace-analyzer`.

To keep it as a plain skill instead of a plugin, copy the skill folder into your skills directory:

```bash
git clone https://github.com/mbieyasid/uc-collab-trace-analyzer /tmp/ucta
cp -r /tmp/ucta/skills/uc-collab-trace-analyzer ~/.claude/skills/
```

### ChatGPT and Codex (OpenAI)

**Codex CLI and the Codex IDE extension:** copy the skill folder into one of Codex's skill locations:

```bash
git clone https://github.com/mbieyasid/uc-collab-trace-analyzer /tmp/ucta
# for you, in every project
mkdir -p ~/.agents/skills && cp -r /tmp/ucta/skills/uc-collab-trace-analyzer ~/.agents/skills/
# or only for one repository
mkdir -p <repo>/.agents/skills && cp -r /tmp/ucta/skills/uc-collab-trace-analyzer <repo>/.agents/skills/
```

Restart Codex if the skill doesn't show up. Then run `/skills`, or type `$uc-collab-trace-analyzer` in your prompt. Codex also picks the skill by itself when your task matches its description.

**ChatGPT desktop app:** standalone skills appear under **Skills** in the sidebar. OpenAI's docs don't give a folder path for adding one by hand, so create it with the built-in creator:
1. Type `@skill-creator` in a chat.
2. Ask it to create a skill named `uc-collab-trace-analyzer`.
3. Attach `skills/uc-collab-trace-analyzer/SKILL.md` and ask it to use the file as-is.

Then type `@` in a chat and pick the skill.

**ChatGPT on the web and phone** run skills only when they come inside a ChatGPT plugin. This repository doesn't ship one.

OpenAI's reference: [Build skills](https://learn.chatgpt.com/docs/build-skills).

**Notes for ChatGPT and Codex:**
- `SKILL.md` names a few Claude features: `AskUserQuestion`, and the Docs and Sheets artifact types. Other agents follow the fallback written next to each one: they ask in plain text, then make a `.docx` or `.xlsx` file.
- In ChatGPT, the code sandbox may not be able to `pip install`. Text logs still work, because they need only the standard library. Without `dpkt`, pcap files can't be read. Without `cairosvg`, ladders come out as SVG only, with no PNG.

## Use as a Claude skill

When you give Claude a trace, the skill tells it to:
1. Run the analyzer.
2. Correlate across components: CUCM nodes, VVB/MIVR, CVP, FCSDK `traffic.log`, and recording.
3. Check the findings itself against the raw messages.
4. Ask whether you want the report as a **Doc** (RCA write-up) or a **Spreadsheet** (tracking).

Every finding in the report comes with the original log text and a ladder that highlights the failure point.

The skill's instructions are written in Bahasa Indonesia. Claude answers in the language you use.

## Use from the command line

```bash
pip install dpkt cairosvg      # dpkt for pcap, cairosvg for PNG ladders (both optional for text logs)
python3 skills/uc-collab-trace-analyzer/scripts/sip_trace.py <file...> -o trace_out [options]
```

| Option | Purpose |
|---|---|
| `--local CUBE` | Label for the box that wrote a text log (`CUBE`, `CUCM-N3`, ...) |
| `--name 10.1.1.1=CUCM` | Show a name instead of an IP in ladders (repeatable) |
| `--match <ANI/DN/GUID>` | Keep only calls whose headers contain this text, plus their linked legs (repeatable) |
| `--call <text>` | Keep only Call-IDs containing this text |
| `--mask` | Mask phone numbers (7+ digits) and one IPv4 octet in `report.md`, ladders and `calls.json`, for sharing outside the team |
| `--all` | List OPTIONS/REGISTER dialogs one by one instead of a summary table |
| `--max-img N` / `--no-img` | Limit or turn off ladder images (calls with failures are drawn first) |

Examples, using the synthetic samples in `examples/`:

```bash
python3 skills/uc-collab-trace-analyzer/scripts/sip_trace.py examples/sample_ack_timeout.pcap -o out1 --name 10.10.1.5=CUCM --name 203.0.113.10=ITSP
python3 skills/uc-collab-trace-analyzer/scripts/sip_trace.py examples/sample_cube_488.log -o out2 --local CUBE --name 10.30.0.9=CUCM --name 198.51.100.7=ITSP
```

`examples/report_ack_timeout.md` and `examples/ladder_cube_488.png` show what comes out.

Requirements: Python 3.9 or newer. `skills/uc-collab-trace-analyzer/scripts/sip_trace.py` and the copy embedded in `SKILL.md` are the same code.

## Limits

- SIP over TLS in a pcap is encrypted and can't be read. Use the box's own SIP debug or CUCM/Expressway traces instead.
- One CUCM SDL file covers one node. A leg handled on another node needs that node's trace.
- Server logs can prove *who* ended a call. *Why* often needs more data, such as RTP from the media path or client-side logs.

## Privacy

Traces from production systems contain phone numbers, IP addresses and sometimes customer names. Run with `--mask` before sharing a report, then check it by hand: `--mask` doesn't hide names, hostnames, trunk names, short extensions, IPv6 addresses, file names or SRTP keys (`a=crypto`). Reports made with version 1.0.0 still show full IP addresses even with `--mask`, so make them again before sharing. Don't commit real customer traces to this repository: the files in `examples/` are synthetic, using documentation IP ranges.
