---
name: "uc-collab-trace-analyzer"
description: "Analyze SIP/SDP/RTP traces for Cisco UC & collaboration (pcap, CUBE debug ccsip, CUCM SDL, FCSDK gateway, VVB/CVP logs): ladder diagrams, call correlation, root cause for voice/video issues."
---

# UC Collab Trace Analyzer

Gunakan skill ini untuk pekerjaan voice/video engineering: membaca Wireshark capture SIP, membuat SIP ladder, mengkorelasikan leg panggilan (ITSP / aplikasi mobile ↔ CUBE / FCSDK ↔ CUCM ↔ CVP/VVB ↔ agent), dan mencari root cause call drop, one-way audio, codec/DTMF mismatch, SRTP, masalah video/content share, recording, dan kualitas RTP. Jawab dalam bahasa yang dipakai user (default Bahasa Indonesia, istilah teknis tetap English).

## Workflow

1. **Kenali input.** Lihat ekstensi dan beberapa baris pertama:
   - `.pcap`/`.pcapng` → analyzer mode pcap (SIP over UDP/TCP + RTP stats). TLS/5061 terenkripsi: minta capture dari debug di box, atau trace CUCM/Expressway.
   - Teks berisi `ccsipDisplayMsg` / `Received:` / `Sent:` → CUBE `debug ccsip messages` (pakai `--local CUBE`).
   - Teks berisi `Incoming SIP UDP/TCP message ...` / `Outgoing SIP ...` → CUCM SDL trace (SIPHandler) (pakai `--local CUCM-N<x>`). Format TCP (`... from IP on port N`) dan UDP (`... message size N from IP:[port]:`) sama-sama didukung. File `.txt.gz` dari RTMT: `gunzip -c` dulu; gabungkan semua file SDL satu node dalam satu run.
   - XML dengan `<sipMessage timestamp=...><![CDATA[` (CBA/Oracle **FCSDK gateway** `messages.log`, aplikasi mobile/WebRTC → SIP) → dideteksi otomatis. Salinan sisi aplikasi (BrowserAdapter, tanpa IP) di-skip, jadi yang tersisa hanya leg SIP ke CUCM. BYE dari gateway berarti hangup berasal dari sisi aplikasi/browser.
   - Expressway diagnostic log, CVP/VVB log, atau SIP yang di-paste → mode teks generik (cari start line SIP).
   - Kalau user cuma menjelaskan gejala tanpa trace: pakai playbook di bawah, dan sebutkan trace/debug apa yang perlu dikumpulkan.
   - Cek duplikat sebelum menganalisis: `md5sum` file yang diunggah, karena file dengan nama berbeda bisa saja isinya sama.
2. **Jalankan analyzer.** Tulis script di bagian "Script" ke `sip_trace.py` di working directory (sekali per sesi), lalu:
   ```bash
   pip install dpkt cairosvg --break-system-packages -q   # dpkt untuk pcap, cairosvg untuk ladder PNG
   python3 sip_trace.py <file...> -o trace_out [--local CUBE] [--name 10.1.1.1=CUBE --name 10.2.2.2=CUCM-SUB1] [--call <callid-substr>] [--match <ANI>] [--mask]
   ```
   Untuk satu pelanggan atau satu panggilan di log besar, pakai `--match <ANI/DN/GUID>` (bisa diulang). Ini menyaring dialog yang header-nya mengandung teks tersebut, ditambah leg yang tertaut lewat Cisco-Guid/Session-ID. Dialog OPTIONS/REGISTER diringkas jadi tabel; pakai `--all` kalau ingin melihat semuanya.
   Hasilnya:
   - `trace_out/report.md`: tabel panggilan, tabel keepalive/registrasi, tabel kesehatan SIP trunk dari `SIPPingResult`, findings, Mermaid ladder per Call-ID dengan titik gagal disorot, ladder end-to-end untuk leg yang tertaut, **bukti log** per pesan yang ditandai, dan tabel RTP.
   - `trace_out/ladder_callN.png` / `.svg` dan `ladder_e2eN.png`: gambar ladder siap tempel. Baris merah = gagal (4xx/5xx/6xx, 200 OK tanpa ACK, codec/SRTP mismatch, IP privat di SDP). Baris oranye = siapa yang memutus (BYE/CANCEL pertama) atau retransmisi. Catatannya tertulis di kanan. Opsi `--max-img N` (default 40, panggilan bermasalah didahulukan) dan `--no-img`.
   - `trace_out/calls.json`: header lengkap, SDP terparse, `raw` (teks SIP asli), `log_ref` (file:baris atau pcap frame), `log_hdr` (baris log asli sebelum pesan), `marks`, dan daftar `evidence` yang siap dipakai untuk laporan. Kalau `tshark` tersedia, boleh dipakai untuk pengecekan silang (`tshark -r f.pcap -Y sip -T fields ...`, `-z rtp,streams`, `-z sip,stat`), tapi analyzer ini tidak bergantung padanya.
3. **Korelasi lintas komponen.** Satu panggilan biasanya tersebar di beberapa log. Cari ID-nya di semua file dulu (`grep -c <ANI> *`), lalu susun timeline per hop:
   - **CUCM SDL:** satu file = satu node (`SDL00N`). Leg inbound bisa ada di node lain; lihat `Cdcc(N,...)` / `^<IP>^` di baris SdlSig, atau `SsMoveInd ... ssNewNode=`. Minta SDL node tersebut kalau perlu. SDL tidak selalu mencetak setiap pesan keluar (contoh: 200 OK REGISTER), jadi cek `sipSPISendResponse` sebelum menyimpulkan respons tidak terkirim. Salinan `[n,INT]` (SIP Normalization) di-skip otomatis.
   - **VVB/UCCX MIVR (`CiscoXXXMIVRnnn.log`):** `grep <ANI>` untuk mendapat `CALLID=`, lalu grep CALLID itu untuk `NEW_CALL`, `Fetch:`/`Play:` (prompt dan aplikasi CVP yang dijalankan), `Processing BYE from remote party`, `CALL_DURATION ... DISCONNECT:REMOTE|LOCAL`, dan exception. Hasilnya menunjukkan posisi caller (menu, antrean, prompt) saat putus.
   - **CVP:** VXML `MSG_TYPE=CALL_NEW/CALL_RESULT` di log VVB; user-agent `CVP 12.x` di SIP. Header Cisco-Guid menghubungkan leg-legnya.
   - **FCSDK `traffic.log`:** satu baris per panggilan dengan Start/End time, device/OS, dan `End Reason`. `BROWSER_HANGUP` = aplikasi menutup panggilan. `SIP_HANGUP` = BYE dari sisi SIP. `*_TIMEOUT` = media atau signaling timeout. Setiap node gateway punya `traffic.log`/`messages.log` sendiri; kalau ID tidak ada di satu node, minta log node lainnya.
   - **Recording (BiB):** grep `Recording::`, `RecordManager::`, `x-nearend`, `x-farend`, `restartRecording`.
   - **Trunk health:** report membuat tabel dari `SIPPingResult` (nama trunk diambil dari `mTsp.DeviceName`). `interErr=T` = koneksi TCP/TLS gagal (trunk down).
   - **Siapa yang memutus:** tentukan dari hop pertama yang mengirim BYE/CANCEL; hop setelahnya hanya meneruskan (cause 16). Bandingkan dengan baseline, misalnya agent atau subnet media yang sama di panggilan lain, device/OS yang sama, dan distribusi durasi, sebelum menyalahkan jaringan.
4. **Verifikasi sendiri.** Findings otomatis hanya titik awal. Buka `calls.json` atau pesan mentah untuk panggilan yang relevan, lalu cek dengan checklist di bawah. Jangan menyimpulkan root cause tanpa menunjuk pesan/frame spesifik sebagai bukti. Bedakan jelas antara *siapa* yang memutus (bisa dibuktikan dari log) dan *mengapa* (sering butuh data tambahan).
5. **Laporan ke user: tawarkan 2 format, user pilih salah satu.** Sebelum membuat laporan, tanyakan sekali (AskUserQuestion, opsi "Doc" dan "Spreadsheet"), kecuali user sudah menyebut formatnya. Kalau user tidak ada untuk ditanya, pakai Doc. Selalu beri juga ringkasan singkat di chat.
   - **Doc** (laporan RCA naratif, untuk dibaca dan diteruskan): pakai artifact type Docs kalau tersedia; kalau tidak, file .docx (skill docx). Struktur:
     1. Ringkasan: siapa → siapa, hasil, root cause, dalam satu paragraf.
     2. Timeline per hop (tabel).
     3. Temuan, satu subbab per temuan:
        - Judul `FAIL`/`NOTE` + label dan penjelasan singkat.
        - **Ladder PNG** yang menyorot titik gagalnya (`ladder_callN.png` atau `ladder_e2eN.png`).
        - **Snippet log asli** dalam code block: `log_ref`, `log_hdr`, lalu teks SIP dari `evidence[].raw`. Potong ke bagian yang relevan, tapi pertahankan start line, header kunci (Via, From, To, Call-ID, CSeq, Reason, Session-Expires) dan baris SDP yang relevan.
        - Dampak dan rekomendasi.
     4. Hal yang sudah dicek dan dikesampingkan.
     5. Langkah verifikasi dan data tambahan yang dibutuhkan.
   - **Spreadsheet** (untuk tracking banyak panggilan atau temuan): pakai artifact type Sheets kalau tersedia; kalau tidak, file .xlsx (skill xlsx). Sheet:
     - `Summary`: satu baris per panggilan (Call-ID, From, To, hasil, waktu mulai/selesai, durasi, jumlah ERR/WARN, siapa yang memutus, root cause singkat).
     - `Findings`: satu baris per item `evidence` (call, severity, label, waktu, src → dst, pesan, `log_ref`, `log_hdr`, snippet SIP mentah di sel dengan wrap text, nama file ladder).
     - `Ladder`: gambar PNG ladder untuk setiap panggilan yang punya temuan. Kalau type yang dipakai tidak mendukung gambar, tulis nama filenya dan kirim PNG-nya terpisah.
     - `Timeline` (opsional): semua pesan panggilan yang dianalisis, satu baris per pesan.
   - Aturan untuk kedua format:
     - **Setiap temuan wajib disertai log aslinya**, bukan parafrase.
     - **Masalah SIP wajib disertai ladder yang menyorot titik gagal** (merah = gagal, oranye = yang memutus atau retransmisi).
     - Temuan dari log non-SIP (VVB MIVR, FCSDK `traffic.log`, `SIPPingResult`, recording) dikutip baris aslinya dengan nama file dan nomor baris (`grep -n`).
     - Kalau laporan akan dibagikan keluar tim, jalankan analyzer dengan `--mask` (menyamarkan `report.md`, ladder, dan `calls.json`). `--mask` hanya menutup nomor 7 digit ke atas dan IPv4: nama orang, hostname, nama trunk, ekstensi pendek, IPv6, nama file, dan kunci SRTP (`a=crypto`) harus dicek dan disamarkan manual.
6. **Privasi.** Data klien (bank, utility) sensitif. Jangan tulis nama nasabah yang muncul di log (misalnya hasil lookup CRM di URL CVP) ke laporan. Pakai `--mask` untuk apa pun yang akan dibagikan keluar, dan jangan menyalin nomor telepon atau IP publik pelanggan lengkap ke laporan bersama kecuali user minta.

## Checklist analisis

**Signaling**
- Final response per INVITE; mapping kode 4xx/5xx/6xx + header `Reason: Q.850;cause=`.
- Retransmisi (INVITE/200 OK berulang) → peer tidak menerima atau tidak menjawab: routing, ACL/firewall, SIP ALG, fragmentasi UDP, mismatch transport TCP/UDP/TLS. 1xx yang berulang biasanya tidak berbahaya.
- 200 OK tanpa ACK → BYE sekitar 32 detik (T1×64). Cek Contact/Record-Route, NAT, apakah ACK di-route ke hop yang benar.
- Drop di menit 15/30 → Session-Expires/Min-SE, refresh re-INVITE/UPDATE gagal atau di-488.
- 491 → glare re-INVITE (hold/resume, insertion MTP/transcoder, supplementary service).
- 401/407 berulang → realm/credential/registrar salah.
- 100rel/PRACK, early media (183 + SDP), `Require` vs `Supported` yang tidak didukung (420).
- Pesan SIP UDP >1300 byte → fragmentasi; pertimbangkan TCP.
- Diversion / History-Info / P-Asserted-Identity / Privacy untuk masalah caller ID dan redirect.

**SDP / media negotiation**
- `c=` private sementara signaling dari IP publik → NAT/ALG → one-way/no audio.
- `a=sendonly|recvonly|inactive`, `c=0.0.0.0` → hold/MoH; pastikan resume kembali ke `sendrecv`.
- Irisan codec kosong → 488 atau perlu transcoder/MTP. Cek juga ptime dan `annexb`.
- DTMF: telephone-event di offer tapi tidak di answer → fallback ke KPML/inband/INFO. Cek `dtmf-relay rtp-nte` di dial-peer CUBE dan "DTMF Signaling Method"/MTP Required di SIP trunk CUCM.
- SRTP: `a=crypto` hanya di satu sisi → mismatch. Cek `srtp fallback`/`srtp pass-thru` di CUBE.
- m-line port 0 → stream ditolak.
- Delayed offer (INVITE tanpa SDP) vs early offer. CUCM butuh MTP untuk early offer kecuali "Early Offer support for voice and video calls (insert MTP if needed)"; di CUBE `voice-class sip early-offer forced`.

**Video**
- H.264 `profile-level-id` (byte terakhir = level: `1f`=3.1 720p30, `28`=4.0 1080p30), `packetization-mode`, `max-fs`, `max-mbps`.
- Bandwidth `b=TIAS`/`b=AS`; region/location bandwidth CUCM yang rendah → resolusi rendah atau audio-only.
- Content share: BFCP (`m=application ... UDP/BFCP` atau `TCP/BFCP`). Gagal share → BFCP tidak dinegosiasi, "Allow presentation sharing using BFCP" di SIP profile, atau dilewati MTP/CUBE tanpa dukungan.
- Cisco ActiveControl/iX (`m=application ... iX`), FECC (H.224), TIP untuk telepresence.

**RTP / kualitas**
- One-way: hanya satu arah stream → cek SDP c=/port vs sumber RTP yang sebenarnya, routing, ACL, NAT, MTP.
- Loss >1%, jitter >30 ms, gap >500 ms → jaringan/QoS (DSCP EF 46 untuk audio, AF41 34 untuk video); cek `show policy-map interface`.
- Selalu catat **di mana capture diambil**: one-way di satu titik capture bisa normal kalau titik itu hanya melihat satu arah (SPAN asimetris).

## Playbook (gejala → data → cek)

| Gejala | Data yang dibutuhkan | Cek utama |
|---|---|---|
| One-way / no audio | pcap di kedua sisi CUBE, `debug ccsip messages`, `show call active voice brief` | SDP c=/port, NAT/ALG, `media flow-around/through`, MTP, ACL, routing ke IP media |
| Drop ~32 detik | debug ccsip / SDL trace | ACK hilang; Record-Route/Contact; NAT; asymmetric routing |
| Drop 15/30 menit | debug ccsip / SDL | Session timer refresh, 488 pada re-INVITE, `min-se` |
| Panggilan dari aplikasi mobile (FCSDK) putus | FCSDK `traffic.log` + `messages.log` semua node gateway, SDL CUCM semua node yang dilewati, log VVB | End Reason, hop pertama yang kirim BYE, posisi caller di IVR/antrean, durasi setelah tersambung ke agent, statistik RTP Media Broker |
| Fast busy / gagal panggil | SDL trace (+ Dialed Number Analyzer), debug ccsip | Kode response + Q.850, CSS/partition, route pattern, `voice translation-rule` |
| DTMF tidak terbaca IVR (CVP/VVB) | debug ccsip + `debug voip rtp session named-event` | telephone-event PT, dtmf-relay, MTP Required, KPML |
| Codec mismatch / 488 | debug ccsip | `voice class codec`, region CUCM, transcoder/MTP resource, `debug voip ccapi inout` |
| Recording hilang / terpotong | SDL semua node, log recorder | `Recording::` start/stop, `restartRecording`, `SsMoveInd` (party pindah node), INVITE ke recorder |
| Video jadi audio-only / resolusi rendah | SDL / Expressway diagnostic log | m=video ditolak, bandwidth region/location, profile-level-id, call control Expressway |
| Content share gagal | SDL / Expressway log | BFCP di SDP, setting SIP profile, interworking |
| Registrasi gagal (Jabber/endpoint/Expressway MRA) | Expressway diagnostic log, PRT endpoint | 401/403/404, sertifikat/SAN, domain, DNS SRV |
| UCCE/PCCE: call tidak ke agent / IVR diam | CVP Call Server log, debug ccsip CUBE/VVB | SIP header Cisco-Guid antar leg, 488/503 dari VVB, SIP server group, `send-to-originator` |

## Command referensi (Cisco)

- **CUBE:** `debug ccsip messages`, `debug ccsip non-call`, `debug voip ccapi inout`, `show sip-ua calls`, `show call active voice brief`, `show voip rtp connections`, `show sip-ua statistics`, `show voip trace all` (IOS-XE VoIP Trace, lebih ringan dari debug di produksi). Capture: `monitor capture CAP interface Gi0/0/0 both match ipv4 any any` → `monitor capture CAP export bootflash:cap.pcap`.
- **CUCM:** RTMT → Collect Files (Cisco CallManager, Cisco CTIManager), trace level Detailed + "Enable SIP Call Processing Trace"; `utils network capture eth0 file cap count 100000 size all host ip <x>`; output ladder dari SDL bisa dibandingkan dengan TranslatorX/Collaboration Solutions Analyzer.
- **Expressway:** Maintenance → Diagnostics → Diagnostic logging (tcpdump on), Search History, Call History.
- **Endpoint/RoomOS:** `log ctx SipPacket debug 9`, `xStatus MediaChannels`.

## Q.850 cause yang sering muncul

1 Unallocated number · 3 No route · 16 Normal clearing · 17 User busy · 18 No user responding · 19 No answer · 21 Call rejected · 27 Destination out of order · 28 Invalid number format · 31 Normal unspecified · 34 No circuit available · 38 Network out of order · 41 Temporary failure · 44 Channel not available · 47 Resource unavailable · 58/65 Bearer capability not available/implemented (codec/media) · 79 Service not implemented · 88 Incompatible destination · 102 Recovery on timer expiry · 111 Protocol error · 127 Interworking unspecified.

## Script

Tulis isi blok ini apa adanya ke `sip_trace.py`. Butuh Python 3.9+; `dpkt` hanya untuk pcap. Kalau ada perbaikan selama sesi, perbaiki di file kerja lalu tawarkan ke user untuk memperbarui skill.

````python
#!/usr/bin/env python3
"""
sip_trace.py - SIP/SDP/RTP trace analyzer for UC/Collaboration engineers.

Input : .pcap / .pcapng (needs `pip install dpkt`), Cisco CUBE `debug ccsip messages`,
        CUCM SDL (TCP/UDP), FCSDK gateway messages.log, Expressway / generic logs with raw SIP, or pasted SIP.
Output: <out>/report.md (summary + findings + Mermaid ladder with failure points + raw log evidence)
        <out>/calls.json (structured messages, SDP, raw text, log references, marks, RTP stats)
        <out>/ladder_<n>.svg/.png (ladder per call, failure points highlighted in red/orange)

Usage : python3 sip_trace.py <file> [<file> ...] [-o outdir] [--mask] [--call CALLID_SUBSTR]
                             [--match ANI] [--all] [--name 10.1.1.1=CUBE --name 10.2.2.2=CUCM]
"""
import argparse, ipaddress, json, os, re, statistics, sys, textwrap
from collections import defaultdict, OrderedDict
from datetime import datetime, timezone

# ---------------------------------------------------------------- reference tables
Q850 = {1: "Unallocated number", 3: "No route to destination", 16: "Normal call clearing",
        17: "User busy", 18: "No user responding", 19: "No answer (alerting)", 21: "Call rejected",
        22: "Number changed", 27: "Destination out of order", 28: "Invalid number format",
        31: "Normal, unspecified", 34: "No circuit/channel available", 38: "Network out of order",
        41: "Temporary failure", 42: "Switching equipment congestion", 44: "Requested channel not available",
        47: "Resource unavailable", 57: "Bearer capability not authorized", 58: "Bearer capability not available",
        63: "Service/option not available", 65: "Bearer capability not implemented", 79: "Service not implemented",
        88: "Incompatible destination", 102: "Recovery on timer expiry", 111: "Protocol error",
        127: "Interworking, unspecified"}
STATIC_PT = {0: ("PCMU", 8000), 3: ("GSM", 8000), 4: ("G723", 8000), 8: ("PCMA", 8000),
             9: ("G722", 8000), 18: ("G729", 8000), 34: ("H263", 90000)}
COMPACT = {"i": "call-id", "f": "from", "t": "to", "v": "via", "m": "contact", "l": "content-length",
           "c": "content-type", "k": "supported", "s": "subject", "e": "content-encoding", "o": "event"}
METHODS = "INVITE|ACK|BYE|CANCEL|OPTIONS|REGISTER|PRACK|UPDATE|INFO|REFER|NOTIFY|SUBSCRIBE|MESSAGE|PUBLISH"
START_RE = re.compile(r"^(?:(%s) (\S+) SIP/2\.0|SIP/2\.0 (\d{3})(?: (.*))?)\s*$" % METHODS)
PINGS = []          # CUCM SIP trunk OPTIONS ping results: (instance, peer, resp, interErr)
SIPD_NAMES = {}     # CUCM SIPD instance -> trunk/device name
TS_RE = re.compile(r"(\d{1,2}:\d{2}:\d{2}[.,]\d{1,6})")

# ---------------------------------------------------------------- SIP parsing
def parse_sip(text):
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    lines = text.split("\n")
    while lines and not START_RE.match(lines[0].strip()):
        lines.pop(0)
    if not lines:
        return None
    m = START_RE.match(lines[0].strip())
    msg = {"method": m.group(1), "ruri": m.group(2),
           "code": int(m.group(3)) if m.group(3) else None, "reason": (m.group(4) or "").strip(),
           "headers": OrderedDict(), "sdp": None, "size": len(text.encode()),
           "raw": "\n".join(l.rstrip() for l in lines).strip(), "log_ref": None, "log_hdr": None}
    i, last = 1, None
    while i < len(lines):
        ln = lines[i]
        if ln.strip() == "":
            i += 1
            break
        if ln[:1] in " \t" and last:              # folded header
            msg["headers"][last][-1] += " " + ln.strip()
        elif ":" in ln:
            k, v = ln.split(":", 1)
            k = k.strip().lower()
            k = COMPACT.get(k, k)
            msg["headers"].setdefault(k, []).append(v.strip())
            last = k
        i += 1
    body = "\n".join(lines[i:]).strip()
    if body and re.search(r"^v=0", body, re.M):
        msg["sdp"] = parse_sdp(body)
    msg["callid"] = h1(msg, "call-id")
    cseq = h1(msg, "cseq").split()
    msg["cseq_num"] = int(cseq[0]) if cseq and cseq[0].isdigit() else None
    msg["cseq_method"] = cseq[1] if len(cseq) > 1 else msg["method"]
    return msg

def h1(msg, k):
    v = msg["headers"].get(k)
    return v[0] if v else ""

def parse_sdp(body):
    sdp = {"c": None, "o": None, "media": [], "raw": body}
    cur = None
    for ln in body.split("\n"):
        ln = ln.strip()
        if len(ln) < 2 or ln[1] != "=":
            continue
        t, v = ln[0], ln[2:]
        if t == "o":
            sdp["o"] = v
        elif t == "c":
            ip = v.split()[-1].split("/")[0]
            (cur if cur else sdp)["c"] = ip
        elif t == "m":
            p = v.split()
            cur = {"type": p[0], "port": int(p[1].split("/")[0]), "proto": p[2], "pts": p[3:],
                   "c": None, "rtpmap": {}, "fmtp": {}, "dir": "sendrecv", "crypto": False, "b": None, "attrs": []}
            sdp["media"].append(cur)
        elif t == "b" and cur is not None:
            cur["b"] = v
        elif t == "a":
            if cur is None:
                if v in ("sendonly", "recvonly", "inactive", "sendrecv"):
                    sdp["sessdir"] = v
                continue
            cur["attrs"].append(v)
            if v in ("sendonly", "recvonly", "inactive", "sendrecv"):
                cur["dir"] = v
            elif v.startswith("rtpmap:"):
                pt, enc = v[7:].split(" ", 1)
                cur["rtpmap"][pt] = enc
            elif v.startswith("fmtp:"):
                pt, prm = (v[5:].split(" ", 1) + [""])[:2]
                cur["fmtp"][pt] = prm
            elif v.startswith("crypto:"):
                cur["crypto"] = True
    for m in sdp["media"]:
        m["c"] = m["c"] or sdp["c"]
        if m["dir"] == "sendrecv" and sdp.get("sessdir"):
            m["dir"] = sdp["sessdir"]
    return sdp

def codec_names(m):
    out = []
    for pt in m["pts"]:
        if pt in m["rtpmap"]:
            out.append(m["rtpmap"][pt].split("/")[0].upper())
        elif pt.isdigit() and int(pt) in STATIC_PT:
            out.append(STATIC_PT[int(pt)][0])
        else:
            out.append("PT" + pt)
    return out

# ---------------------------------------------------------------- input readers
def read_pcap(path):
    try:
        import dpkt
    except ImportError:
        sys.exit("dpkt not installed: pip install dpkt (pip needs --break-system-packages in some envs)")
    import socket
    msgs, udp_pkts = [], []
    tcp_buf = defaultdict(bytes)
    with open(path, "rb") as f:
        try:
            rdr = dpkt.pcap.Reader(f)
        except ValueError:
            f.seek(0)
            rdr = dpkt.pcapng.Reader(f)
        dl = rdr.datalink()
        frame = 0
        for ts, buf in rdr:
            frame += 1
            try:
                if dl == 113:                     # Linux cooked (SLL)
                    ip = dpkt.sll.SLL(buf).data
                elif dl == 276:                   # SLL2
                    ip = dpkt.ip.IP(buf[20:]) if buf[20] >> 4 == 4 else dpkt.ip6.IP6(buf[20:])
                elif dl in (101, 12):             # raw IP
                    ip = dpkt.ip.IP(buf) if buf[0] >> 4 == 4 else dpkt.ip6.IP6(buf)
                else:
                    ip = dpkt.ethernet.Ethernet(buf).data
                if not isinstance(ip, (dpkt.ip.IP, dpkt.ip6.IP6)):
                    continue
                fam = socket.AF_INET if isinstance(ip, dpkt.ip.IP) else socket.AF_INET6
                src, dst = socket.inet_ntop(fam, ip.src), socket.inet_ntop(fam, ip.dst)
                l4 = ip.data
                if isinstance(l4, dpkt.udp.UDP):
                    data, proto = bytes(l4.data), "UDP"
                elif isinstance(l4, dpkt.tcp.TCP):
                    data, proto = bytes(l4.data), "TCP"
                else:
                    continue
                if not data:
                    continue
                sport, dport = l4.sport, l4.dport
                if proto == "UDP" and len(data) >= 12 and data[0] >> 6 == 2 and not data[:4].isalpha():
                    udp_pkts.append((ts, src, sport, dst, dport, data))
                if proto == "TCP":
                    key = (src, sport, dst, dport)
                    tcp_buf[key] += data
                    for chunk in split_tcp_sip(tcp_buf, key):
                        add_msg(msgs, chunk, ts, src, sport, dst, dport, proto, f"{os.path.basename(path)} frame {frame}")
                    continue
                if START_RE.match(data.split(b"\n", 1)[0].decode("latin1").strip()):
                    add_msg(msgs, data.decode("utf-8", "replace"), ts, src, sport, dst, dport, proto, f"{os.path.basename(path)} frame {frame}")
            except Exception:
                continue
    return msgs, udp_pkts

def split_tcp_sip(bufs, key):
    out, b = [], bufs[key]
    while True:
        s = b.decode("latin1")
        idx = s.find("\r\n\r\n")
        if idx < 0 or not START_RE.match(s.split("\r\n", 1)[0].strip()):
            if idx >= 0 and not START_RE.match(s.split("\r\n", 1)[0].strip()):
                b = b""                           # garbage / TLS: drop
            break
        clm = re.search(r"^(?:content-length|l)\s*:\s*(\d+)", s[:idx], re.I | re.M)
        total = idx + 4 + (int(clm.group(1)) if clm else 0)
        if len(b) < total:
            break
        out.append(b[:total].decode("utf-8", "replace"))
        b = b[total:]
    bufs[key] = b
    return out

def add_msg(msgs, text, ts, src, sport, dst, dport, proto, ref=None):
    m = parse_sip(text)
    if m:
        m.update(ts=ts, src=f"{src}:{sport}", dst=f"{dst}:{dport}", proto=proto, log_ref=ref,
                 log_hdr=f"{datetime.fromtimestamp(ts, timezone.utc).strftime('%Y-%m-%d %H:%M:%S.%f')[:-3]} UTC {proto} {src}:{sport} -> {dst}:{dport}")
        msgs.append(m)

def parse_ts(s):
    if not s:
        return None
    s = s.replace(",", ".")
    h, mi, se = s.split(":")
    return int(h) * 3600 + int(mi) * 60 + float(se)

def read_text(path, local_name="LOCAL"):
    """CUBE `debug ccsip messages`, CUCM SDL, Expressway, or pasted SIP."""
    txt = open(path, encoding="utf-8", errors="replace").read().replace("\r\n", "\n")
    lines = txt.split("\n")
    msgs, cur, cur_dir, cur_ts, last_ts = [], None, None, None, None
    fname = os.path.basename(path)
    hdr_line, start_no = None, None
    marker = re.compile(r"^\s*(Received|Sent|Incoming|Outgoing|SIPTcpConnection|SIPUdpConnection)\b.*?:?\s*$", re.I)
    cucm_hdr = re.compile(r"(?i)(incoming|outgoing) sip (?:udp|tcp|tls) message (?:size \d+ )?(?:from|to) ([0-9a-fA-F.:]+?)(?: on port |:\[)(\d+)")

    def flush():
        nonlocal cur, hdr_line
        if cur:
            m = parse_sip("\n".join(cur[2])) if cur[0] != "skip" else None
            if m:
                peer = cur[1]
                m.update(ts=cur[3], proto="LOG", dir=cur[0], log_ref=f"{fname}:{start_no}", log_hdr=hdr_line)
                if cur[0] == "in":
                    m.update(src=peer or "?", dst=local_name)
                else:
                    m.update(src=local_name, dst=peer or "?")
                msgs.append(m)
                hdr_line = None                    # never quote it for the next message
        cur = None

    for lno, ln in enumerate(lines, 1):
        if "SIPPingResult" in ln:
            pm = re.search(r"SIPD\(\d+,\d+,\d+,(\d+)\).*?interErr=(\w).*?resp=(\d+).*?PeerAddr = ([\d.]*:?\d*)", ln)
            if pm:
                PINGS.append((pm.group(1), pm.group(4) or "(no peer address)", pm.group(3), pm.group(2)))
        elif "mTsp.DeviceName[" in ln:
            dm = re.search(r"SIPD\((\d+)\).*?DeviceName\[([^\]]+)\]", ln)
            if dm:
                SIPD_NAMES[dm.group(1)] = dm.group(2)
        tsm = TS_RE.search(ln)
        st = ln.strip()
        is_start = bool(START_RE.match(st))
        cm = cucm_hdr.search(ln)
        mk = marker.match(ln)
        if re.match(r"^\[\d+,INT\]", st):          # CUCM SIP Normalization internal copy
            flush()
            cur = ["skip", None, [], last_ts]
            continue
        if cm:
            flush()
            hdr_line = ln.strip()[:300]
            last_ts = parse_ts(tsm.group(1)) if tsm else last_ts
            cur_dir = "in" if cm.group(1).lower() == "incoming" else "out"
            cur = [cur_dir, f"{cm.group(2)}:{cm.group(3)}", [], last_ts]
            continue
        if mk and not is_start:
            flush()
            hdr_line = ((hdr_line + " | ") if hdr_line else "") + ln.strip()[:100]
            cur_dir = "in" if mk.group(1).lower() in ("received", "incoming") else "out"
            cur_ts = last_ts
            continue
        if cur is not None and cur[2] and re.match(r"^\d{8}\.\d{3} \|", ln):   # CUCM SDL next line ends msg
            last_ts = parse_ts(tsm.group(1)) if tsm else last_ts
            flush()
            continue
        if tsm and not is_start and (cur is None or not cur[2] or "ccsip" in ln.lower() or re.match(r"^\S*\s*\w{3}\s+\d+", ln)):
            last_ts = parse_ts(tsm.group(1))
            if cur and cur[2]:
                flush()                            # before hdr_line changes: it belongs to the finished message
            if not (cur and cur[0] != "skip" and not cur[2] and cur[1]):
                hdr_line = ln.strip()[:300]
            continue
        if is_start and cur and cur[2] and "" in cur[2] and any("sipfrag" in x.lower() for x in cur[2]):
            cur[2].append(st)                      # NOTIFY message/sipfrag body, not a new message
            continue
        if is_start:
            if cur and cur[2]:
                flush()
            if cur is None:
                cur = [cur_dir or "?", None, [], cur_ts if cur_ts is not None else last_ts]
            cur[2] = [st]
            start_no = lno
            cur_ts = None
            continue
        if cur is not None and cur[2]:
            cur[2].append(ln.rstrip())
    flush()
    # infer peer for CUBE-style logs (no IP in the marker)
    for m in msgs:
        if "?" in (m["src"], m["dst"]):
            via = h1(m, "via")
            vh = re.search(r"SIP/2\.0/\w+\s+([^;\s]+)", via)
            if m["method"] and m.get("dir") == "out":
                peer = re.sub(r"^sips?:([^@]*@)?", "", m["ruri"]).split(";")[0]
            elif m["method"]:
                peer = vh.group(1) if vh else "?"
            else:
                peer = None
            m["_peer"] = peer
            m["dir"] = m.get("dir", "?")
    # responses: inherit peer from the request in the same call/cseq
    req_peer = {}
    for m in msgs:
        if m.get("_peer") and m["method"]:
            req_peer[(m["callid"], m["cseq_num"], m["cseq_method"])] = m["_peer"]
    for m in msgs:
        if "?" in (m["src"], m["dst"]):
            p = m.get("_peer") or req_peer.get((m["callid"], m["cseq_num"], m["cseq_method"])) or "PEER"
            if m.get("dir") == "in":
                m["src"] = p
            elif m.get("dir") == "out":
                m["dst"] = p
            else:
                m["src"], m["dst"] = (p, local_name)
    return msgs

def read_fcsdk(path, local_name="FCSDK-GW"):
    """CBA/Oracle FCSDK (Fusion Client SDK) gateway messages.log: <sipMessage timestamp=..><![CDATA[ SIP ]]>
    followed by <ipaddress direction="source|destination" address="ip:port">. App-side copies (no address) are skipped."""
    txt = open(path, encoding="utf-8", errors="replace").read()
    addr = {}
    for m in re.finditer(r'<ipaddress direction="(source|destination)" messageId="([^"]+)" address="([^"]+)"', txt):
        addr[(m.group(2), m.group(1))] = m.group(3)
    msgs = []
    fname, pos, lno = os.path.basename(path), 0, 1
    for m in re.finditer(r'<sipMessage timestamp="(\d{4}-\d\d-\d\d) (\d\d:\d\d:\d\d),(\d+)[^"]*" messageId="([^"]+)"[^\n]*?><!\[CDATA\[(.*?)\]\]></sipMessage>', txt, re.S):
        sm = parse_sip(m.group(5))
        if not sm:
            continue
        mid = m.group(4)
        src, dst = addr.get((mid, "source")), addr.get((mid, "destination"))
        if not src and not dst:
            continue                               # app/BrowserAdapter-side copy, not on the wire
        ts = parse_ts(m.group(2) + "." + m.group(3))
        lno += txt.count("\n", pos, m.start()); pos = m.start()
        sm.update(log_ref=f"{fname}:{lno}", log_hdr=f"{m.group(1)} {m.group(2)},{m.group(3)} src={src or local_name} dst={dst or local_name}")
        sm.update(ts=ts, proto="LOG", date=m.group(1),
                  src=src or local_name, dst=dst or local_name, dir="in" if src else "out")
        msgs.append(sm)
    return msgs

# ---------------------------------------------------------------- RTP analysis
def rtp_stats(udp_pkts, endpoints):
    """endpoints: set of (ip, port) learned from SDP; only those flows are analysed."""
    flows = defaultdict(list)
    for ts, s, sp, d, dp, data in udp_pkts:
        if (d, dp) in endpoints or (s, sp) in endpoints:
            pt = data[1] & 0x7F
            if 72 <= pt <= 76:                    # RTCP
                continue
            seq = int.from_bytes(data[2:4], "big")
            rts = int.from_bytes(data[4:8], "big")
            ssrc = data[8:12].hex()
            flows[(s, sp, d, dp, ssrc)].append((ts, seq, rts, pt))
    out = []
    for (s, sp, d, dp, ssrc), pk in flows.items():
        if len(pk) < 5:
            continue
        pk.sort()
        pt = pk[0][3]
        clock = STATIC_PT.get(pt, (None, 8000 if pt < 96 else 90000))[1]
        seqs = [p[1] for p in pk]
        ext, base, prev = [], 0, seqs[0]
        for q in seqs:
            if q < prev and prev - q > 30000:
                base += 65536
            ext.append(q + base)
            prev = q
        expected = max(ext) - min(ext) + 1
        lost = max(0, expected - len(set(ext)))
        j, jit, maxj = 0.0, [], 0.0
        for a, b in zip(pk, pk[1:]):
            dd = (b[0] - a[0]) - (b[2] - a[2]) / clock
            j += (abs(dd) - j) / 16
            jit.append(j)
            maxj = max(maxj, j)
        deltas = [b[0] - a[0] for a, b in zip(pk, pk[1:])]
        out.append({"src": f"{s}:{sp}", "dst": f"{d}:{dp}", "ssrc": ssrc, "pt": pt, "packets": len(pk),
                    "start": pk[0][0], "end": pk[-1][0], "duration_s": round(pk[-1][0] - pk[0][0], 2),
                    "lost": lost, "loss_pct": round(100 * lost / expected, 2) if expected else 0,
                    "mean_jitter_ms": round(statistics.mean(jit) * 1000, 2) if jit else 0,
                    "max_jitter_ms": round(maxj * 1000, 2), "max_delta_ms": round(max(deltas) * 1000, 1)})
    return out

# ---------------------------------------------------------------- correlation + anomaly checks
def is_private(ip):
    try:
        a = ipaddress.ip_address(ip)
        return any(a in ipaddress.ip_network(n) for n in
                   ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10")) if a.version == 4 else a.is_private
    except ValueError:
        return False

def group_calls(msgs):
    calls = OrderedDict()
    for m in sorted(msgs, key=lambda x: (x["ts"] is None, x["ts"] or 0)):
        calls.setdefault(m["callid"] or "(no Call-ID)", []).append(m)
    # cross-leg correlation (CUBE/CUCM/CVP): Cisco-Guid / Session-ID local uuid
    groups = defaultdict(set)
    for cid, ms in calls.items():
        for m in ms:
            for k in ("cisco-guid", "session-id"):
                v = h1(m, k)
                key = v.split(";")[0].strip().lower()
                if key and set(key) - set("0-"):        # ignore empty / all-zero ids
                    groups[k + "=" + key].add(cid)
    links = {}
    for key, cids in groups.items():
        if len(cids) > 1:
            for c in cids:
                links.setdefault(c, set()).update(cids - {c})
    return calls, links

def unacked_2xx(ms):
    """[(index, message)] of INVITE 2xx that never got an ACK. Resends of the same answer count once."""
    out, seen = [], set()
    for i, m in enumerate(ms):
        if not (m["code"] and 200 <= m["code"] < 300 and m["cseq_method"] == "INVITE"):
            continue
        key = (m["src"], m["dst"], m["code"], m["cseq_num"], h1(m, "to"))
        if key in seen or any(x["method"] == "ACK" and x["cseq_num"] == m["cseq_num"] for x in ms):
            continue
        seen.add(key)
        out.append((i, m))
    return out

def analyse_call(cid, ms, rtp):
    f = []   # (severity, text)
    inv = [m for m in ms if m["method"] == "INVITE"]
    finals = [m for m in ms if m["code"] and m["code"] >= 200 and m["cseq_method"] == "INVITE"]
    t0 = ms[0]["ts"]

    # retransmissions
    seen = defaultdict(int)
    for m in ms:
        key = (m["src"], m["dst"], m["method"] or m["code"], m["cseq_num"], m["cseq_method"], h1(m, "via")[:80])
        seen[key] += 1
    for k, n in seen.items():
        if n > 1 and isinstance(k[2], int) and k[2] < 200:
            f.append(("INFO", f"{n}x {k[2]} provisional for CSeq {k[3]} {k[4]} from {k[0]} (duplicate 1xx, usually harmless)."))
        elif n > 1:
            f.append(("WARN", f"{n - 1}x retransmission of {k[2]} (CSeq {k[3]} {k[4]}) {k[0]} -> {k[1]}: "
                              "peer is not receiving or not answering (routing, firewall/ALG, UDP fragmentation, TCP/TLS mismatch)."))
    # error responses + Reason
    for m in ms:
        if m["code"] and m["code"] >= 400:
            r = h1(m, "reason")
            q = re.search(r"Q\.850\s*;\s*cause\s*=\s*(\d+)", r, re.I)
            qtxt = f" | Q.850 cause {q.group(1)} = {Q850.get(int(q.group(1)), '?')}" if q else ""
            f.append(("ERR" if m["code"] not in (401, 407, 487) else "INFO",
                      f"{m['code']} {m['reason']} for {m['cseq_method']} from {m['src']}{qtxt}"))
    auth = sum(1 for m in ms if m["code"] in (401, 407))
    if auth > 2:
        f.append(("ERR", f"{auth} auth challenges (401/407): credentials/realm mismatch or auth loop."))
    for m in ms:
        if m["method"] == "BYE":
            r = h1(m, "reason")
            q = re.search(r"cause\s*=\s*(\d+)", r)
            if q:
                f.append(("INFO", f"BYE from {m['src']} with Q.850 cause {q.group(1)} = {Q850.get(int(q.group(1)), '?')}"))
    # 200 OK without ACK / 32s drop
    for _, ok in unacked_2xx(ms):
        byes = [m for m in ms if m["method"] == "BYE"]
        extra = ""
        if byes and ok["ts"] is not None and byes[0]["ts"] is not None:
            dt = byes[0]["ts"] - ok["ts"]
            extra = f" BYE follows {dt:.1f}s later" + (" (~T1x64 = 32s ACK timeout)" if 28 <= dt <= 36 else "")
        f.append(("ERR", f"200 OK (CSeq {ok['cseq_num']}) from {ok['src']} never ACKed in this trace.{extra} "
                         "Check Contact/Record-Route reachability, NAT, and whether ACK is routed to the right hop."))
    # glare / 488 hints
    if any(m["code"] == 491 for m in ms):
        f.append(("WARN", "491 Request Pending: re-INVITE glare (both sides re-INVITE at once), common with hold/resume or MTP/transcoder insertion."))
    # session timers
    se = [h1(m, "session-expires") for m in ms if h1(m, "session-expires")]
    if se:
        val = int(re.match(r"\d+", se[-1]).group()) if re.match(r"\d+", se[-1]) else None
        byes = [m for m in ms if m["method"] == "BYE"]
        oks = [m for m in finals if m["code"] == 200]
        if val and byes and oks and byes[0]["ts"] and oks[0]["ts"]:
            dur = byes[0]["ts"] - oks[0]["ts"]
            if abs(dur - val) < 5 or abs(dur - val / 2) < 5:
                f.append(("ERR", f"Call ended {dur:.0f}s after answer, matching Session-Expires={val}: session refresh (re-INVITE/UPDATE) likely failed."))
    # UDP size
    for m in ms:
        if m.get("proto") == "UDP" and m["size"] > 1300:
            f.append(("WARN", f"{m['method'] or m['code']} is {m['size']} bytes over UDP (>1300): risk of IP fragmentation; RFC 3261 says switch to TCP."))
            break
    # SDP offer/answer
    offers = [m for m in ms if m["sdp"]]
    for i, m in enumerate(offers):
        sig_ip = m["src"].rsplit(":", 1)[0]
        states = []
        for md in m["sdp"]["media"]:
            c = md["c"]
            if c and is_private(c) and not is_private(sig_ip) and re.match(r"[\d.]+$", sig_ip):
                f.append(("ERR", f"{m['method'] or m['code']} from {m['src']} ({md['type']}): SDP c={c} is private but signaling comes from public {sig_ip}: NAT/ALG issue -> one-way/no audio."))
            tag = md["dir"] if md["dir"] != "sendrecv" else ""
            if c == "0.0.0.0":
                tag += "/c=0.0.0.0"
            if md["port"] == 0:
                tag = "port0"
            if tag:
                states.append(f"{md['type']}={tag.strip('/')}")
        if states:
            ts = f"+{m['ts'] - t0:.1f}s " if m["ts"] is not None and t0 is not None else ""
            f.append(("INFO", f"{ts}{m['method'] or m['code']} {m['src']}->{m['dst']} SDP: " + ", ".join(states) +
                      " (hold/resume, video/content not used, or direction change)"))
    # offer/answer pairs per media type
    pairs = []
    for i in range(len(offers) - 1):
        a, b = offers[i], offers[i + 1]
        if a["src"] != b["src"]:
            pairs.append((a, b))
    for a, b in pairs[:4]:
        for ma in a["sdp"]["media"]:
            mb = next((x for x in b["sdp"]["media"] if x["type"] == ma["type"] and x["proto"].upper() == ma["proto"].upper()
                       and (ma["type"] != "application" or x["rtpmap"].keys() == ma["rtpmap"].keys() or not x["port"])), None)
            if not mb and ma["type"] == "application":
                continue
            if not mb:
                f.append(("WARN", f"{ma['type']} offered by {a['src']} but missing in answer from {b['src']}."))
                continue
            ca = set(x for x in codec_names(ma) if x != "TELEPHONE-EVENT")
            cb = set(x for x in codec_names(mb) if x != "TELEPHONE-EVENT")
            if "RTP" in ma["proto"].upper() and mb["port"] and ca and cb and not (ca & cb):
                f.append(("ERR", f"{ma['type']} codec mismatch: offer {sorted(ca)} vs answer {sorted(cb)} -> expect 488 or no media; transcoder/MTP needed."))
            te_a = [p for p, e in ma["rtpmap"].items() if e.lower().startswith("telephone-event")]
            te_b = [p for p, e in mb["rtpmap"].items() if e.lower().startswith("telephone-event")]
            if ma["type"] == "audio":
                if te_a and not te_b:
                    f.append(("WARN", f"DTMF: offer has telephone-event (RFC2833 PT {te_a[0]}) but answer from {b['src']} does not -> DTMF falls back to inband/KPML/INFO; check dtmf-relay."))
                elif te_a and te_b and te_a[0] != te_b[0]:
                    f.append(("INFO", f"DTMF: RFC2833 PT differs (offer {te_a[0]}, answer {te_b[0]}); legal, but some devices send on the wrong PT."))
            if ma["crypto"] != mb["crypto"]:
                f.append(("ERR", f"{ma['type']}: SRTP crypto in {'offer' if ma['crypto'] else 'answer'} only -> SRTP/RTP mismatch (no media or 488)."))
            if ma["type"] == "video":
                pa = {p: re.search(r"profile-level-id=([0-9a-fA-F]{6})", ma["fmtp"].get(p, "")) for p in ma["pts"]}
                pb = {p: re.search(r"profile-level-id=([0-9a-fA-F]{6})", mb["fmtp"].get(p, "")) for p in mb["pts"]}
                la = sorted({x.group(1).lower() for x in pa.values() if x})
                lb = sorted({x.group(1).lower() for x in pb.values() if x})
                if la and lb:
                    f.append(("INFO", f"H.264 profile-level-id offer {la} / answer {lb} (level byte: 1f=3.1 720p30, 28=4.0 1080p30)."))
                if ma.get("b") or mb.get("b"):
                    f.append(("INFO", f"Video bandwidth offer b={ma.get('b')} / answer b={mb.get('b')} (low TIAS/AS -> low resolution)."))
    bfcp = [(m["src"], md["port"]) for m in offers for md in m["sdp"]["media"] if "BFCP" in md["proto"].upper()]
    if bfcp:
        on = [x for x in bfcp if x[1]]
        f.append(("INFO", f"BFCP (content share) offered in {len(bfcp)} SDP(s), active (port!=0) in {len(on)}."))
    # RTP
    if rtp is not None:
        eps = sdp_endpoints(ms)
        mine = [r for r in rtp if tuple(r["dst"].rsplit(":", 1)) in {(i, str(p)) for i, p in eps}
                or tuple(r["src"].rsplit(":", 1)) in {(i, str(p)) for i, p in eps}]
        if offers and not mine:
            f.append(("ERR", "No RTP seen for SDP endpoints in this capture (capture point, SRTP, or media really absent)."))
        elif mine:
            dirs = {(r["src"], r["dst"]) for r in mine}
            for r in mine:
                if (r["dst"], r["src"]) not in dirs:
                    # check whether *any* stream comes back to the sender IP
                    back = any(x["dst"].rsplit(":", 1)[0] == r["src"].rsplit(":", 1)[0] for x in mine)
                    if not back:
                        f.append(("ERR", f"One-way RTP: {r['src']} -> {r['dst']} has no return stream."))
                if r["loss_pct"] > 1:
                    f.append(("WARN", f"RTP {r['src']} -> {r['dst']} loss {r['loss_pct']}%."))
                if r["max_jitter_ms"] > 30:
                    f.append(("WARN", f"RTP {r['src']} -> {r['dst']} max jitter {r['max_jitter_ms']} ms."))
                if r["max_delta_ms"] > 500:
                    f.append(("WARN", f"RTP {r['src']} -> {r['dst']} gap of {r['max_delta_ms']} ms (silence suppression, hold, or outage)."))
    return list(dict.fromkeys(f))

def failure_marks(ms):
    """Messages to highlight in the ladder and to quote as evidence: {index: (severity, label)}.
    severity: 'red' = failure, 'orange' = who ended / suspicious, 'blue' = context (media/negotiation)."""
    marks = {}
    def add(i, sev, label):
        if i in marks:
            old = marks[i]
            sev = "red" if "red" in (sev, old[0]) else ("orange" if "orange" in (sev, old[0]) else sev)
            label = old[1] + " | " + label
        marks[i] = (sev, label)
    seen = defaultdict(int)
    first_end = None
    for i, m in enumerate(ms):
        key = (m["src"], m["dst"], m["method"] or m["code"], m["cseq_num"], m["cseq_method"], h1(m, "via")[:80])
        seen[key] += 1
        if seen[key] > 1 and not (m["code"] and m["code"] < 200):
            add(i, "orange", f"retransmission #{seen[key] - 1} of {m['method'] or m['code']}")
        if m["code"] and m["code"] >= 400:
            q = re.search(r"cause\s*=\s*(\d+)", h1(m, "reason"))
            cause = f" (Q.850 {q.group(1)} {Q850.get(int(q.group(1)), '')})" if q else ""
            add(i, "orange" if m["code"] in (401, 407, 487) else "red", f"{m['code']} {m['reason']}{cause}")
        if m["method"] in ("BYE", "CANCEL") and first_end is None:
            first_end = i
            q = re.search(r"cause\s*=\s*(\d+)", h1(m, "reason"))
            cause = f", Q.850 {q.group(1)} {Q850.get(int(q.group(1)), '')}" if q else ", no Reason header"
            add(i, "red" if q and q.group(1) not in ("16", "31") else "orange", f"call ended here: {m['method']} sent by {m['src']}{cause}")
        if m["sdp"]:
            sig_ip = m["src"].rsplit(":", 1)[0]
            for md in m["sdp"]["media"]:
                if md["c"] and is_private(md["c"]) and not is_private(sig_ip) and re.match(r"[\d.]+$", sig_ip):
                    add(i, "red", f"SDP c={md['c']} private behind public {sig_ip} (NAT)")
    for i, _ in unacked_2xx(ms):
        add(i, "red", "200 OK never ACKed")
    # offer/answer codec or SRTP mismatch on consecutive SDPs from different sides
    sdps = [(i, m) for i, m in enumerate(ms) if m["sdp"]]
    for (ia, a), (ib, b) in zip(sdps, sdps[1:]):
        if a["src"] == b["src"]:
            continue
        for ma in a["sdp"]["media"]:
            mb = next((x for x in b["sdp"]["media"] if x["type"] == ma["type"] and x["proto"].upper() == ma["proto"].upper()), None)
            if not mb or "RTP" not in ma["proto"].upper():
                continue
            ca = {x for x in codec_names(ma) if x != "TELEPHONE-EVENT"}
            cb = {x for x in codec_names(mb) if x != "TELEPHONE-EVENT"}
            if mb["port"] and ca and cb and not ca & cb:
                add(ib, "red", f"{ma['type']} codec mismatch {sorted(ca)} vs {sorted(cb)}")
            if ma["crypto"] != mb["crypto"]:
                add(ib, "red", f"{ma['type']} SRTP/RTP mismatch")
    return marks

def sdp_endpoints(ms):
    eps = set()
    for m in ms:
        if m["sdp"]:
            for md in m["sdp"]["media"]:
                if md["c"] and md["port"]:
                    eps.add((md["c"], md["port"]))
    return eps

# ---------------------------------------------------------------- output
def mermaid(ms, names, mask, marks=None):
    marks = marks or {}
    parts = []
    for m in ms:
        for e in (m["src"], m["dst"]):
            if e not in parts:
                parts.append(e)
    alias = {e: f"P{i}" for i, e in enumerate(parts)}
    out = ["sequenceDiagram", "    autonumber"]
    for e in parts:
        nm = names.get(e, names.get(e.rsplit(":", 1)[0]))
        lbl = f"{nm} ({e})" if nm and nm != e else e
        out.append(f"    participant {alias[e]} as {mlabel(mask_text(lbl) if mask else lbl)}")
    t0 = ms[0]["ts"]
    for m in ms:
        lab = m["method"] if m["method"] else f"{m['code']} {m['reason']}"
        if m["sdp"]:
            md = m["sdp"]["media"]
            lab += " (SDP " + ",".join(f"{x['type'][0]}:{(codec_names(x) or ['-'])[0]}" + ("" if x["dir"] == "sendrecv" else "/" + x["dir"]) for x in md) + ")"
        if m["ts"] is not None and t0 is not None:
            lab = f"+{m['ts'] - t0:.3f}s {lab}"
        arrow = "-->>" if m["code"] else "->>"
        line = f"    {alias[m['src']]}{arrow}{alias[m['dst']]}: {mlabel(lab)}"
        if id(m) in marks:
            sev, txt = marks[id(m)]
            color = {"red": "rgb(255,205,205)", "orange": "rgb(255,230,190)"}.get(sev, "rgb(210,230,255)")
            a, b = alias[m["src"]], alias[m["dst"]]
            span = a if a == b else f"{a},{b}"
            note = mlabel(("FAIL - " if sev == "red" else "NOTE - ") + (mask_text(txt) if mask else txt))
            out += [f"    rect {color}", "  " + line, f"      Note over {span}: {note}", "    end"]
        else:
            out.append(line)
    return "\n".join(out)

def _esc(s):
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

def svg_ladder(ms, names, mask, marks, title=""):
    """Self-contained SVG sequence diagram; marked messages get a coloured band and a note."""
    parts = []
    for m in ms:
        for e in (m["src"], m["dst"]):
            if e not in parts:
                parts.append(e)
    colw, rowh, top, left, notew = 210, 34, 86, 30, 420
    W = left + colw * len(parts) + notew
    H = top + rowh * len(ms) + 40
    x = {e: left + colw * i + colw // 2 for i, e in enumerate(parts)}
    o = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}" font-family="Helvetica, Arial, sans-serif">',
         '<defs><marker id="a" markerWidth="10" markerHeight="8" refX="9" refY="4" orient="auto"><path d="M0,0 L10,4 L0,8 z" fill="#333"/></marker>'
         '<marker id="ar" markerWidth="10" markerHeight="8" refX="9" refY="4" orient="auto"><path d="M0,0 L10,4 L0,8 z" fill="#c62828"/></marker>'
         '<marker id="ao" markerWidth="10" markerHeight="8" refX="9" refY="4" orient="auto"><path d="M0,0 L10,4 L0,8 z" fill="#e65100"/></marker></defs>',
         f'<rect width="{W}" height="{H}" fill="#fff"/>',
         f'<text x="{left}" y="24" font-size="15" font-weight="bold" fill="#111">{_esc(title)}</text>']
    for e in parts:
        lbl = names.get(e, names.get(e.rsplit(":", 1)[0]))
        sub = mask_text(e) if mask else e
        o.append(f'<rect x="{x[e]-95}" y="34" width="190" height="34" rx="4" fill="#eef2f7" stroke="#8a9bb0"/>')
        if lbl:
            o.append(f'<text x="{x[e]}" y="49" font-size="12" font-weight="bold" text-anchor="middle" fill="#111">{_esc(lbl[:28])}</text>')
            o.append(f'<text x="{x[e]}" y="62" font-size="10" text-anchor="middle" fill="#555">{_esc(sub[:34])}</text>')
        else:
            o.append(f'<text x="{x[e]}" y="56" font-size="12" text-anchor="middle" fill="#111">{_esc(sub[:30])}</text>')
        o.append(f'<line x1="{x[e]}" y1="66" x2="{x[e]}" y2="{H-20}" stroke="#b0bccb" stroke-dasharray="4,4"/>')
    t0 = ms[0]["ts"]
    for i, m in enumerate(ms):
        y = top + rowh * i + 18
        mk = marks.get(id(m))
        col, mid = "#333", "a"
        if mk:
            fill = {"red": "#ffd6d6", "orange": "#ffe8c7"}.get(mk[0], "#dceaff")
            col, mid = ({"red": "#c62828", "orange": "#e65100"}.get(mk[0], "#1565c0"), {"red": "ar", "orange": "ao"}.get(mk[0], "a"))
            o.append(f'<rect x="0" y="{y-22}" width="{W}" height="{rowh}" fill="{fill}"/>')
            note = ("FAIL: " if mk[0] == "red" else "NOTE: ") + (mask_text(mk[1]) if mask else mk[1])
            wrapped = textwrap.wrap(note, 68)
            if len(wrapped) > 2:
                wrapped = wrapped[:2]
                wrapped[1] = wrapped[1][:65] + "..."
            for k, wl in enumerate(wrapped):
                o.append(f'<text x="{W-notew+12}" y="{y-4+13*k}" font-size="11.5" font-weight="bold" fill="{col}">{_esc(wl)}</text>')
        lab = m["method"] if m["method"] else f"{m['code']} {m['reason']}"
        if m["sdp"]:
            lab += " (SDP " + ",".join(f"{d['type'][0]}:{(codec_names(d) or ['-'])[0]}" + ("" if d["dir"] == "sendrecv" else "/" + d["dir"]) for d in m["sdp"]["media"]) + ")"
        ts = f"+{m['ts']-t0:.3f}s " if m["ts"] is not None and t0 is not None else ""
        x1, x2 = x[m["src"]], x[m["dst"]]
        dash = ' stroke-dasharray="6,3"' if m["code"] else ""
        if x1 == x2:
            o.append(f'<path d="M{x1},{y} h40 v10 h-40" fill="none" stroke="{col}" stroke-width="1.6"{dash} marker-end="url(#{mid})"/>')
            tx = x1 + 46
            anchor = "start"
        else:
            o.append(f'<line x1="{x1}" y1="{y}" x2="{x2 - 4 if x2 > x1 else x2 + 4}" y2="{y}" stroke="{col}" stroke-width="1.6"{dash} marker-end="url(#{mid})"/>')
            tx, anchor = (x1 + x2) // 2, "middle"
        fw = ' font-weight="bold"' if mk else ""
        o.append(f'<text x="{tx}" y="{y-5}" font-size="11.5" text-anchor="{anchor}" fill="{col}"{fw}>{_esc(lab[:60])}</text>')
        o.append(f'<text x="6" y="{y+4}" font-size="9.5" fill="#777">{_esc(ts.strip())}</text>')
    o.append("</svg>")
    return "\n".join(o)

def mlabel(s):
    return re.sub(r"[;#:]", " ", s).replace("  ", " ").strip()

def mask_num(s):
    return re.sub(r"(\+?\d{3,})(\d{4})", lambda m: "x" * len(m.group(1)) + m.group(2), s)

def mask_ip(s):
    return re.sub(r"(?<!\d)(\d{1,3})\.(\d{1,3})\.\d{1,3}\.(\d{1,3})(?!\d)", r"\1.\2.x.\3", s)

def mask_text(s):
    return mask_ip(mask_num(s))

def mask_deep(v, key=None):
    """Mask every string in a JSON-like value; log_ref and image names stay usable."""
    if key in ("log_ref", "ladder", "ladder_images"):
        return v
    if isinstance(v, str):
        return mask_text(v)
    if isinstance(v, dict):
        return {k: mask_deep(x, k) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [mask_deep(x) for x in v]
    return v

def summary_row(cid, ms, mask):
    inv = next((m for m in ms if m["method"] == "INVITE"), ms[0])
    fr = (re.sub(r"^.*?<|>.*$", "", h1(inv, "from")) or h1(inv, "from")).split(";")[0]
    to = (re.sub(r"^.*?<|>.*$", "", h1(inv, "to")) or h1(inv, "to")).split(";")[0]
    if not inv["method"] == "INVITE":
        first = next((m["method"] for m in ms if m["method"]), "?")
        fr = f"[{first}] " + fr
    meth0 = next((m["method"] for m in ms if m["method"]), "INVITE")
    final = next((m for m in ms if m["code"] and m["code"] >= 200 and m["cseq_method"] == (inv["method"] or meth0)), None)
    res = f"{final['code']} {final['reason']}" if final else "no final response in trace"
    if mask:
        fr, to = mask_text(fr), mask_text(to)
    return fr, to, res

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("files", nargs="+")
    ap.add_argument("-o", "--out", default="trace_out")
    ap.add_argument("--mask", action="store_true", help="mask phone numbers & IPv4 octets in report, ladders and calls.json")
    ap.add_argument("--call", help="only calls whose Call-ID contains this")
    ap.add_argument("--match", action="append", default=[], help="only calls where any header contains this text (ANI, DN, GUID); repeatable")
    ap.add_argument("--name", action="append", default=[], help="IP=Name label, e.g. 10.1.1.1=CUBE")
    ap.add_argument("--all", action="store_true", help="list OPTIONS/REGISTER dialogs individually instead of a summary table")
    ap.add_argument("--local", default="LOCAL", help="name of the box that produced a text log (e.g. CUBE)")
    ap.add_argument("--no-img", action="store_true", help="do not write ladder SVG/PNG files")
    ap.add_argument("--max-img", type=int, default=40, help="max calls to draw as SVG/PNG (calls with failures first)")
    a = ap.parse_args()
    names = dict(n.split("=", 1) for n in a.name)
    show = mask_text if a.mask else str             # everything written to the report goes through this
    msgs, udp = [], []
    have_pcap = False
    for p in a.files:
        with open(p, "rb") as fh:
            magic = fh.read(4)
        if magic in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x0a\x0d\x0d\x0a", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"):
            m, u = read_pcap(p)
            msgs += m; udp += u; have_pcap = True
        else:
            with open(p, encoding="utf-8", errors="replace") as fh:
                head = fh.read(20000)
            if "<sipMessage timestamp=" in head or "FCSDKGatewayAppRouter" in head:
                msgs += read_fcsdk(p)
            else:
                msgs += read_text(p, a.local)
    if not msgs:
        sys.exit("No SIP messages found. If the pcap is TLS (5061) it is encrypted: capture on the box with SIP debug or use TCP for testing.")
    calls, links = group_calls(msgs)
    if a.call:
        calls = OrderedDict((k, v) for k, v in calls.items() if a.call in k)
    if a.match:
        def hit(ms):
            blob = json.dumps([m["headers"] for m in ms])
            return any(x in blob for x in a.match)
        keep = {k for k, v in calls.items() if hit(v)}
        for k in list(keep):
            keep |= links.get(k, set())
        calls = OrderedDict((k, v) for k, v in calls.items() if k in keep)
    ka = OrderedDict()
    if not a.all:
        for cid in list(calls):
            first = next((m["method"] for m in calls[cid] if m["method"]), None)
            if first in ("OPTIONS", "REGISTER", "SUBSCRIBE", "PUBLISH"):
                ms = calls.pop(cid)
                req = next(m for m in ms if m["method"])
                codes = [m["code"] for m in ms if m["code"] and m["code"] >= 200]
                d = ka.setdefault((first, req["src"], req["dst"]), defaultdict(int))
                d[str(codes[-1]) if codes else "no final response in trace"] += 1
    eps = set()
    for ms in calls.values():
        eps |= sdp_endpoints(ms)
    rtp = rtp_stats(udp, eps) if have_pcap else None
    os.makedirs(a.out, exist_ok=True)
    rep = [f"# SIP trace report\n\nFiles: {', '.join(os.path.basename(x) for x in a.files)}  \n"
           f"SIP messages: {len(msgs)} | Calls (Call-ID): {len(calls)}" + (f" | RTP streams: {len(rtp)}" if rtp is not None else "") + "\n",
           "## Calls\n", "| # | Call-ID | From | To | INVITE result | Msgs | Findings |", "|---|---|---|---|---|---|---|"]
    karep = []
    if ka:
        karep.append("\n## Keepalive / registration (OPTIONS, REGISTER, SUBSCRIBE)\n\n| Method | From | To | Results |\n|---|---|---|---|")
        for (meth, src, dst), res in ka.items():
            sd = (show(src), show(dst))
            bad = any(k != "200" and k != "202" for k in res)
            karep.append(f"| {meth} | {sd[0]} | {sd[1]} | " + ", ".join(f"{k} x{v}" for k, v in res.items()) + (" **<- check**" if bad else "") + " |")
    if PINGS:
        agg = OrderedDict()
        for inst, peer, resp, ie in PINGS:
            key = (SIPD_NAMES.get(inst, f"SIPD({inst})"), peer)
            agg.setdefault(key, defaultdict(int))["transport error (TCP/TLS connect/send failed)" if ie == "T" else resp] += 1
        karep.append("\n## CUCM SIP trunk OPTIONS ping (SIPPingResult)\n\n| Trunk | Peer | Results | Status |\n|---|---|---|---|")
        for (name, peer), res in sorted(agg.items(), key=lambda x: ("transport" not in "".join(x[1]), x[0])):
            down = any("transport" in k or k in ("408", "503") for k in res)
            note = "**DOWN / unreachable**" if down else ("up (non-200 reply still counts as alive)" if "200" not in res else "up")
            pp = show(peer)
            karep.append(f"| {name} | {pp} | " + ", ".join(f"{k} x{v}" for k, v in res.items()) + f" | {note} |")
    def draw(ms, mk, stem, title):
        """write <stem>.svg (+ .png when cairosvg is installed); return list of written file names"""
        if a.no_img:
            return []
        svg = svg_ladder(ms, names, a.mask, mk, title)
        out = [stem + ".svg"]
        with open(os.path.join(a.out, stem + ".svg"), "w") as fh:
            fh.write(svg)
        try:
            import cairosvg
            cairosvg.svg2png(bytestring=svg.encode(), write_to=os.path.join(a.out, stem + ".png"), scale=1.5)
            out.append(stem + ".png")
        except Exception:
            pass
        return out
    allmarks = {cid: {id(ms[i]): v for i, v in failure_marks(ms).items()} for cid, ms in calls.items()}
    to_draw = set(sorted(calls, key=lambda c: (not any(v[0] == "red" for v in allmarks[c].values()), not allmarks[c]))[:a.max_img])
    evidence_rows = []
    detail, js = [], []
    for i, (cid, ms) in enumerate(calls.items(), 1):
        fnd = analyse_call(cid, ms, rtp)
        mk = allmarks[cid]
        fr, to, res = summary_row(cid, ms, a.mask)
        nerr = sum(1 for s, _ in fnd if s == "ERR"); nw = sum(1 for s, _ in fnd if s == "WARN")
        rep.append(f"| {i} | `{show(cid)[:28]}` | {fr} | {to} | {res} | {len(ms)} | {nerr} ERR / {nw} WARN |")
        d = [f"\n## Call {i}: `{show(cid)}`\n"]
        if cid in links:
            d.append(f"Linked legs (Cisco-Guid/Session-ID): " + ", ".join(f"`{show(x)}`" for x in links[cid]) + "\n")
        d.append("### Findings\n" + ("\n".join(f"- **{s}** {show(t)}" for s, t in fnd) or "- No anomaly detected by automatic checks.") + "\n")
        imgs = draw(ms, mk, f"ladder_call{i}", f"Call {i}: {show(cid)[:60]}") if cid in to_draw else []
        d.append("### Ladder\n" + (f"![ladder call {i}]({imgs[-1]})\n\n" if imgs else "") +
                 "```mermaid\n" + mermaid(ms, names, a.mask, mk) + "\n```\n")
        if mk:
            d.append("### Bukti log (pesan yang ditandai di ladder)\n")
            for m in ms:
                if id(m) not in mk:
                    continue
                sev, label = mk[id(m)]
                raw = m["raw"].split("\n")
                body = "\n".join(raw[:40]) + (f"\n... ({len(raw) - 40} more lines)" if len(raw) > 40 else "")
                d.append(f"**{'FAIL' if sev == 'red' else 'NOTE'}: {show(label)}**  \n"
                         f"Sumber: `{m.get('log_ref') or '-'}`" + (f"  \nBaris log: `{show(m['log_hdr'])}`" if m.get("log_hdr") else "") +
                         f"\n```\n{show(body)}\n```\n")
                evidence_rows.append({"call": i, "call_id": cid, "severity": sev, "label": label, "time_s": m["ts"],
                                      "src": m["src"], "dst": m["dst"], "message": m["method"] or f"{m['code']} {m['reason']}",
                                      "log_ref": m.get("log_ref"), "log_hdr": m.get("log_hdr"), "raw": m["raw"], "ladder": imgs[-1] if imgs else None})
        detail += d
        js.append({"call_id": cid, "linked": sorted(links.get(cid, [])), "findings": fnd,
                   "marks": [{"index": j, "severity": mk[id(m)][0], "label": mk[id(m)][1]} for j, m in enumerate(ms) if id(m) in mk],
                   "ladder_images": imgs,
                   "messages": [{k: v for k, v in m.items() if k not in ("headers",)} | {"headers": dict(m["headers"])} for m in ms]})
    rep += karep
    done = set()
    for cid in calls:
        if cid in links and cid not in done:
            grp = {cid} | links[cid]
            done |= grp
            merged = sorted([m for c in grp if c in calls for m in calls[c]], key=lambda x: x["ts"] or 0)
            mmk = {id(merged[j]): v for j, v in failure_marks(merged).items()}
            n_e2e = sum(1 for x in rep if x.startswith("\n## End-to-end")) + 1
            imgs = draw(merged, mmk, f"ladder_e2e{n_e2e}", "End-to-end: " + ", ".join(show(c)[:16] for c in sorted(grp)))
            rep.append("\n## End-to-end ladder (linked legs: " + ", ".join(f"`{show(c)[:20]}`" for c in sorted(grp)) + ")\n")
            if imgs:
                rep.append(f"![end-to-end ladder]({imgs[-1]})\n")
            rep.append("```mermaid\n" + mermaid(merged, names, a.mask, mmk) + "\n```")
    if rtp:
        rep.append("\n## RTP streams\n\n| Src | Dst | PT | Pkts | Dur s | Loss % | Mean jitter ms | Max jitter ms | Max gap ms |\n|---|---|---|---|---|---|---|---|---|")
        for r in rtp:
            s, d = show(r["src"]), show(r["dst"])
            rep.append(f"| {s} | {d} | {r['pt']} | {r['packets']} | {r['duration_s']} | {r['loss_pct']} | {r['mean_jitter_ms']} | {r['max_jitter_ms']} | {r['max_delta_ms']} |")
    with open(os.path.join(a.out, "report.md"), "w") as fh:
        fh.write("\n".join(rep + detail) + "\n")
    with open(os.path.join(a.out, "calls.json"), "w") as fh:
        data = {"calls": js, "rtp": rtp, "evidence": evidence_rows}
        json.dump(mask_deep(data) if a.mask else data, fh, indent=1, default=str)
    print(f"OK: {len(msgs)} SIP msgs, {len(calls)} calls -> {a.out}/report.md, {a.out}/calls.json")

if __name__ == "__main__":
    main()
````