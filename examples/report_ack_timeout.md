# SIP trace report

Files: sample_ack_timeout.pcap  
SIP messages: 6 | Calls (Call-ID): 1 | RTP streams: 1

## Calls

| # | Call-ID | From | To | INVITE result | Msgs | Findings |
|---|---|---|---|---|---|---|
| 1 | `abc123@203.0.113.10` | sip:+15555550100@203.0.113.10 | sip:14045@10.10.1.5 | 200 OK | 6 | 3 ERR / 3 WARN |

## RTP streams

| Src | Dst | PT | Pkts | Dur s | Loss % | Mean jitter ms | Max jitter ms | Max gap ms |
|---|---|---|---|---|---|---|---|---|
| 10.10.1.5:30000 | 192.168.50.20:20000 | 18 | 197 | 3.98 | 1.5 | 0.0 | 0.0 | 80.0 |

## Call 1: `abc123@203.0.113.10`

### Findings
- **WARN** 2x retransmission of INVITE (CSeq 1 INVITE) 203.0.113.10:5060 -> 10.10.1.5:5060: peer is not receiving or not answering (routing, firewall/ALG, UDP fragmentation, TCP/TLS mismatch).
- **INFO** BYE from 10.10.1.5:5060 with Q.850 cause 102 = Recovery on timer expiry
- **ERR** 200 OK (CSeq 1) from 10.10.1.5:5060 never ACKed in this trace. BYE follows 32.0s later (~T1x64 = 32s ACK timeout) Check Contact/Record-Route reachability, NAT, and whether ACK is routed to the right hop.
- **ERR** INVITE from 203.0.113.10:5060 (audio): SDP c=192.168.50.20 is private but signaling comes from public 203.0.113.10: NAT/ALG issue -> one-way/no audio.
- **WARN** DTMF: offer has telephone-event (RFC2833 PT 101) but answer from 10.10.1.5:5060 does not -> DTMF falls back to inband/KPML/INFO; check dtmf-relay.
- **ERR** One-way RTP: 10.10.1.5:30000 -> 192.168.50.20:20000 has no return stream.
- **WARN** RTP 10.10.1.5:30000 -> 192.168.50.20:20000 loss 1.5%.

### Ladder
![ladder call 1](ladder_ack_timeout.png)

```mermaid
sequenceDiagram
    autonumber
    participant P0 as ITSP (203.0.113.10 5060)
    participant P1 as CUCM (10.10.1.5 5060)
    rect rgb(255,205,205)
      P0->>P1: +0.000s INVITE (SDP a G729)
      Note over P0,P1: FAIL - SDP c=192.168.50.20 private behind public 203.0.113.10 (NAT)
    end
    rect rgb(255,205,205)
      P0->>P1: +0.500s INVITE (SDP a G729)
      Note over P0,P1: FAIL - retransmission 1 of INVITE | SDP c=192.168.50.20 private behind public 203.0.113.10 (NAT)
    end
    P1-->>P0: +0.600s 100 Trying
    P1-->>P0: +1.000s 180 Ringing
    rect rgb(255,205,205)
      P1-->>P0: +3.000s 200 OK (SDP a G729)
      Note over P1,P0: FAIL - 200 OK never ACKed
    end
    rect rgb(255,205,205)
      P1->>P0: +35.000s BYE
      Note over P1,P0: FAIL - call ended here BYE sent by 10.10.1.5 5060, Q.850 102 Recovery on timer expiry
    end
```

### Bukti log (pesan yang ditandai di ladder)

**FAIL: SDP c=192.168.50.20 private behind public 203.0.113.10 (NAT)**  
Sumber: `sample_ack_timeout.pcap frame 1`  
Baris log: `1970-01-01 00:16:40.000 UTC UDP 203.0.113.10:5060 -> 10.10.1.5:5060`
```
INVITE sip:14045@10.10.1.5 SIP/2.0
Via: SIP/2.0/UDP 203.0.113.10:5060;branch=z9hG4bK1
From: <sip:+15555550100@203.0.113.10>;tag=a
To: <sip:14045@10.10.1.5>
Call-ID: abc123@203.0.113.10
CSeq: 1 INVITE
Session-Expires: 1800
Content-Type: application/sdp
Content-Length: 162

v=0
o=- 1 1 IN IP4 192.168.50.20
s=-
c=IN IP4 192.168.50.20
t=0 0
m=audio 20000 RTP/AVP 18 101
a=rtpmap:18 G729/8000
a=rtpmap:101 telephone-event/8000
a=sendrecv
```

**FAIL: retransmission #1 of INVITE | SDP c=192.168.50.20 private behind public 203.0.113.10 (NAT)**  
Sumber: `sample_ack_timeout.pcap frame 2`  
Baris log: `1970-01-01 00:16:40.500 UTC UDP 203.0.113.10:5060 -> 10.10.1.5:5060`
```
INVITE sip:14045@10.10.1.5 SIP/2.0
Via: SIP/2.0/UDP 203.0.113.10:5060;branch=z9hG4bK1
From: <sip:+15555550100@203.0.113.10>;tag=a
To: <sip:14045@10.10.1.5>
Call-ID: abc123@203.0.113.10
CSeq: 1 INVITE
Session-Expires: 1800
Content-Type: application/sdp
Content-Length: 162

v=0
o=- 1 1 IN IP4 192.168.50.20
s=-
c=IN IP4 192.168.50.20
t=0 0
m=audio 20000 RTP/AVP 18 101
a=rtpmap:18 G729/8000
a=rtpmap:101 telephone-event/8000
a=sendrecv
```

**FAIL: 200 OK never ACKed**  
Sumber: `sample_ack_timeout.pcap frame 5`  
Baris log: `1970-01-01 00:16:43.000 UTC UDP 10.10.1.5:5060 -> 203.0.113.10:5060`
```
SIP/2.0 200 OK
Via: SIP/2.0/UDP 203.0.113.10:5060;branch=z9hG4bK1
From: <sip:+15555550100@203.0.113.10>;tag=a
To: <sip:14045@10.10.1.5>;tag=b
Call-ID: abc123@203.0.113.10
CSeq: 1 INVITE
Session-Expires: 1800
Content-Type: application/sdp
Content-Length: 105

v=0
o=- 2 2 IN IP4 10.10.1.5
s=-
c=IN IP4 10.10.1.5
t=0 0
m=audio 30000 RTP/AVP 18
a=rtpmap:18 G729/8000
```

**FAIL: call ended here: BYE sent by 10.10.1.5:5060, Q.850 102 Recovery on timer expiry**  
Sumber: `sample_ack_timeout.pcap frame 203`  
Baris log: `1970-01-01 00:17:15.000 UTC UDP 10.10.1.5:5060 -> 203.0.113.10:5060`
```
BYE sip:x@203.0.113.10 SIP/2.0
Via: SIP/2.0/UDP 10.10.1.5;branch=z9hG4bK9
From: <sip:14045@10.10.1.5>;tag=b
To: <sip:+15555550100@203.0.113.10>;tag=a
Call-ID: abc123@203.0.113.10
CSeq: 2 BYE
Reason: Q.850;cause=102
Content-Length: 0
```

