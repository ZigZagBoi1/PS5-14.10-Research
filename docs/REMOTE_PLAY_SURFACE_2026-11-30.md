# Remote Play external surface, 2026-11-30

Original measurements on a retail PS5, firmware 14.10, taken from a
direct-Ethernet bench (laptop 192.168.50.1 <-> console 192.168.50.10, no
router). The Remote Play protocol and crypto are documented publicly in
[chiaki-ng](https://github.com/chiaki-ng/chiaki-ng); the reimplemented
handshake client built from that source is not a finding. Everything below is
measured console-side behavior that no public client work covers.

## Complete external port map (never measured before from outside)

- Full TCP SYN sweep, all 65535 ports: exactly two open - **9295** (Remote
  Play control front end) and **41800** (unknown embedded HTTP service).
- UDP probes: 987/1900/123/9296/9297/8572 answer ICMP type 3 code 3
  (closed); 5353 and 9302 silent.

## 41800: an offline forwarder's HTTP end point

Disciplined embedded HTTP parser: verbs echoed bounded (~100B), no
format-string interpretation of `%s`/`%n`, ~16KB header cap answered
"Request Too Large", well-formed requests closed instantly and silently.
18 malformed classes absorbed with zero console-visible effect.
Capture: `rp_http_fuzz2_20261130.txt`

## 9295 pre-auth surface

Identical `403 / RP-Application-Reason: 80108bff` to every malformed request
shape (wrong verb, huge headers, binary bodies, unknown paths).
`GET /sce/rc/health` answers 200 to anyone - a trivial liveness oracle.
Capture: `rp_http_fuzz1_20261130.txt`

## sess/init: one-packet slot reservation with a measured TTL

`GET /sie/ps5/rp/sess/init` with a console's registered 16-hex-char
registkey returns `200 + RP-Nonce` **and reserves the console's single
Remote Play session slot**. No client continuation is required to hold it:

- every later init (valid key or none) -> `403 80108b10` until timeout
- half-open TTL (no socket ever opened): ~30-60s
- an established control connection abandoned mid-frame (declared length
  larger than sent) releases the slot within ~20s of the client vanishing
- 5s busy-polls do not extend either timer

Anyone holding a pairing key can deny Remote Play to a LAN console one
packet at a time. The 200-vs-403 answer also serves as a key-validity
oracle for guessing registkeys. Capture: `rp_http_fuzz3_20261130.txt`

## Authenticated control channel: length and content classes both clean

Using the reimplemented handshake (registkey + rp_key from the paired
chiaki-ng registration), our own control connection was fuzzed:

- frame grammar: 4-byte big-endian length + 2-byte type + payload
- unknown types -> empty type-0x0 reply; declared 0xFFFFFFFF -> clean
  single-connection teardown
- declared lengths 64B / 100B / 1MB / 16MB / 1GB against 8 actual bytes:
  the console buffers and waits, no crash, no daemon death, pre-auth canary
  green throughout (`rp_len_ladder_20261130.txt`)
- structured content: the keyboard text request's double-declared lengths
  (two u32s 32 bytes apart, max values, disagreements, underflow shapes,
  64KB real text), close flags, DualSense/switch/enable payloads, GO_HOME
  clean and with payload - every round alive, zero teardowns
  (`rp_content_fuzz_20261130.txt`)

One honest gap: the keyboard-toggle round lost its connection to slot
timing, so that payload is untested. GO_HOME from a ctrl-only session
produced no visible action (the verb may only act during a live stream).

## Session handshake corpus

`rp_session_capture_20261130.txt` holds a full live session teardown:
init/nonce exchange, enterkey response headers, 8-byte binary keepalives
every 5s, and type-framed control messages. `rp_ctrl_fuzz_20261130.txt`
holds the authenticated connect/teardown cycles.
