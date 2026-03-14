# SecureComm – Secure Group Chat & File Transfer Relay

**Single-file, Windows-native, end-to-end encrypted group communication platform**  
with authority server, edge nodes, reverse-proxy anonymity between peers, pinned server identity, mandatory room-level E2EE, file integrity checks, rate limiting, and replay protection.

**Current version:** v7 (March 2026)

## Features

- **End-to-end encrypted group chat** (mandatory AES-256-GCM per room)
- **Secure file transfer** with per-file HMAC-SHA256 integrity + size verification
- **Server identity pinning** (SHA-256 of ECDSA-P256 public key) + TOFU support
- **Authenticated ECDH handshake** with key confirmation (prevents misbinding attacks)
- **Replay protection** (64-bit sequences + sliding window)
- **Constant-time comparison** on all security-critical equality checks
- **Per-peer send queue backpressure** (8 MiB cap) + token-bucket rate limiting
- **Authority relays messages** → peers never learn each other's real IPs
- **Edge node / home-server support** (connect your own relay)
- **Embedded lightweight web status page** (http port)
- **Automatic reconnect + re-auth** on network drops
- **Room password → PBKDF2-HMAC-SHA256** (150,000 iterations)
- **Graceful socket shutdown** with drain loop

### Security design goals achieved

- Confidentiality: mandatory room E2EE
- Authenticity: server-signed handshake + file HMAC
- Integrity: AEAD + per-file MAC
- Forward secrecy: **not yet** (room key is long-lived)
- Metadata resistance: **limited** (server sees who joins which room)
- Anonymity between participants: good (via relay)
- Anonymity from server operator: **none** (classic centralized model)

### What this is good for (2026 realistic use-cases)

- Private friend/family groups who want E2EE without trusting a big platform
- Small teams / LAN parties / gaming clans
- Temporary secure file-drop rooms
- Situations where you run your own authority server (VPS, home server)
- Learning / prototyping a custom secure relay protocol

### What this is NOT (yet)

- A metadata-resistant / anonymous messenger (like Session, Cwtch, Briar)
- Suitable for high-risk activism under heavy surveillance
- Tor-integrated / mixnet-capable
- Cross-platform (Windows-only right now)
- Production-grade for 10,000+ concurrent users

## Requirements

- Windows 10 / 11 (64-bit)
- Visual Studio 2022 or Build Tools with C++17 support
- Administrator rights (for binding low ports < 1024, optional)

## Build Instructions

Open **Developer Command Prompt for VS 2022** (or similar) and run:

cl /EHsc /std:c++17 securecomm_platform_single.cpp ws2_32.lib bcrypt.lib

→ produces securecomm_platform_single.exe

## Quick Start

### 1. Run your own authority server

securecomm_platform_single.exe authority 9000 8080

- Hub port: 9000 (secure protocol)
- Web status: http://localhost:8080/

### 2. Connect as client (same machine test)

securecomm_platform_single.exe client 127.0.0.1 9000 myroom supersecretpassword Alice

Third argument = room name  
Fourth = room password  
Fifth (optional) = display name

### 3. First-time connection with pinning (recommended for production)

# First run → note the printed PIN
securecomm_platform_single.exe client your.server.com 9000 myroom supersecretpassword Bob

# Next runs → enforce the pin you noted earlier
securecomm_platform_single.exe client your.server.com 9000 myroom supersecretpassword Bob --pin 1a2b3c... (64 hex chars)

### 4. In-chat commands

hello everyone
/who                  ← list users in room
/join otherroom otherpass
/part                 ← leave current room
/sendfile C:\file.zip
/pin                  ← show current server pin
/quit

## Running an Edge / Home Node (optional relay)

securecomm_platform_single.exe node your.authority.com 9000 9100 mynodeid mynodetoken "Sydney Home Node" --pin ...

Clients can then connect to your home node instead of the authority.

## Security Notes & Threat Model

**Protected against:**
- Passive eavesdropping (E2EE)
- Active MITM on transport (pinned identity + ECDSA)
- Message replay & reordering
- File tampering in transit
- Basic DoS (rate limits + queue caps)

**Not protected against:**
- Server operator seeing who joins which room & metadata
- Compromised endpoint (keylogger, screen capture)
- Long-term room key exposure (no ratchet yet)
- Denial of service via very large number of connections
- Traffic analysis (no padding / dummy messages)

## Building from source & contributing

Just one file — fork & edit securecomm_platform_single.cpp

Planned future work (PRs welcome):
- Room key ratchet (forward secrecy)
- Global connection limit
- Auto re-join after long disconnect
- SOCKS5 / proxy support in client
- Message deduplication on client
- Web UI kick/ban

---

Made with blood, sweat, bcrypt, and too many late nights.
