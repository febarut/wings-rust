<div align="center">

![wings-rust hero banner](assets/hero-banner.jpg)

# wings-rust

**A high-performance, memory-safe Rust implementation of the Pterodactyl Wings game server control-plane daemon.**

[![Rust Edition](https://img.shields.io/badge/Rust-2024%20Edition-orange?style=for-the-badge&logo=rust)](https://www.rust-lang.org/)
[![Runtime](https://img.shields.io/badge/Runtime-Tokio%20%2B%20Axum-00ADD8?style=for-the-badge&logo=rust)](https://tokio.rs/)
[![Optimization](https://img.shields.io/badge/Build-ThinLTO%20%2B%20TCP__NODELAY-success?style=for-the-badge)](Cargo.toml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue?style=for-the-badge)](Cargo.toml)

</div>

---

## Highlights

- **Predictable Tail Latency:** Custom `NoDelayAcceptor` (`TCP_NODELAY`) + `LimitAcceptor` connection limiter eliminates delayed-ACK stalls on streamed responses.
- **Inline Fast-Paths (`<= 256 KiB`):** Small file reads (`open_file_read_or_bytes`) and writes (`write_file_bytes`) bypass multi-hop async streaming/channels for single-pass `spawn_blocking` I/O and coalesced HTTP writes.
- **Tiny Memory Footprint:** Runs at **~22–24 MiB RSS** under steady load and **40.2 MiB peak RSS** under sustained ceiling benchmarks.
- **Full Control-Plane Feature Set:** HTTP/1.1 & WebSocket API, embedded SFTP server (`russh`), Docker container orchestration (`bollard`), SQLite persistence (`rusqlite`), disk quota enforcement, and multi-format archives (`tar`, `gz`, `bz2`, `xz`, `zstd`, `brotli`, `lz4`, `zip`, `7z`, `rar`).

---

## Architecture

<div align="center">

![wings-rust architecture visual](assets/architecture.jpg)

</div>

```mermaid
flowchart LR
    Client["Panel / API Clients"] -->|"HTTP/1.1 & WS (TCP_NODELAY)"| Router["router (Axum + LimitAcceptor)"]
    Router -->|"Inline <= 256 KiB / Stream"| Backend["WingsBackend (ServerBackend)"]
    Backend --> FS["server::filesystem (Quota + Safe Path)"]
    Backend --> Env["environment (Docker / bollard)"]
    Backend --> DB["database (SQLite / rusqlite)"]
    Backend --> SFTP["sftp (russh / russh-sftp)"]
```

### Core Modules

| Module | Responsibility |
| :--- | :--- |
| `router` | HTTP/1.1 & WebSocket API (`axum`, `axum-server`, `rustls`), `NoDelayAcceptor`, `LimitAcceptor`, JWT/Bearer auth, and inline file fast-paths. |
| `server` | Server lifecycle, disk quota accounting, backup/restore across 10 archive formats, and server-to-server transfers. |
| `environment` | Docker container orchestration via `bollard`, live resource stats collection, and console/process event streaming. |
| `sftp` | Embedded SSH/SFTP server powered by `russh` and `russh-sftp`. |
| `panel` & `parser` | Panel API client and configuration templating/parsing (YAML, JSON, INI, XML, properties). |
| `database`, `events`, `system`, `config`, `cmd` | SQLite activity/state persistence, internal event bus, host metrics, configuration loader, and CLI entrypoint. |

---

## Performance Benchmarks

Measured on an isolated **Ubuntu 24.04** host (**8 vCPU**, **32 GB RAM**) against a loopback Panel & rootless Docker environment using a multi-worker HTTP/1.1 keepalive load generator (**0 errors** across all runs).

### Mixed Workload (`OP_MIX`: write, read, list, server info, servers list)

| Concurrency | Throughput | p50 Latency | p95 Latency | p99 Latency | Max Latency | Errors |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`c = 16`** | **3,539.1 req/s** | 3.53 ms | 11.37 ms | 18.36 ms | 72.40 ms | 0 |
| **`c = 64`** | **2,238.1 req/s** | 25.10 ms | 62.12 ms | 98.71 ms | 203.70 ms | 0 |
| **`c = 128`** | **1,115.5 req/s** | 99.87 ms | 249.91 ms | 318.98 ms | 536.77 ms | 0 |

### Per-Endpoint Throughput (`c = 32`)

| Operation | Throughput | p50 Latency | p95 Latency | p99 Latency | Errors |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `servers_list` | **9,807.6 req/s** | 2.22 ms | 8.11 ms | 19.41 ms | 0 |
| `server_info` | **9,430.5 req/s** | 2.29 ms | 9.29 ms | 21.09 ms | 0 |
| `files_contents` (4 KiB) | **5,506.4 req/s** | 4.14 ms | 15.06 ms | 28.02 ms | 0 |
| `files_write` (4 KiB) | **3,459.2 req/s** | 7.50 ms | 20.84 ms | 35.06 ms | 0 |
| `files_list` (directory + MIME sniff) | **269.2 req/s** | 114.25 ms | 212.78 ms | 261.83 ms | 0 |

### Resource Footprint

- **Steady load (`100–400 req/s`):** `~22–24 MiB` RSS
- **Peak under sustained ceiling load:** `40.2 MiB` RSS

---

## Building & Testing

`Cargo.toml` is configured with ThinLTO (`lto = "thin"`, `codegen-units = 1`) for release builds.

```bash
# Build optimized release binary
cargo build --release

# Run unit tests
cargo test
```

## License

MIT

---

<div align="center">

**AI-Assisted Development**  
This project was developed, benchmarked, and optimized with AI assistance using **Astra 6.3** and **Gemini 4 Hydrogen**.

</div>
