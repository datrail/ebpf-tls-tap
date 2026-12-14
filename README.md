# eBPF TLS Tap

eBPF TLS Tap is DatRail's low-level Linux TLS observation component. It builds
`bpf/sslsniff`, which attaches uprobes to OpenSSL, GnuTLS, and NSS and prints
decrypted TLS traffic for inspection and downstream parsing, and
`bpf/listensnoop`, which reports every TCP, UDP or ICMP-echo socket that
starts accepting inbound traffic, and who connects to it, and
`bpf/filesnoop`, which reports the files a process opens to read, write or
run.

## Quick start

On a Linux host with a BTF-enabled kernel:

```bash
git clone --recursive https://github.com/datrail/ebpf-tls-tap.git
cd ebpf-tls-tap
sudo apt-get install clang llvm gcc libelf-dev zlib1g-dev libssl-dev make git
make build-bpf
sudo ./bpf/sslsniff -c curl
```

Use `-p <pid>` to restrict capture to one process or `--hexdump` to print raw
payload bytes. Run `sudo ./bpf/sslsniff --help` for all options.

## Listening sockets

`listensnoop` reports each TCP, UDP or ICMP-echo socket that starts accepting
inbound traffic, and each new remote address a TCP listener accepts a
connection from, one JSON line per event. An agent that opens a local port is
offering a service nobody declared, which no TLS call reveals.

```bash
sudo ./bpf/listensnoop            # or -p <pid> / -u <uid> / -n
```

The event fields, what is and isn't covered, the kernels it needs and its
overhead are in [docs/listensnoop.md](docs/listensnoop.md).

## File opens

`filesnoop` reports the first time each process opens each regular file for
each kind of access (read, write, exec), one JSON line per event. An agent's
tool calls say which files it asked for; the kernel says which it opened.

```bash
sudo ./bpf/filesnoop              # or -p <pid> / -u <uid> / -n
```

Unfiltered on a busy host it prints thousands of lines a second, so give it
`-p`, `-u` or `-n` where you can. The event fields, overlayfs handling, what
isn't covered and its overhead are in [docs/filesnoop.md](docs/filesnoop.md).

## Architecture

```mermaid
flowchart LR
  process[Target process] -->|TLS library calls| bpf[eBPF uprobes]
  bpf --> events[Perf-event buffer]
  events --> sslsniff[Userspace sslsniff]
  sslsniff -->|Multiline plaintext or hex| output[Terminal or parser]
  process -->|listen / bind / first sendto / accept| kfn[eBPF fentry/fexit on kernel socket functions]
  kfn --> ring[Ring buffer + drop counter]
  ring --> listensnoop[Userspace listensnoop]
  listensnoop -->|JSON lines| output
  process -->|open / openat / execve| ffn[eBPF fexit on security_file_open]
  ffn --> fring[Ring buffer + drop counter]
  fring --> filesnoop[Userspace filesnoop]
  filesnoop -->|JSON lines| output
```

sslsniff's kernel program observes TLS-library entry and return points; its
loader reads events and prints a column header followed by multiline plaintext
or hexadecimal payload blocks. The repository pins the libbpf, bpftool, and
kernel type-header sources needed for reproducible builds.

## Security

These programs require elevated BPF privileges. sslsniff exposes plaintext
that TLS normally protects; listensnoop reads no payload, only socket
addresses (including the addresses of clients that connect), process names
and IDs; filesnoop reads no file content, but file paths can themselves be
sensitive (a user's home directory, a project's name). Restrict capture to the intended process,
protect stdout and downstream logs, and never run any of them on a host or workload
you are not authorized to observe. Read [SECURITY.md](SECURITY.md) and report vulnerabilities privately
through GitHub Security Advisories.

## Development

```bash
git submodule update --init --recursive
make build-bpf
sudo python3 tests/listensnoop_test.py   # listensnoop end to end (needs cc, python3)
sudo python3 tests/filesnoop_test.py     # filesnoop end to end (needs python3, mount, unshare)
```

The build and probe checks require the Linux C/eBPF toolchain; see
[`bpf/Makefile`](bpf/Makefile) and the GitHub Actions workflow for exact CI
dependencies.

## Related projects

eBPF TLS Tap is one component of DatRail. To run the whole stack, start at
[datrail-project](https://github.com/datrail/datrail-project#readme); its
[glossary](https://github.com/datrail/datrail-project/blob/master/docs/glossary.md)
explains DatRail's terms.

- [RailMon](https://github.com/datrail/railmon) is DatRail's supported
  capture path, through AgentSight. Its listening-socket and file-open
  sources can run your own build of `listensnoop` or `filesnoop` instead
  (`RAIL_LISTEN_SOURCE=listensnoop`, `RAIL_FILES_SOURCE=filesnoop`); its
  image does not ship them.
- [RailDash](https://github.com/datrail/raildash) presents structured captures
  and Agent Security Profiles (ASPs).
- [RailGuard](https://github.com/datrail/railguard) attaches and checks
  agent identity tickets on MCP calls.

## License

DatRail userspace source, build glue, and documentation are Apache-2.0. The
kernel eBPF programs (`bpf/*.bpf.c`) are GPL-2.0-only, and vendored upstream trees retain their
own per-file licenses. See [LICENSE](LICENSE), [LICENSES](LICENSES/), and
[NOTICE](NOTICE).
