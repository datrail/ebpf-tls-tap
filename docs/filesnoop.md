# filesnoop: file opens

An agent's tool calls say which files it *asked* to read or write; what it
actually opened is the kernel's to say. An agent that reads `~/.ssh/id_rsa`
through a shell command, or rewrites a file outside its workspace, does it with
`open()`. `filesnoop` reports the first time each process opens each regular
file for each kind of access:

```bash
sudo ./bpf/filesnoop              # or -p <pid> / -u <uid> / -n
```

```json
{"timestamp_ns":184342893154352,"kind":"open","pid":8468,"tid":8468,"host_pid":2831976,"uid":0,"comm":"bash","path":"/tmp/fs/d/w.txt","read":false,"write":true,"exec":false,"creat":true,"trunc":true,"append":false,"dev":"0:925","ino":82066872}
```

- One line per (process, file, access). `read`, `write` and `exec` say how it
  was opened; `O_RDWR` is one line with both. Opening the file the same way
  again prints nothing; opening it another way prints again. A process is its
  host PID, start time and exec count, as for [listensnoop's peers](listensnoop.md). The file
  is the path it was opened by plus its inode, so a hard link or bind mount
  reads as its own path. That memory is a 65,536-entry LRU: past that, an
  old file can be reported again.
- The hook is `security_file_open`, on return, so only opens the LSMs allowed
  are reported, from `open()`, `openat()`, `openat2()`, io_uring and
  `execve()` alike. `exec` marks the program `execve()` runs, and then the
  ELF interpreter the kernel opens for it.
- `creat`, `trunc` and `append` are the flags the caller passed. `O_CREAT` on
  a file that already exists creates nothing.
- `path` is what the process would see: it is resolved against the opener's
  root, so a container's `/etc/passwd` reads as `/etc/passwd`. An unlinked
  file's path ends in ` (deleted)`, as in `/proc/<pid>/fd`. A path that is
  not UTF-8 prints each invalid byte as U+FFFD and adds `path_hex`, the exact
  bytes. If the kernel can't produce the path, `path` is empty and
  `path_error` holds the error.
- overlayfs opens files in its layers on the opener's behalf: the file
  beneath the one the process asked for, the lower file when a write,
  `chmod`, `truncate` or the like copies it up, and the upper file again
  when a read follows a copy-up. Those opens run with the credentials of
  whoever mounted the overlay. When that is the initial user namespace,
  which is how a container runtime mounts a container's root, they are
  skipped: they only repeat the process's own open under a path it never
  named, or, for a `chmod`, invent one. Any other layer open is reported
  with `"layer":true`, and `dev` and `ino` are the file actually read or
  written. That is how an unprivileged process that mounts its own overlay
  in a user namespace, over a directory it can read, still shows which file
  it read. `path` is then relative to the layer (6.8 and later) or the
  overlay's path (before). Rootless container runtimes mount from a user
  namespace too, so their containers' first opens come with layer events.
- `-p`, `-u`, `-n`, `-H`, the `start`/`alive` records and `lost` work as for
  [listensnoop](listensnoop.md). filesnoop's own opens are left out.
- Not covered:
  - files already open when it starts, and reads or writes through a
    descriptor opened before then or passed in from another process;
  - directories, devices, FIFOs and sockets, and pidfds and namespace files
    (`/proc/<pid>/ns/*`), which carry no file content;
  - `O_PATH` opens (they can't read or write), and calls that act on a
    path without opening it: `truncate(2)` (which can empty a file),
    `stat`, `rename`, `unlink`, `chmod`;
  - `mmap` of a file already open.

Opens are frequent: unfiltered on a busy host it prints thousands of lines a
second (every process loading its libraries counts), so give it `-p`, `-u`
or `-n` where you can. Measured on a 7.3 kernel, a repeated `open()`/`close()`
of one file costs about 0.2 µs more with it attached (0.81 µs against 0.60).
Events are variable-length, in a 4 MiB ring buffer of its own.

[`tests/filesnoop_test.py`](../tests/filesnoop_test.py) runs in CI and checks the exact event set: each
access once however often or concurrently repeated, the open flags, exec and
its interpreter, the silent cases (a directory, a device, `O_PATH`, a failed
open), a non-UTF-8 name, an overlay a runtime mounted (no layer events, a
copy-up included), an overlay mounted in a user namespace (the layer file
reported), `-p`, and a stalled reader whose gap must be counted.
