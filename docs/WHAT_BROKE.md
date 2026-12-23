# What broke

Kept while building. gVisor release-20261223.0, Python 3.12 image, Docker inside Docker on Windows 11.

## 1. gVisor would not start inside a container
`cannot set up cgroup for root: ... device or resource busy`. With cgroup v2, a group that contains
processes cannot hand controllers to child groups. `lab/start.sh` moves everything into a leaf group
before starting Docker.

## 2. The fork bomb crashed the sandbox instead of being limited
Exit code 2, no output. Docker's `--pids-limit` counts gVisor's own host threads, 31 when idle, so
the bomb exhausted gVisor. The host was safe, but the caller learned nothing. The guest now has its
own `nproc` limit and `--pids-limit` is a backstop. [ADR 0005](adr/0005-two-process-limits.md).

## 3. The scratch disk belonged to root on the normal runtime
`Permission denied: 'main.py'`, only under `runc`. gVisor had hidden it. The disk is now mounted with
an explicit owner. This is why the suite runs on both runtimes.

## 4. A timeout that looked like a hang
300 busy threads timed out with no output. I suspected the new `nproc` limit. Measuring 10, 30 and
60 threads showed time growing in proportion on both runtimes: it was simply 300 threads of work.
300 *sleeping* threads stopped at 63 with a clean error.

## 5. Parallel tests fought over the orphan
The reaper test picked up other tests' containers. It now uses its own label.

## 6. The process-limit test hit the memory limit first
31 copies of Python did not fit in 128 MB. The attack was stopped, by a different limit than the one
under test. A test has to fail for the reason in its name.

## 7. A large print lost its middle, and the run said `ok`
Found in review. `print('x' * 200_000)` returned 65,536 characters. `python -u` makes stdout
unbuffered, and when a pipe accepts only part of a write, Python drops the rest without an error.
gVisor's pipes do that where Linux's did not. Output is now line buffered. A crash is a good
failure next to this one: the caller had no way to notice.

## 8. `/tmp` was writable and executable
Found in review, and the README said otherwise. gVisor adds its own `/tmp` even with `--read-only`,
with no size limit. My tests only tried paths I expected to be closed. The new test walks the whole
filesystem and lists every place it can write.

## 9. Zero meant unlimited
Found in review. Docker reads `--memory=0` as "no limit", so `Limits(memory_mb=0)` removed the
protection. Limits now have to be positive and finite.

## 10. Nine flags could be deleted without failing a test
Found in review by removing them one at a time. They back each other up: without `--read-only`, the
non-root user still blocks most writes. One test now asks Docker which settings the container had.

## 11. A kill can arrive too early
Found in review. With a very short time limit, the kill was sent before the container was running,
and Docker ignored it. It is now repeated until the container has stopped.

## 12. My first benchmark was wrong by a factor of four
It said gVisor costs 0.7 s per run. Other jobs were running at the time. Repeated on an idle machine,
alternating the two runtimes, it is 0.17 s.
