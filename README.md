# Software and systems projects

## Campus Pulse: estimating resource availability

Campus Pulse is an AUB team project that lets students report whether campus resources such as study spaces and printers are available. I worked on the live dashboard, the Express endpoints for status and recommendations, and the logic that turns reports and votes into a current status.

[The estimator](estimateStatus.js) is the part I use to explain the design. Reports lose weight over two hours, confirmations and disputes adjust that weight, and a resource with no current evidence returns an unknown status. Ties are resolved by the most recent contributing report, then by status name.

This excerpt runs independently with Node.js 18 or newer. [The tests](estimateStatus.test.js) cover expiry, recency, confirmations, and disputes.

```sh
node --test estimateStatus.test.js
```

## Linux command execution policy

This lab was completed with Mohamad Ghosn. Our [eBPF policy](policy.bpf.c) attaches to the Linux LSM exec hook. A [C loader](loader.c) fills the rule map and keeps the hook attached until it exits.

We tested on Ubuntu 24.04 with the stock 6.8.0-151-generic kernel and BPF LSM enabled. The general rules denied four configured commands for an unprivileged user and allowed the corresponding sudo executions. With the context-dependent rules loaded, the recorded results were:

| Session | SSH-context rule | General rule |
| --- | --- | --- |
| Console | Allowed | Denied |
| SSH | Denied | Denied |
| tmux started from SSH | Allowed | Denied |

The tmux result exposed a limitation in our design. The policy uses process ancestry to identify SSH sessions, and the tmux server's parent in the test was systemd. The experiment illustrates the difference between an observed process tree and the user's session history.

On an x86-64 Ubuntu lab VM with BPF LSM active, kernel BTF, clang, gcc, bpftool, and the libbpf, libelf, and zlib development packages, build from this directory:

```sh
bpftool btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h
clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -c policy.bpf.c -o policy.bpf.o
gcc -O2 -Wall -Wextra loader.c -o loader -lbpf -lelf -lz
```

The loader accepts a comma-separated rule list. A plain command name applies generally and a name with the `:ssh` suffix applies to the SSH ancestry check. Ctrl+C detaches the policy.
