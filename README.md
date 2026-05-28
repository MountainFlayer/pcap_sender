# pcap_sender

Replays a `.pcap` file continuously over a network interface at a fixed microsecond interval. Packets are injected as raw Ethernet frames via libpcap, exactly as captured/crafted.

I originally wrote this to track down jitter problems on a high-rate send loop, the isolation options came out of that process to fix it. Ended up being useful enough to clean up and keep around.

---

## Requirements

- Linux
- libpcap headers
- g++ or clang++ with C++14 support
- Root or `CAP_SYS_NICE` if you want the Real Time (RT) scheduling options

```bash
# Debian/Ubuntu
sudo apt install libpcap-dev

# Arch
sudo pacman -S libpcap
```

---

## Building

```bash
g++ -O2 -std=c++14 -o pcap_sender pcap_sender.cpp -lpcap
```

---

## Usage

```
pcap_sender <interface> <file.pcap> <interval_us> <duration_min> [options]
```

- `interface` — network interface to send on (`eth0`, `enp3s0`, etc.)
- `file.pcap` — capture file to replay
- `interval_us` — inter-packet interval in microseconds
- `duration_min` — how long to run in minutes

### Options

| Flag          | Description                                                                                                            |
| ------------- | ---------------------------------------------------------------------------------------------------------------------- |
| `--core=N`    | Pin to CPU number core N. Validates against actual CPU core count, aborts if N doesn't exist.                          |
| `--rt[=PRIO]` | Enable `SCHED_FIFO` at priority `PRIO` (default 99 if omitted). Needs root or `CAP_SYS_NICE`.                          |
| `--mlockall`  | Lock memory pages to RAM. Applied before the pcap loads so frame copies are locked from the start.                     |
| `--nice=N`    | Set nice value. Only useful without `--rt` otherwise SCHED_FIFO ignores nice entirely, so combining them does nothing. |

> [!IMPORTANT]
> For core isolation option to work properly, you have to modify the /etc/default/grub file of the system to add isolcpus=N with the same N core number that you will use
> combining --core with --rt=99 you almost have a dedicated core for this program, reducing or even removing all interruptions you can have.

> [!NOTE]
> With mlockall we tell to the system to keep the process on RAM, not having interruptions because of pages moving from swap.

---

## Examples

```bash
# Basic — replay every 1ms for 10 minutes
sudo ./pcap_sender eth0 capture.pcap 1000 10

# High-rate with full RT isolation
sudo ./pcap_sender eth0 capture.pcap 125 60 --core=3 --rt=90 --mlockall

# Affinity only, no RT policy
sudo ./pcap_sender eth0 capture.pcap 500 30 --core=5
```

---

## On timing

The loop uses absolte deadlines against `CLOCK_MONOTONIC` rather than relative sleeps, so drift doesn't accumulate, a slow send on one iteration doesn't shift everything that comes after it.

If a send takes longer than `interval_us` the deadline is already in the past. Rather than silently bursting through the backlog the tool logs a warning:

```
[WARN] Deadline miss: send took longer than 125 µs.
       Consider increasing the interval or reducing load.
```

At sub-millisecond intervals the process can get prempted by IRQ handlers or kernel threads depending on CPU model and kernel config. The tool warns you if you're running at high rates without pinning a core:

```
[WARN] Interval is 125 µs (sub-second rate).
       Without CPU affinity the send loop may be interrupted...
```

For serious timing requirements the combination that works is `isolcpus=N` in the kernel command line + `--core=N` + `--rt` + `--mlockall`. If you need sub-100 µs precision a `PREEMPT_RT` kernel helps a lot.

---

## Checking the results

You can check how the program is sending the traffic capturing at the same time with tcpdump for example on the same interface.

You can check on which core the program is executed with the linux tool kernelshark, and you can check there if the program is being interrupted too by any IRQ.

---

## Limitations

- Linux only. You can run it on Windows with WSL.
- Truncated frames in the pcap (caplen < len) are sent as-is. The tool warns on load but doesn't pad them.
- The full pcap is loaded into memory before sending. Not great for multi-GB captures.

---

## License

MIT
