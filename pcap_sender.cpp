#include <iostream>
#include <vector>
#include <string>
#include <pcap.h>
#include <chrono>
#include <cstring>
#include <cerrno>
#include <sched.h>
#include <sys/resource.h>
#include <sys/time.h>
#include <sys/mman.h>
#include <unistd.h>

struct RtConfig {
    bool use_affinity = false;
    int  core_id      = -1;    // target core; -1 = no affinity set

    bool use_rt       = false;
    int  rt_priority  = 99;    // SCHED_FIFO priority [1-99]

    bool use_mlockall = false;

    // nice: available as an explicit parameter, but see the redundancy comment.
    bool use_nice = false;
    int  nice_val = -20;
};

static bool starts_with(const std::string& s, const std::string& prefix) {
    return s.rfind(prefix, 0) == 0;
}

static int extract_int(const std::string& s, const std::string& prefix) {
    return std::stoi(s.substr(prefix.size()));
}

// Parses optional RT flags starting at start_idx in argv.
static RtConfig parse_rt_args(int argc, char* argv[], int start_idx) {
    RtConfig cfg;
    for (int i = start_idx; i < argc; ++i) {
        std::string arg(argv[i]);
        if (starts_with(arg, "--core=")) {
            cfg.use_affinity = true;
            cfg.core_id = extract_int(arg, "--core=");
        } else if (starts_with(arg, "--rt=")) {
            cfg.use_rt = true;
            cfg.rt_priority = extract_int(arg, "--rt=");
        } else if (arg == "--rt") {
            cfg.use_rt = true;
            cfg.rt_priority = 99;
        } else if (arg == "--mlockall") {
            cfg.use_mlockall = true;
        } else if (starts_with(arg, "--nice=")) {
            cfg.use_nice = true;
            cfg.nice_val = extract_int(arg, "--nice=");
        } else {
            std::cerr << "[WARN] Unknown option ignored: " << arg << "\n";
        }
    }
    return cfg;
}

static int get_cpu_count() {
    long n = sysconf(_SC_NPROCESSORS_ONLN);
    return (n > 0) ? static_cast<int>(n) : 1;
}

// RT setup + CPU affinity
// Returns false if a critical step fails (invalid core, RT priority out of range). Non-critical failures print a warning and continue.
static bool setup_rt(const RtConfig& cfg) {

    // CPU affinity
    if (cfg.use_affinity) {
        const int cpu_count = get_cpu_count();
        if (cfg.core_id < 0 || cfg.core_id >= cpu_count) {
            std::cerr << "[ERROR] Core " << cfg.core_id << " does not exist on this system. Available cores: 0-" << (cpu_count - 1) << "\n";
            return false;
        }
        cpu_set_t cpuset;
        CPU_ZERO(&cpuset);
        CPU_SET(cfg.core_id, &cpuset);
        if (sched_setaffinity(0, sizeof(cpuset), &cpuset) != 0) {
            std::cerr << "[ERROR] sched_setaffinity failed: " << std::strerror(errno) << "\n";
            return false;
        }
        std::cout << "[INFO] CPU affinity set to core " << cfg.core_id << " (" << cpu_count << " cores online)\n";
    }

    // mlockall
    if (cfg.use_mlockall) {
        if (mlockall(MCL_CURRENT | MCL_FUTURE) != 0) {
            std::cerr << "[WARN] mlockall failed (non-fatal): " << std::strerror(errno) << "\n";
            // Non-critical: continue without page locking.
        } else {
            std::cout << "[INFO] Memory locked (mlockall MCL_CURRENT|MCL_FUTURE)\n";
        }
    }

    // nice
    // The block below is intentionally commented out. Uncomment and re-enable
    // the code path only if:
    //   - You are NOT using --rt (no CAP_SYS_NICE or kernel without RT support).
    //   - You just want a marginal scheduling boost on a non-RT system.
    //
    if (cfg.use_nice) {
        /*
        if (setpriority(PRIO_PROCESS, 0, cfg.nice_val) != 0) {
            std::cerr << "[WARN] setpriority(" << cfg.nice_val << ") failed: "
                      << std::strerror(errno) << "\n";
        } else {
            std::cout << "[INFO] Nice set to " << cfg.nice_val << "\n";
        }
        */
        std::cout << "[WARN] --nice=" << cfg.nice_val << " has no effect when --rt is active (SCHED_FIFO ignores nice).\n Uncomment the block in setup_rt() if you need it without --rt.\n";
    }

    // SCHED_FIFO real-time policy
    if (cfg.use_rt) {
        const int max_prio = sched_get_priority_max(SCHED_FIFO);
        const int min_prio = sched_get_priority_min(SCHED_FIFO);
        if (cfg.rt_priority < min_prio || cfg.rt_priority > max_prio) {
            std::cerr << "[ERROR] rt_priority " << cfg.rt_priority << " out of range [" << min_prio << ", " << max_prio << "]\n";
            return false;
        }
        struct sched_param sp{};
        sp.sched_priority = cfg.rt_priority;
        if (sched_setscheduler(0, SCHED_FIFO, &sp) != 0) {
            std::cerr << "[ERROR] sched_setscheduler(SCHED_FIFO, " << cfg.rt_priority << ") failed: " << std::strerror(errno) << "\n Run as root or grant CAP_SYS_NICE to the binary.\n";
            return false;
        }
        std::cout << "[INFO] RT policy SCHED_FIFO priority " << cfg.rt_priority << " active\n";
    }

    return true;
}

static void check_high_rate(uint64_t interval_us, const RtConfig& cfg) {
    if (interval_us < 1000000ULL && !cfg.use_affinity) { // If interval is less than a second
        std::cerr << "\n[WARN] Interval is " << interval_us << " µs (sub-second rate).\n"
                  << "       Without CPU affinity the send loop may be interrupted by\n"
                  << "       IRQ handlers, kernel threads, or other user-space processes,\n"
                  << "       depending on your CPU model and kernel configuration.\n"
                  << "       This can introduce jitter and missed send deadlines.\n"
                  << "       Recommendation: isolate a core and pin this process to it.\n"
                  << "         --core=N        pin to core N\n"
                  << "         --rt[=PRIO]     enable SCHED_FIFO real-time scheduling\n"
                  << "         --mlockall      lock memory pages to avoid page faults\n"
                  << "       Example: sudo ./sender <iface> <pcap> " << interval_us << " <min> --core=3 --rt --mlockall\n\n";
    }
}

class PacketSender {
public:
    int continuous_send(const std::string& interface, const std::vector<std::vector<u_char>>& packets, uint64_t interval_us, uint64_t duration_min);

    int sendPacket(pcap_t* handle, const u_char* data, size_t size);

private:
    pcap_t* openSendHandle(const std::string& interface, char* errbuf);
    void    closeSendHandle(pcap_t* handle);
};

// Load packets from pcap into memory
static std::vector<std::vector<u_char>> loadPacketsFromPcap(const std::string& filename) {
    std::vector<std::vector<u_char>> packets;

    char errbuf[PCAP_ERRBUF_SIZE]{};
    pcap_t* handle = pcap_open_offline(filename.c_str(), errbuf);
    if (!handle) {
        std::cerr << "[ERROR] Cannot open pcap file: " << errbuf << "\n";
        return packets;
    }

    struct pcap_pkthdr* header = nullptr;
    const u_char*       data   = nullptr;
    int status;

    while ((status = pcap_next_ex(handle, &header, &data)) >= 0) {
        if (status == 0 || !header || !data || header->caplen == 0) continue;

        if (header->caplen < header->len) {
            std::cerr << "[WARN] Truncated frame in pcap (caplen=" << header->caplen << " / len=" << header->len << " bytes). Will be sent truncated.\n";
        }

        packets.emplace_back(data, data + header->caplen);
    }

    if (status == -1) {
        std::cerr << "[ERROR] Reading packets: " << pcap_geterr(handle) << "\n";
    }

    pcap_close(handle);
    std::cout << "[INFO] " << packets.size() << " packets loaded from " << filename << "\n";
    return packets;
}

pcap_t* PacketSender::openSendHandle(const std::string& interface, char* errbuf) {
    pcap_t* p = pcap_create(interface.c_str(), errbuf);
    if (p) {
        pcap_set_snaplen(p, 65535);

#if defined(PCAP_TSTAMP_HOST_HIPREC)
        pcap_set_tstamp_type(p, PCAP_TSTAMP_HOST_HIPREC);
#endif

#if defined(PCAP_ERROR_ACTIVATED)
        pcap_set_immediate_mode(p, 1);
#endif

        int rc = pcap_activate(p);
        if (rc < 0) {
            std::cerr << "[ERROR] pcap_activate: " << pcap_geterr(p) << " (rc=" << rc << ")\n";
            pcap_close(p);
            p = nullptr;
        }
    }

    if (!p) {
        // Fallback: pcap_create/activate failed, try pcap_open_live.
        p = pcap_open_live(interface.c_str(), BUFSIZ, 1, 1, errbuf);
    }

    return p;
}

void PacketSender::closeSendHandle(pcap_t* handle) {
    if (handle) pcap_close(handle);
}

// Send a single raw packet
int PacketSender::sendPacket(pcap_t* handle, const u_char* data, size_t size) {
    if (pcap_sendpacket(handle, data, static_cast<int>(size)) != 0) {
        std::fprintf(stderr, "[ERROR] sendPacket: %s\n", pcap_geterr(handle));
        return 0;
    }
    return 1;
}

// Precise absolute sleep to avoid drift
static void sleep_until(std::chrono::steady_clock::time_point tp) {
    using namespace std::chrono;
    timespec ts;
    auto ns    = time_point_cast<nanoseconds>(tp).time_since_epoch().count();
    ts.tv_sec  = static_cast<time_t>(ns / 1000000000LL);
    ts.tv_nsec = static_cast<long  >(ns % 1000000000LL);
    clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &ts, nullptr);
}

int PacketSender::continuous_send(const std::string& interface, const std::vector<std::vector<u_char>>& packets, uint64_t interval_us, uint64_t duration_min)
{
    if (packets.empty()) {
        std::cerr << "[ERROR] Packet list is empty.\n";
        return 0;
    }

    char errbuf[PCAP_ERRBUF_SIZE]{};
    pcap_t* handle = openSendHandle(interface, errbuf);
    if (!handle) {
        std::cerr << "[ERROR] Cannot open interface '" << interface << "': " << errbuf << "\n";
        return 0;
    }

    std::cout << "[INFO] Sending " << packets.size() << " packet(s) in a loop for " << duration_min << " min on [" << interface << "] at " << interval_us << " µs interval\n";

    using namespace std::chrono;
    const auto end_time     = steady_clock::now() + minutes(duration_min);
    const auto interval     = microseconds(interval_us);
    auto       next_deadline = steady_clock::now();

    while (steady_clock::now() < end_time) {
        for (const auto& pkt : packets) {
            next_deadline += interval;
            if (steady_clock::now() > next_deadline) {
                std::cerr << "[WARN] Deadline miss: send took longer than " << interval_us << " µs. " << "Consider increasing the interval or reducing load.\n";
            }

            (void)sendPacket(handle, pkt.data(), pkt.size());
            sleep_until(next_deadline);

            if (steady_clock::now() >= end_time) break;
        }
    }

    closeSendHandle(handle);
    return 1;
}

static void print_usage(const char* prog) {
    std::cerr << "Usage: " << prog << " <interface> <file.pcap> <interval_us> <duration_min> [options]\n"
        << "\nRT options (all optional):\n"
        << "  --core=N       Pin to CPU core N (Make sure you isolated the core on /etc/default/grub)\n"
        << "  --rt[=PRIO]    Enable SCHED_FIFO at priority PRIO (default: 99)\n"
        << "  --mlockall     Lock all memory pages to RAM\n"
        << "  --nice=N       Set nice value N (redundant with --rt, see source)\n"
        << "\nExamples:\n"
        << "  " << prog << " eth0 capture.pcap 1000 60\n"
        << "  sudo " << prog << " eth0 capture.pcap 125 60 --core=5 --rt=90 --mlockall\n";
}

int main(int argc, char* argv[]) {
    if (argc < 5) {
        print_usage(argv[0]);
        return 1;
    }

    const std::string iface        = argv[1];
    const std::string pcap_file    = argv[2];
    const uint64_t    interval_us  = std::stoull(argv[3]);
    const uint64_t    duration_min = std::stoull(argv[4]);

    const RtConfig rt_cfg = parse_rt_args(argc, argv, 5);

    // Warn early if a high packet rate is requested without core isolation.
    check_high_rate(interval_us, rt_cfg);

    if (!setup_rt(rt_cfg)) {
        std::cerr << "[ERROR] RT setup failed. Aborting.\n";
        return 1;
    }

    auto packets = loadPacketsFromPcap(pcap_file);
    if (packets.empty()) {
        std::cerr << "[ERROR] No packets loaded from pcap.\n";
        return 1;
    }

    PacketSender sender;
    const int result = sender.continuous_send(iface, packets, interval_us, duration_min);

    return result ? 0 : 2;
}
