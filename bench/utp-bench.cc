// libutp alone: one sender and one receiver context in one process. No Retransmission code.
//
//   utp-bench [options]        utp-bench --help lists them
//
// Two links:
// - In memory (default): libutp's sendto callback queues the packet, and the loop hands it to the other
//   context once the link's delay has passed. No syscalls, so a profile shows libutp's own cost. The link
//   can add delay, loss, reordering, a bottleneck, rate steps and a path MTU; each packet goes through
//   them in that order: MTU, loss, bottleneck and delay, reordering.
// - UDP (--udp): two sockets, on 127.0.0.1 unless --ips/--netns say otherwise. Like Retransmission's
//   tr-udp.cc, --mmsg batches sends and reads with sendmmsg()/recvmmsg(), --gso sends runs of same-size
//   datagrams as one UDP_SEGMENT message, and --gro lets the kernel coalesce reads. Run it under
//   bench/transport-link.py to add delay or loss with netem.
//
// --zerocopy-batch (UDP) queues a pointer to the packet libutp keeps for resending instead of copying
// it. libutp frees or reuses a kept packet only in utp_process_udp() and utp_check_timeouts(), and
// announces a socket's destruction with UTP_STATE_DESTROYING, so a batch holding such pointers is sent
// before those calls (Peer's call methods do this) and in that callback. A peer whose libutp marks kept
// packets with UTP_UDP_STABLE_BUFFER is trusted on that flag; before the first flagged packet, data, FIN
// and SYN packets count as kept.
//
// --write-ref, in a build against a utp.h with UTP_HAS_WRITE_REF, sets UTP_WRITE_REF on the sender's socket
// and writes with utp_write_ref() from a ring the bench owns (--source-mib, default 32 MiB). libutp's data packets then refer to the ring's bytes: UTP_SENDTO hands
// over a header, and the payload as a stream offset and length, which map to one range of the ring or two
// where it wraps. The bench reuses a byte only once utp_write_ref_acked() has passed it, and only after it
// has sent a zerocopy batch that may still point to it: libutp can send a packet and see its ACK within one
// utp_process_udp(). With --verify, the bench writes each byte into the ring just before utp_write_ref() and
// overwrites the bytes it releases, so a datagram that reads a released byte shows as a verify error.
//
// --threads runs each context on its own pinned thread. In memory, each direction is a
// single-producer/single-consumer ring; a thread with nothing to read spins for --spin-us and then sleeps
// on a futex until the other thread queues a packet, the next delayed packet is due, or 5 ms pass (for
// libutp's timers). Over UDP it blocks in poll(). libutp's default POSIX clock keeps process-wide statics
// that both threads write: a race that can only move that clock forward, by at most the gap between two
// reads.
//
// --sender-lib/--receiver-lib run a peer on a shared libutp build (bench/build.sh --shared), loaded with
// RTLD_LOCAL | RTLD_DEEPBIND so it calls its own internals. Each peer calls libutp only through its own
// function table. Callback and option numbers come from the utp.h utp-bench was built with, so pair builds
// whose utp.h enums agree. ASan does not support RTLD_DEEPBIND.
//
// Output: one line, "utp-bench link ... " with name/value pairs; --sample-ms adds a CSV time series.

#include <libutp/utp.h>

#include <arpa/inet.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <linux/futex.h>
#include <netinet/in.h>
#include <netinet/udp.h> // UDP_GRO, UDP_SEGMENT
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <deque>
#include <memory>
#include <random>
#include <string>
#include <thread>
#include <vector>

// Present in libutps that have them (perf/context-time-on-batch-clock); null otherwise.
extern "C" int utp_context_hold_time(utp_context* ctx) __attribute__((weak));
extern "C" void utp_context_clear_time(utp_context* ctx) __attribute__((weak));

namespace
{
using Clock = std::chrono::steady_clock;

constexpr size_t Batch = 64; // datagrams per sendmmsg()/recvmmsg(), and segments per GSO message
constexpr size_t IpUdpHeaders = 20 + 8; // IPv4: the links carry sockaddr_in peers only

// ---------------------------------------------------------------------------------------------------
// Options

enum class Scope
{
    Any,
    Memory, // the in-memory link only
    Udp // --udp only
};

enum class Span
{
    Rule, // send a zerocopy batch before libutp may free what it points to
    Call, // after every libutp call as well
    Drain // only at the end of a drain and of a loop step (unsafe)
};

struct Options
{
    // run
    uint64_t bytes_to_send = 1024ULL << 20;
    double seconds = 0;
    int window = 0;
    bool verify = false;
    size_t source_size = 0; // --source-mib; 0: write from one 64 KiB buffer
    bool write_ref = false; // set only in a build with UTP_HAS_WRITE_REF; parse() refuses it otherwise
    size_t write_chunk = 64 * 1024; // --write-kib; 0: all of the ring's free bytes
    bool ref_release_early = false;
    // threads
    bool threaded = false;
    int cpus[2] = { 2, 4 }; // sender, receiver
    std::chrono::microseconds spin{ 20 };
    // in-memory link
    std::chrono::nanoseconds one_way{ 0 };
    double loss = 0;
    double reorder = 0;
    size_t reorder_gap = 3;
    double rate = 0; // bytes per ns; 0: no bottleneck
    std::vector<std::pair<double, double>> rate_steps; // (seconds after the start, bytes per ns), ascending
    std::chrono::nanoseconds queue_limit{ std::chrono::milliseconds(100) };
    size_t queue_packets = 0;
    size_t path_mtu = 0; // 0: no limit
    bool icmp = false;
    // UDP link
    bool udp = false;
    bool mmsg = false;
    bool gso = false;
    bool gro = false;
    bool zerocopy = false;
    Span span = Span::Rule;
    uint16_t port = 0; // --udp: 0 binds free ports
    int rcvbuf = -1; // the receiver's SO_RCVBUF in bytes; 0: the kernel's default; -1: 8 MiB, as the sender
    in_addr ips[2] = { { htonl(INADDR_LOOPBACK) }, { htonl(INADDR_LOOPBACK) } }; // sender, receiver
    std::string netns[2]; // empty: the process's own
    // libutp
    uint64_t udp_mtu = 0; // 0: libutp's default
    bool log_mtu = false;
    bool hold_time = false;
    char const* lib[2] = { nullptr, nullptr }; // shared libutp builds: sender, receiver
    // output
    int sample_ms = 0;
    char const* csv = nullptr;
};

Options opt;

bool number(char const* s, double& v)
{
    char* end = nullptr;
    v = std::strtod(s, &end);
    return end != s && *end == '\0' && v >= 0;
}

bool split_pair(char const* s, std::string out[2])
{
    std::string const v = s;
    size_t const comma = v.find(',');
    if (comma == std::string::npos || comma == 0 || comma + 1 == v.size())
    {
        return false;
    }
    out[0] = v.substr(0, comma);
    out[1] = v.substr(comma + 1);
    return true;
}

double mbit_to_bytes_per_ns(double mbit)
{
    return mbit * 1e6 / 8 / 1e9;
}

struct OptionSpec
{
    char const* name;
    char const* arg; // nullptr: a flag
    Scope scope;
    char const* needs; // another option that must be given too, "--a|--b" for either; nullptr: none
    char const* help;
    bool (*set)(Options& o, char const* arg); // false: a bad value
};

#define NUM(expr) [](Options & o, char const* a) { double v = 0; return number(a, v) && ((expr), true); }
#define FLAG(expr) [](Options & o, char const*) { return (expr), true; }

OptionSpec const options[] = {
    { "--size-mib", "N", Scope::Any, nullptr, "send N MiB and stop (default 1024)",
      NUM(o.bytes_to_send = static_cast<uint64_t>(v) << 20) },
    { "--seconds", "S", Scope::Any, nullptr, "stream for S seconds instead", NUM(o.seconds = v) },
    { "--window-kib", "K", Scope::Any, nullptr, "UTP_SNDBUF and UTP_RCVBUF of both contexts (default: libutp's)",
      NUM(o.window = static_cast<int>(v) * 1024) },
    { "--verify", nullptr, Scope::Any, nullptr,
      "send a byte pattern that depends on the stream offset, check every received byte (adds verify_errors)",
      FLAG(o.verify = true) },
    { "--source-mib", "N", Scope::Any, nullptr,
      "write the stream from an N MiB buffer, walked in order and faulted in before the run (adds source_mib write_ref)",
      [](Options& o, char const* a)
      {
          double v = 0;
          o.source_size = number(a, v) ? static_cast<size_t>(v) << 20 : 0;
          return o.source_size > 0;
      } },
    { "--write-ref", nullptr, Scope::Any, nullptr,
      "write with utp_write_ref() from a ring of --source-mib (default 32) MiB (needs a libutp with it)",
      FLAG(o.write_ref = true) },
    { "--write-kib", "K", Scope::Any, nullptr,
      "bytes per write call (default 64; more needs --source-mib or --write-ref; 0: the ring's free bytes)",
      NUM(o.write_chunk = static_cast<size_t>(v) << 10) },
    { "--ref-release-early", nullptr, Scope::Any, "--write-ref",
      "reuse ring bytes once written, not once ACKed (unsafe: shows that --verify catches it)",
      FLAG(o.ref_release_early = true) },
    { "--threads", nullptr, Scope::Any, nullptr, "each context on its own pinned thread (adds each thread's CPU)",
      FLAG(o.threaded = true) },
    { "--cpus", "A,B", Scope::Any, "--threads", "the sender's and the receiver's CPU (default 2,4)",
      [](Options& o, char const* a)
      {
          int n = 0;
          return std::sscanf(a, "%d,%d%n", &o.cpus[0], &o.cpus[1], &n) == 2 && a[n] == '\0';
      } },
    { "--spin-us", "US", Scope::Memory, "--threads", "spin this long before sleeping (default 20)",
      NUM(o.spin = std::chrono::microseconds(static_cast<int64_t>(v))) },
    { "--rtt-ms", "MS", Scope::Memory, nullptr, "delay, split evenly between the two directions",
      NUM(o.one_way = std::chrono::microseconds(static_cast<int64_t>(v * 500))) },
    { "--loss-percent", "P", Scope::Memory, nullptr, "drop P% of the packets each way", NUM(o.loss = v) },
    { "--reorder-percent", "P", Scope::Memory, nullptr,
      "hold P% of the packets each way back behind the next --reorder-gap packets, or 1 ms (adds reordered)",
      NUM(o.reorder = v) },
    { "--reorder-gap", "N", Scope::Memory, "--reorder-percent", "packets that overtake a held one (default 3)",
      NUM(o.reorder_gap = std::max<size_t>(1, static_cast<size_t>(v))) },
    { "--rate-mbit", "R", Scope::Memory, nullptr, "a drop-tail bottleneck on the data direction",
      NUM(o.rate = mbit_to_bytes_per_ns(v)) },
    { "--rate-steps", "T:R,...", Scope::Memory, nullptr,
      "the bottleneck runs at R Mbit/s from T seconds after the start; a packet keeps the departure it got",
      [](Options& o, char const* a)
      {
          o.rate_steps.clear();
          for (char const* q = a;;)
          {
              char* end = nullptr;
              double const at = std::strtod(q, &end);
              if (end == q || *end != ':')
                  return false;
              q = end + 1;
              double const mbit = std::strtod(q, &end);
              if (end == q || (*end != ',' && *end != '\0') ||
                  (!o.rate_steps.empty() && at < o.rate_steps.back().first))
                  return false;
              o.rate_steps.emplace_back(at, mbit_to_bytes_per_ns(mbit));
              if (*end == '\0')
                  break;
              q = end + 1;
          }
          o.rate = o.rate_steps.front().second;
          return true;
      } },
    { "--queue-ms", "Q", Scope::Memory, "--rate-mbit|--rate-steps",
      "drop-tail when the bottleneck queue holds more than Q ms (default 100)",
      NUM(o.queue_limit = std::chrono::microseconds(static_cast<int64_t>(v * 1000))) },
    { "--queue-packets", "N", Scope::Memory, "--rate-mbit|--rate-steps",
      "drop-tail when N packets wait at the bottleneck (netem's limit), instead of --queue-ms",
      NUM(o.queue_packets = static_cast<size_t>(v)) },
    { "--path-mtu", "N>28", Scope::Memory, nullptr,
      "the link's IP MTU: drop a datagram whose UDP payload is over N - 28 (adds mtu_drops icmp max_datagram)",
      [](Options& o, char const* a)
      {
          double v = 0;
          o.path_mtu = number(a, v) ? static_cast<size_t>(v) : 0;
          return o.path_mtu > IpUdpHeaders;
      } },
    { "--icmp", nullptr, Scope::Memory, "--path-mtu",
      "report each such drop to the sender, as ICMP \"fragmentation needed\" with next-hop MTU N would",
      FLAG(o.icmp = true) },
    { "--udp", nullptr, Scope::Any, nullptr, "two UDP sockets instead of the in-memory link", FLAG(o.udp = true) },
    { "--mmsg", nullptr, Scope::Udp, nullptr, "send and read up to 64 datagrams per sendmmsg()/recvmmsg()",
      FLAG(o.mmsg = true) },
    { "--gso", nullptr, Scope::Udp, nullptr, "send runs of same-size datagrams as one UDP_SEGMENT message (implies --mmsg)",
      FLAG(o.gso = o.mmsg = true) },
    { "--gro", nullptr, Scope::Udp, nullptr, "let the kernel coalesce reads, UDP_GRO (implies --mmsg)",
      FLAG(o.gro = o.mmsg = true) },
    { "--zerocopy-batch", nullptr, Scope::Udp, nullptr,
      "queue pointers to the packets libutp keeps, not copies (implies --mmsg; adds zc_queued zc_copied)",
      FLAG(o.zerocopy = o.mmsg = true) },
    { "--zerocopy-span", "call|drain", Scope::Udp, "--zerocopy-batch",
      "send the batch after every libutp call, or only at the end of a drain (unsafe)",
      [](Options& o, char const* a)
      {
          std::string const v = a;
          o.span = v == "call" ? Span::Call : Span::Drain;
          return v == "call" || v == "drain";
      } },
    { "--port", "P", Scope::Udp, nullptr, "the receiver's UDP port; the sender's is P + 1 (default: free ports)",
      NUM(o.port = static_cast<uint16_t>(v)) },
    { "--rcvbuf-kib", "K", Scope::Udp, nullptr,
      "the receiver's SO_RCVBUF, as setsockopt() asks for it; 0 keeps the kernel's default, as a peer that never "
      "sets it (default 8192)",
      NUM(o.rcvbuf = static_cast<int>(v) * 1024) },
    { "--ips", "S,R", Scope::Udp, nullptr, "the sender's and the receiver's IPv4 address (default 127.0.0.1)",
      [](Options& o, char const* a)
      {
          std::string both[2];
          return split_pair(a, both) && inet_pton(AF_INET, both[0].c_str(), &o.ips[0]) == 1 &&
              inet_pton(AF_INET, both[1].c_str(), &o.ips[1]) == 1;
      } },
    { "--netns", "S,R", Scope::Udp, nullptr,
      "open each socket in this network namespace (/run/netns/a, /proc/PID/ns/net); needs CAP_SYS_ADMIN",
      [](Options& o, char const* a) { return split_pair(a, o.netns); } },
    { "--udp-mtu", "N", Scope::Any, nullptr, "what UTP_GET_UDP_MTU returns (default: libutp's own; see utp.h)",
      NUM(o.udp_mtu = static_cast<uint64_t>(v)) },
    { "--log-mtu", nullptr, Scope::Any, nullptr, "print libutp's MTU search lines to stderr, prefixed snd/rcv",
      FLAG(o.log_mtu = true) },
    { "--hold-time", nullptr, Scope::Any, nullptr,
      "one clock reading per drain, through utp_context_hold_time() (a libutp that has it)",
      FLAG(o.hold_time = true) },
    { "--sender-lib", "SO", Scope::Any, nullptr, "run the sender on this shared libutp (adds sender_lib receiver_lib)",
      [](Options& o, char const* a) { return (o.lib[0] = a), true; } },
    { "--receiver-lib", "SO", Scope::Any, nullptr, "run the receiver on this shared libutp",
      [](Options& o, char const* a) { return (o.lib[1] = a), true; } },
    { "--sample-ms", "MS", Scope::Any, nullptr,
      "a time series every MS ms: rate, CPU, LEDBAT's queueing delay, bottleneck queue, drops",
      NUM(o.sample_ms = static_cast<int>(v)) },
    { "--csv", "FILE", Scope::Any, "--sample-ms", "write the time series to FILE instead of stdout",
      [](Options& o, char const* a) { return (o.csv = a), true; } },
};

#undef NUM
#undef FLAG

constexpr size_t NumOptions = sizeof(options) / sizeof(options[0]);

void usage(FILE* out)
{
    std::fprintf(out, "usage: utp-bench [options]\n");
    for (OptionSpec const& s : options)
    {
        std::string const head = std::string(s.name) + (s.arg != nullptr ? std::string(" ") + s.arg : "");
        std::string note = s.scope == Scope::Memory ? " [in memory]" : s.scope == Scope::Udp ? " [--udp]" : "";
        if (s.needs != nullptr)
        {
            note += std::string(" [with ") + s.needs + "]";
        }
        std::fprintf(out, "  %-26s %s%s\n", head.c_str(), s.help, note.c_str());
    }
}

// Parse argv into opt, then check the combination. Returns false after printing why.
bool parse(int argc, char** argv)
{
    bool given[NumOptions] = {};
    auto index = [](std::string const& name) -> int
    {
        for (size_t i = 0; i < NumOptions; ++i)
        {
            if (name == options[i].name)
                return static_cast<int>(i);
        }
        return -1;
    };
    for (int i = 1; i < argc; ++i)
    {
        std::string const name = argv[i];
        if (name == "--help" || name == "-h")
        {
            usage(stdout);
            std::exit(0);
        }
        int const k = index(name);
        if (k < 0)
        {
            std::fprintf(stderr, "unknown option %s (see --help)\n", name.c_str());
            return false;
        }
        OptionSpec const& s = options[k];
        char const* arg = nullptr;
        if (s.arg != nullptr)
        {
            if (i + 1 == argc)
            {
                std::fprintf(stderr, "%s needs a value: %s\n", s.name, s.arg);
                return false;
            }
            arg = argv[++i];
        }
        if (!s.set(opt, arg))
        {
            std::fprintf(stderr, "%s %s: takes %s\n", s.name, arg, s.arg);
            return false;
        }
        given[k] = true;
    }
#ifndef UTP_HAS_WRITE_REF
    if (opt.write_ref || opt.ref_release_early)
    {
        std::fprintf(stderr, "%s needs a libutp with utp_write_ref(); this utp.h has no UTP_HAS_WRITE_REF\n",
                     opt.write_ref ? "--write-ref" : "--ref-release-early");
        return false;
    }
#endif
    for (size_t k = 0; k < NumOptions; ++k)
    {
        OptionSpec const& s = options[k];
        if (!given[k])
            continue;
        if (s.scope == Scope::Memory && opt.udp)
        {
            std::fprintf(stderr, "%s is for the in-memory link; over UDP use transport-link.py\n", s.name);
            return false;
        }
        if (s.scope == Scope::Udp && !opt.udp)
        {
            std::fprintf(stderr, "%s needs --udp\n", s.name);
            return false;
        }
        if (s.needs == nullptr)
            continue;
        bool found = false;
        std::string const needs = s.needs;
        for (size_t from = 0; from <= needs.size() && !found;)
        {
            size_t const bar = std::min(needs.find('|', from), needs.size());
            found = given[index(needs.substr(from, bar - from))];
            from = bar + 1;
        }
        if (!found)
        {
            std::fprintf(stderr, "%s needs %s\n", s.name, s.needs);
            return false;
        }
    }
    if (opt.write_ref && opt.source_size == 0)
    {
        opt.source_size = 32 << 20;
    }
    if (opt.write_chunk == 0 ? !opt.write_ref : opt.write_chunk > (64 << 10) && opt.source_size == 0)
    {
        std::fprintf(stderr, "--write-kib: 1 to 64, more with --source-mib or --write-ref, 0 only with --write-ref\n");
        return false;
    }
    if (opt.seconds > 0)
    {
        opt.bytes_to_send = UINT64_MAX;
    }
    return true;
}

// ---------------------------------------------------------------------------------------------------
// Basics

struct Packet
{
    Clock::time_point deliver_at;
    size_t len;
    std::array<unsigned char, 2048> buf;
};

Clock::time_point run_start; // set before the peers open
std::atomic<bool> done{ false }; // the run is over; set by the thread that sees it first

long futex(std::atomic<uint32_t>* addr, int op, uint32_t val, timespec const* timeout)
{
    return syscall(SYS_futex, reinterpret_cast<uint32_t*>(addr), op, val, timeout, nullptr, 0);
}

void count(std::atomic<uint64_t>& c, uint64_t n = 1) // one writer: no locked add
{
    c.store(c.load(std::memory_order_relaxed) + n, std::memory_order_relaxed);
}

// Stream bytes for --verify: each byte depends on its offset, so a lost, repeated or stale packet shows.
unsigned char pattern(uint64_t offset)
{
    return static_cast<unsigned char>((offset * 0x9E3779B97F4A7C15ULL) >> 56);
}

double cpu_seconds()
{
    rusage ru = {};
    getrusage(RUSAGE_SELF, &ru);
    return ru.ru_utime.tv_sec + ru.ru_stime.tv_sec + (ru.ru_utime.tv_usec + ru.ru_stime.tv_usec) / 1e6;
}

double clock_seconds(clockid_t id)
{
    timespec ts = {};
    clock_gettime(id, &ts);
    return ts.tv_sec + ts.tv_nsec / 1e9;
}

double since(Clock::time_point t)
{
    return std::chrono::duration<double>(Clock::now() - t).count();
}

double ms(std::chrono::nanoseconds d)
{
    return std::chrono::duration<double, std::milli>(d).count();
}

// ---------------------------------------------------------------------------------------------------
// The libutp a peer runs: the one linked in, or a shared build loaded with --sender-lib/--receiver-lib.

#define UTP_BENCH_API(F) \
    F(init) F(context_set_option) F(set_callback) F(process_udp) F(process_icmp_fragmentation) \
    F(issue_deferred_acks) F(check_timeouts) F(read_drained) F(write) F(get_delays) F(create_socket) \
    F(setsockopt) F(connect)

struct UtpApi
{
#define UTP_BENCH_FIELD(n) decltype(&utp_##n) n = &utp_##n;
    UTP_BENCH_API(UTP_BENCH_FIELD)
#undef UTP_BENCH_FIELD
    int (*hold_time)(utp_context*) = &utp_context_hold_time; // null where the libutp lacks it
    void (*clear_time)(utp_context*) = &utp_context_clear_time;
#ifdef UTP_HAS_WRITE_REF
    ssize_t (*write_ref)(utp_socket*, size_t) = &utp_write_ref; // null where a loaded libutp lacks it
    uint64 (*write_ref_acked)(utp_socket*) = &utp_write_ref_acked;
#endif
};

UtpApi load_api(char const* path)
{
    void* const lib = dlopen(path, RTLD_NOW | RTLD_LOCAL | RTLD_DEEPBIND);
    if (lib == nullptr)
    {
        std::fprintf(stderr, "%s\n", dlerror());
        std::exit(2);
    }
    auto sym = [&](char const* name)
    {
        void* const f = dlsym(lib, name);
        if (f == nullptr)
        {
            std::fprintf(stderr, "%s: no %s\n", path, name);
            std::exit(2);
        }
        return f;
    };
    UtpApi api;
#define UTP_BENCH_LOAD(n) api.n = reinterpret_cast<decltype(api.n)>(sym("utp_" #n));
    UTP_BENCH_API(UTP_BENCH_LOAD)
#undef UTP_BENCH_LOAD
    api.hold_time = reinterpret_cast<decltype(api.hold_time)>(dlsym(lib, "utp_context_hold_time"));
    api.clear_time = reinterpret_cast<decltype(api.clear_time)>(dlsym(lib, "utp_context_clear_time"));
#ifdef UTP_HAS_WRITE_REF
    api.write_ref = reinterpret_cast<decltype(api.write_ref)>(dlsym(lib, "utp_write_ref"));
    api.write_ref_acked = reinterpret_cast<decltype(api.write_ref_acked)>(dlsym(lib, "utp_write_ref_acked"));
#endif
    return api;
}

// ---------------------------------------------------------------------------------------------------
// Datagrams: what UTP_SENDTO hands over

// A datagram in pieces: libutp's buffer, then for a by-reference packet (UTP_HAS_WRITE_REF) one or two ranges
// of the ring
struct Datagram
{
    static constexpr size_t MaxPieces = 3;
    struct Piece
    {
        unsigned char const* data;
        size_t len;
    };
    std::array<Piece, MaxPieces> pieces;
    size_t n_pieces;
    size_t len;
};

// Copy the first `max` bytes of a datagram to dst.
void gather(unsigned char* dst, Datagram const& d, size_t max = SIZE_MAX)
{
    for (size_t i = 0; i < d.n_pieces && max > 0; ++i)
    {
        size_t const n = std::min(d.pieces[i].len, max);
        std::memcpy(dst, d.pieces[i].data, n);
        dst += n;
        max -= n;
    }
}

size_t add_iovs(iovec* iovs, Datagram const& d)
{
    for (size_t i = 0; i < d.n_pieces; ++i)
    {
        iovs[i] = { const_cast<unsigned char*>(d.pieces[i].data), d.pieces[i].len };
    }
    return d.n_pieces;
}

// ---------------------------------------------------------------------------------------------------
// Link: carries datagrams between the two peers. One of MemoryLink or UdpLink, chosen once.

struct Peer;

class Link
{
public:
    virtual ~Link() = default;
    [[nodiscard]] virtual std::string name() const = 0;
    virtual void open(Peer& peer) = 0; // before the peer's context exists
    virtual void send(Peer& from, utp_callback_arguments const* a) = 0; // from UTP_SENDTO
    virtual void receive(Peer& peer) = 0; // feed what has arrived to the peer's context
    virtual void flush(Peer& /*peer*/) {} // end of a drain or a loop step: send what is batched
    virtual void flush_kept(Peer& /*peer*/) {} // --zerocopy-batch: send a batch that points into libutp
    virtual void wait(Peer* only) = 0; // for a packet to `only`, or to either peer
    virtual void wake() {} // a thread in wait() returns
    [[nodiscard]] virtual uint64_t drops() const { return 0; }
    [[nodiscard]] virtual Clock::duration queued(Clock::time_point /*now*/) const { return {}; }
    [[nodiscard]] virtual double rate(Clock::time_point /*now*/) const { return 0; } // bytes per ns
    virtual void print_stats() const {} // its fields of the result line
};

Link* net = nullptr;

// ---------------------------------------------------------------------------------------------------
// Peer: one libutp context and its calls into libutp.

constexpr int StableBuffer = 4; // UTP_UDP_STABLE_BUFFER, where libutp has it (d62a69910b00)

struct Peer
{
    Peer(int side_, char const* tag_)
        : side(side_)
        , tag(tag_)
    {
    }

    int const side; // 0: sender, 1: receiver (an index into the per-side options)
    char const* const tag; // for --log-mtu
    utp_context* ctx = nullptr;
    UtpApi api;
    sockaddr_in addr = {};
    Peer* other = nullptr;
    bool flags_stable = false; // a UTP_SENDTO callback carried StableBuffer
    // written by this peer's thread
    uint64_t packets_out = 0; // datagrams libutp sent from this peer
    uint64_t send_calls = 0;
    uint64_t recv_calls = 0;

    // Calls into libutp. A call that may free or reuse a kept packet sends a zerocopy batch first; with
    // --zerocopy-span call, every call sends it afterwards too.
    void process_udp(unsigned char const* buf, size_t len)
    {
        before_free();
        api.process_udp(ctx, buf, len, from(), sizeof(sockaddr_in));
        after_call();
    }

    void process_icmp(unsigned char const* buf, size_t len, uint16 next_hop_mtu)
    {
        before_free();
        api.process_icmp_fragmentation(ctx, buf, len, from(), sizeof(sockaddr_in), next_hop_mtu);
        after_call();
    }

    void check_timeouts()
    {
        before_free();
        api.check_timeouts(ctx);
        after_call();
    }

    void issue_deferred_acks()
    {
        api.issue_deferred_acks(ctx);
        after_call();
    }

    ssize_t write(utp_socket* s, void* buf, size_t len)
    {
        ssize_t const n = api.write(s, buf, len);
        after_call();
        return n;
    }

#ifdef UTP_HAS_WRITE_REF
    ssize_t write_ref(utp_socket* s, size_t len)
    {
        ssize_t const n = api.write_ref(s, len);
        after_call();
        return n;
    }
#endif

    void connect(utp_socket* s, sockaddr_in const& to)
    {
        api.connect(s, reinterpret_cast<sockaddr const*>(&to), sizeof(to));
        after_call();
    }

    // --hold-time: one clock reading for a whole drain. True when this call holds it.
    bool hold_time()
    {
        return opt.hold_time && api.hold_time != nullptr && api.hold_time(ctx) != 0;
    }

    void clear_time()
    {
        api.clear_time(ctx);
    }

    // Whether libutp keeps the buffer of this UTP_SENDTO after the callback.
    bool is_kept(utp_callback_arguments const* a)
    {
        flags_stable = flags_stable || (a->flags & StableBuffer) != 0;
        if (flags_stable)
        {
            return (a->flags & StableBuffer) != 0;
        }
        auto const type = a->buf[0] >> 4; // ST_STATE (2) and ST_RESET (3) are built on the stack
        return type != 2 && type != 3;
    }

private:
    [[nodiscard]] sockaddr const* from() const
    {
        return reinterpret_cast<sockaddr const*>(&other->addr);
    }

    void before_free()
    {
        if (opt.zerocopy && opt.span != Span::Drain)
        {
            net->flush_kept(*this);
        }
    }

    void after_call()
    {
        if (opt.span == Span::Call)
        {
            net->flush_kept(*this);
        }
    }
};

Peer sender{ 0, "snd" };
Peer receiver{ 1, "rcv" };
utp_socket* send_sock = nullptr;

// A callback's peer. Not utp_context_get_userdata(): the two contexts may come from different libutps.
Peer& peer_of(utp_context* ctx)
{
    return ctx == sender.ctx ? sender : receiver;
}

// ---------------------------------------------------------------------------------------------------
// Callbacks

// the sender's thread
bool writable = false;
uint64_t bytes_sent = 0;
// the receiver's thread
std::atomic<uint64_t> bytes_received{ 0 };
uint64_t verify_errors = 0;

uint64 on_sendto(utp_callback_arguments* a)
{
    Peer& peer = peer_of(a->context);
    ++peer.packets_out;
    net->send(peer, a);
    return 0;
}

uint64 on_read(utp_callback_arguments* a)
{
    if (opt.verify)
    {
        uint64_t const at = bytes_received.load(std::memory_order_relaxed);
        for (size_t i = 0; i < a->len; ++i)
        {
            if (a->buf[i] != pattern(at + i) && verify_errors++ == 0)
            {
                std::fprintf(stderr, "verify: first wrong byte at offset %llu\n", static_cast<unsigned long long>(at + i));
            }
        }
    }
    count(bytes_received, a->len);
    peer_of(a->context).api.read_drained(a->socket);
    return 0;
}

uint64 on_state_change(utp_callback_arguments* a)
{
    if (a->state == UTP_STATE_DESTROYING)
    {
        net->flush_kept(peer_of(a->context)); // libutp frees the socket's packets next
    }
    if (a->socket == send_sock && (a->state == UTP_STATE_CONNECT || a->state == UTP_STATE_WRITABLE))
    {
        writable = true;
    }
    return 0;
}

uint64 on_error(utp_callback_arguments* a)
{
    std::fprintf(stderr, "utp error %d\n", a->error_code);
    std::exit(1);
}

uint64 on_log(utp_callback_arguments* a)
{
    std::fprintf(stderr, "%s %s\n", peer_of(a->context).tag, reinterpret_cast<char const*>(a->buf));
    return 0;
}

uint64 on_get_udp_mtu(utp_callback_arguments* /*a*/)
{
    return opt.udp_mtu;
}

uint64 read_buffer_size(utp_callback_arguments* /*a*/)
{
    return 0; // on_read consumes everything at once
}

void open_peer(Peer& peer, Peer& other, uint16_t port)
{
    peer.other = &other;
    peer.addr.sin_family = AF_INET;
    peer.addr.sin_port = htons(port);
    peer.addr.sin_addr = opt.ips[peer.side];
    if (opt.lib[peer.side] != nullptr)
    {
        peer.api = load_api(opt.lib[peer.side]);
    }
    net->open(peer);
    utp_context* const ctx = peer.ctx = peer.api.init(2);
    peer.api.set_callback(ctx, UTP_SENDTO, &on_sendto);
    peer.api.set_callback(ctx, UTP_ON_READ, &on_read);
    peer.api.set_callback(ctx, UTP_ON_STATE_CHANGE, &on_state_change);
    peer.api.set_callback(ctx, UTP_ON_ACCEPT, [](utp_callback_arguments*) -> uint64 { return 0; });
    peer.api.set_callback(ctx, UTP_ON_ERROR, &on_error);
    peer.api.set_callback(ctx, UTP_GET_READ_BUFFER_SIZE, &read_buffer_size);
    if (opt.window > 0)
    {
        peer.api.context_set_option(ctx, UTP_SNDBUF, opt.window);
        peer.api.context_set_option(ctx, UTP_RCVBUF, opt.window);
    }
    if (opt.udp_mtu > 0)
    {
        peer.api.set_callback(ctx, UTP_GET_UDP_MTU, &on_get_udp_mtu);
    }
    if (opt.log_mtu)
    {
        peer.api.set_callback(ctx, UTP_LOG, &on_log);
        peer.api.context_set_option(ctx, UTP_LOG_MTU, 1);
    }
}

// ---------------------------------------------------------------------------------------------------
// Source: the buffer the sender writes the stream from

// --source-mib, --write-ref: the byte at stream offset o is source[o % source_size]. Datagrams are copied or
// sent on the sender's thread, so only that thread uses it.
std::unique_ptr<unsigned char[]> source;

// The datagram UTP_SENDTO hands over: libutp's buffer, followed by the ring's bytes for a by-reference packet.
Datagram datagram_of(utp_callback_arguments const* a)
{
    Datagram d{ { { { a->buf, a->len } } }, 1, a->len };
#ifdef UTP_HAS_WRITE_REF
    if ((a->flags & UTP_UDP_BY_REFERENCE) != 0)
    {
        size_t const at = a->ref_offset % opt.source_size;
        size_t const first = std::min(a->ref_len, opt.source_size - at);
        d.pieces[d.n_pieces++] = { &source[at], first };
        if (first < a->ref_len)
        {
            d.pieces[d.n_pieces++] = { &source[0], a->ref_len - first };
        }
        d.len += a->ref_len;
    }
#endif
    return d;
}

#ifdef UTP_HAS_WRITE_REF
// ---------------------------------------------------------------------------------------------------
// By reference (--write-ref): the ring's writes and releases. Elsewhere only UtpApi's fields,
// Peer::write_ref(), datagram_of() and the calls in fill_send_window() and main().

// Make the sender's socket write by reference, before its first write. False after printing why.
bool start_write_ref()
{
    if (sender.api.write_ref == nullptr || sender.api.write_ref_acked == nullptr)
    {
        std::fprintf(stderr, "--write-ref needs a sender libutp with utp_write_ref()\n");
        return false;
    }
    if (sender.api.setsockopt(send_sock, UTP_WRITE_REF, 1) != 0)
    {
        std::fprintf(stderr, "--write-ref: utp_setsockopt(UTP_WRITE_REF, 1) failed\n");
        return false;
    }
    return true;
}

uint64_t ring_tail = 0; // --write-ref: the ring's bytes before this offset are the bench's again
uint64_t ring_filled = 0; // --write-ref --verify: the pattern is in the ring up to this offset

// --write-ref --verify: write the pattern of stream bytes [from, to) into the ring, or its complement
// (poison) for released bytes. One loop per contiguous range: a per-byte % on the ring's size costs a
// division per byte, about 10x the pattern itself.
void fill_ring(uint64_t from, uint64_t to, bool poison)
{
    unsigned char const flip = poison ? 0xff : 0;
    while (from < to)
    {
        size_t const at = from % opt.source_size;
        size_t const n = std::min<uint64_t>(to - from, opt.source_size - at);
        unsigned char* const p = &source[at];
        for (size_t i = 0; i < n; ++i)
        {
            p[i] = static_cast<unsigned char>(pattern(from + i) ^ flip);
        }
        from += n;
    }
}

// --write-ref: take back the ring bytes the peer has ACKed, after sending a zerocopy batch that may still
// point to them.
void release_acked()
{
    uint64_t const acked = opt.ref_release_early ? bytes_sent : sender.api.write_ref_acked(send_sock);
    if (acked == ring_tail)
    {
        return;
    }
    net->flush_kept(sender);
    if (opt.verify)
    {
        fill_ring(ring_tail, acked, true);
    }
    ring_tail = acked;
}

void fill_send_window_ref()
{
    release_acked();
    while (writable && bytes_sent < opt.bytes_to_send)
    {
        uint64_t const room = opt.source_size - (bytes_sent - ring_tail);
        if (room == 0)
        {
            return; // the ring is full until the peer ACKs
        }
        size_t want = std::min(room, opt.bytes_to_send - bytes_sent);
        if (opt.write_chunk > 0)
        {
            want = std::min(want, opt.write_chunk);
        }
        if (opt.verify && ring_filled < bytes_sent + want)
        {
            fill_ring(ring_filled, bytes_sent + want, false);
            ring_filled = bytes_sent + want;
        }
        ssize_t const n = sender.write_ref(send_sock, want);
        if (n < 0)
        {
            // a socket that copies: a --sender-lib whose UTP_WRITE_REF is another option's number
            std::fprintf(stderr, "utp_write_ref() failed: the socket does not write by reference\n");
            std::exit(2);
        }
        bytes_sent += n > 0 ? n : 0;
        if (n < static_cast<ssize_t>(want))
        {
            writable = false;
        }
    }
}
#endif

// ---------------------------------------------------------------------------------------------------
// MemoryLink

// A direction's queue: a fixed ring of packet slots, allocated once, so the link costs one memcpy per
// packet and no allocation. Packets leave in the order they were queued. One thread queues (the sending
// peer's) and one takes (the receiving peer's): head and tail each have one writer.
class Ring
{
public:
    static constexpr uint32_t Slots = 16384; // 32 MiB per direction; a full ring drops, like a full queue

    Ring()
        : slots_(new Packet[Slots]) // not zeroed: a slot's pages are touched only once a packet uses it
    {
    }

    // consumer
    [[nodiscard]] bool empty() const
    {
        return head_.load(std::memory_order_relaxed) == tail_.load(std::memory_order_acquire);
    }

    [[nodiscard]] Packet const& front() const
    {
        return slots_[head_.load(std::memory_order_relaxed) % Slots];
    }

    void pop_front()
    {
        head_.store(head_.load(std::memory_order_relaxed) + 1, std::memory_order_release);
    }

    // producer: a slot to fill at the back, or nullptr when the ring is full; publish() queues it
    Packet* back()
    {
        uint32_t const t = tail_.load(std::memory_order_relaxed);
        return t - head_.load(std::memory_order_acquire) == Slots ? nullptr : &slots_[t % Slots];
    }

    void publish()
    {
        uint32_t const t = tail_.load(std::memory_order_relaxed) + 1;
        if (!opt.threaded)
        {
            tail_.store(t, std::memory_order_release);
            return;
        }
        // seq_cst store, then the load: either the consumer sees the packet before it sleeps, or we see
        // that it sleeps and wake it
        tail_.store(t, std::memory_order_seq_cst);
        if (sleeping_.load(std::memory_order_seq_cst) != 0)
        {
            wake();
        }
    }

    void wake()
    {
        futex(&tail_, FUTEX_WAKE_PRIVATE, 1, nullptr);
    }

    // consumer: sleep until a packet is queued or `until`
    void sleep_until(Clock::time_point until)
    {
        uint32_t const seen = tail_.load(std::memory_order_seq_cst);
        sleeping_.store(1, std::memory_order_seq_cst);
        if (seen == tail_.load(std::memory_order_seq_cst) && seen == head_.load(std::memory_order_relaxed))
        {
            auto const left = std::max(until - Clock::now(), Clock::duration::zero());
            auto const ns = std::chrono::duration_cast<std::chrono::nanoseconds>(left).count();
            timespec const ts{ static_cast<time_t>(ns / 1000000000), static_cast<long>(ns % 1000000000) };
            futex(&tail_, FUTEX_WAIT_PRIVATE, seen, &ts);
        }
        sleeping_.store(0, std::memory_order_relaxed);
    }

private:
    std::unique_ptr<Packet[]> slots_;
    alignas(64) std::atomic<uint32_t> head_{ 0 };
    alignas(64) std::atomic<uint32_t> tail_{ 0 };
    std::atomic<uint32_t> sleeping_{ 0 };
};

// --reorder-percent: a packet held back until `gap_left` later packets have gone ahead of it
struct Held
{
    Packet packet;
    size_t gap_left;
    Clock::time_point held_at;
};

// --rate-mbit, --rate-steps: a drop-tail bottleneck. Only the data direction has one, so only the
// sender's thread touches it.
struct Bottleneck
{
    Clock::time_point free_at; // when it finishes sending what is queued
    std::deque<Clock::time_point> departures; // departure time of each packet still queued

    [[nodiscard]] double rate(Clock::time_point now) const
    {
        double const t = std::chrono::duration<double>(now - run_start).count();
        double r = opt.rate;
        for (auto const& [at, step] : opt.rate_steps)
        {
            if (t >= at)
            {
                r = step;
            }
        }
        return r;
    }

    // When a packet of `len` bytes queued now leaves, or false when the queue drops it.
    bool admit(Clock::time_point now, size_t len, Clock::time_point& leaves)
    {
        auto const start = std::max(now, free_at);
        while (!departures.empty() && departures.front() <= now)
        {
            departures.pop_front();
        }
        if (opt.queue_packets > 0 ? departures.size() >= opt.queue_packets : start - now > opt.queue_limit)
        {
            return false;
        }
        free_at = start + std::chrono::nanoseconds(static_cast<int64_t>(len / rate(now)));
        departures.push_back(free_at);
        leaves = free_at;
        return true;
    }
};

// One direction of the in-memory link, towards one peer. The sending peer's thread writes all of it but
// the consumer side of `inbox`.
struct Direction
{
    Ring inbox;
    std::mt19937_64 rng{ 1 };
    std::atomic<uint64_t> drops{ 0 }; // loss, bottleneck and a full ring; the sampler reads it
    std::deque<Held> held; // --reorder-percent: oldest first
    uint64_t reordered = 0;
    // --path-mtu
    uint64_t mtu_drops = 0;
    size_t max_datagram = 0; // largest datagram the link carried
    std::vector<Packet> icmp; // --icmp: dropped datagrams to report back to the sender
    uint64_t icmp_count = 0;
};

class MemoryLink final : public Link
{
public:
    [[nodiscard]] std::string name() const override
    {
        return "memory";
    }

    void open(Peer& /*peer*/) override
    {
    }

    void send(Peer& from, utp_callback_arguments const* a) override
    {
        Peer& to = *from.other;
        Direction& d = dir_[to.side];
        Datagram const dgram = datagram_of(a);
        size_t const len = dgram.len;
        if (opt.path_mtu > 0 && len + IpUdpHeaders > opt.path_mtu)
        {
            ++d.mtu_drops;
            if (opt.icmp)
            {
                Packet& q = d.icmp.emplace_back(); // the ICMP quotes the start of the datagram
                q.len = std::min<size_t>(len, 64);
                gather(q.buf.data(), dgram, q.len);
            }
            return;
        }
        d.max_datagram = std::max(d.max_datagram, len);
        if (opt.loss > 0 && std::uniform_real_distribution<>(0, 100)(d.rng) < opt.loss)
        {
            count(d.drops);
            return;
        }
        Clock::time_point deliver_at; // the epoch: due on the next drain
        if (opt.one_way.count() != 0 || opt.rate != 0)
        {
            // read the clock only on a link with delay, so a 0 ms profile shows only libutp's own clock reads
            auto const now = Clock::now();
            auto leaves = now;
            if (opt.rate > 0 && &to == &receiver && !bottleneck_.admit(now, len, leaves))
            {
                count(d.drops);
                return;
            }
            deliver_at = leaves + opt.one_way;
        }
        if (opt.reorder > 0 && std::uniform_real_distribution<>(0, 100)(d.rng) < opt.reorder)
        {
            Held& h = d.held.emplace_back();
            h.packet.deliver_at = deliver_at;
            h.packet.len = len;
            gather(h.packet.buf.data(), dgram);
            h.gap_left = opt.reorder_gap;
            h.held_at = Clock::now();
            ++d.reordered;
            return;
        }
        publish(d, deliver_at, dgram);
        // Every held packet has one more packet ahead of it; release those that reached their gap, keeping
        // this packet's delivery time so the inbox stays in delivery order.
        for (auto it = d.held.begin(); it != d.held.end();)
        {
            if (--it->gap_left == 0)
            {
                publish(d, deliver_at, whole(it->packet));
                it = d.held.erase(it);
            }
            else
            {
                ++it;
            }
        }
    }

    void receive(Peer& peer) override
    {
        Direction& back = dir_[peer.other->side]; // the ICMP for what this peer sent
        for (Packet const& q : back.icmp)
        {
            peer.process_icmp(q.buf.data(), q.len, static_cast<uint16>(opt.path_mtu));
            ++back.icmp_count;
        }
        back.icmp.clear();
        Ring& inbox = dir_[peer.side].inbox;
        auto const now = Clock::now();
        while (!inbox.empty() && inbox.front().deliver_at <= now)
        {
            Packet const& p = inbox.front();
            peer.process_udp(p.buf.data(), p.len);
            inbox.pop_front();
        }
    }

    // --reorder-percent: release the held packets that nothing followed within MaxHold.
    void flush(Peer& peer) override
    {
        Direction& d = dir_[peer.other->side];
        if (d.held.empty())
        {
            return;
        }
        auto const now = Clock::now();
        while (!d.held.empty() && now - d.held.front().held_at >= MaxHold)
        {
            Held const& h = d.held.front();
            publish(d, std::max(h.packet.deliver_at, now), whole(h.packet));
            d.held.pop_front();
        }
    }

    void wait(Peer* only) override
    {
        auto const now = Clock::now();
        auto const limit = now + std::chrono::milliseconds(5);
        if (only == nullptr)
        {
            auto next = limit;
            for (Direction const& d : dir_)
            {
                if (!d.inbox.empty())
                {
                    next = std::min(next, d.inbox.front().deliver_at);
                }
            }
            std::this_thread::sleep_until(next);
            return;
        }
        // --threads: spin, then sleep on the ring's futex until a packet is queued, the next queued one is
        // due, or 5 ms pass
        Ring& inbox = dir_[only->side].inbox;
        auto const spin_end = now + opt.spin;
        for (;;)
        {
            if (done.load(std::memory_order_relaxed))
            {
                return;
            }
            if (!inbox.empty())
            {
                auto const due = inbox.front().deliver_at;
                if (due > Clock::now())
                {
                    std::this_thread::sleep_until(std::min(due, limit)); // a delayed link: the head is next
                }
                return;
            }
            auto const t = Clock::now();
            if (t >= limit)
            {
                return;
            }
            if (t < spin_end)
            {
                __builtin_ia32_pause();
                continue;
            }
            inbox.sleep_until(limit);
            return;
        }
    }

    void wake() override
    {
        for (Direction& d : dir_)
        {
            d.inbox.wake();
        }
    }

    [[nodiscard]] uint64_t drops() const override
    {
        return dir_[0].drops.load(std::memory_order_relaxed) + dir_[1].drops.load(std::memory_order_relaxed);
    }

    [[nodiscard]] Clock::duration queued(Clock::time_point now) const override
    {
        return std::max(bottleneck_.free_at - now, Clock::duration::zero());
    }

    [[nodiscard]] double rate(Clock::time_point now) const override
    {
        return bottleneck_.rate(now);
    }

    void print_stats() const override
    {
        if (opt.reorder > 0)
        {
            std::printf(" reordered %llu", static_cast<unsigned long long>(dir_[0].reordered + dir_[1].reordered));
        }
        if (opt.path_mtu > 0 || opt.udp_mtu > 0)
        {
            std::printf(" mtu_drops %llu icmp %llu max_datagram %zu",
                        static_cast<unsigned long long>(dir_[0].mtu_drops + dir_[1].mtu_drops),
                        static_cast<unsigned long long>(dir_[0].icmp_count + dir_[1].icmp_count),
                        dir_[receiver.side].max_datagram);
        }
    }

private:
    static constexpr auto MaxHold = std::chrono::milliseconds(1);

    static Datagram whole(Packet const& p)
    {
        return { { { { p.buf.data(), p.len } } }, 1, p.len };
    }

    static void publish(Direction& d, Clock::time_point deliver_at, Datagram const& dgram)
    {
        Packet* p = d.inbox.back();
        if (p == nullptr)
        {
            count(d.drops);
            return;
        }
        p->deliver_at = deliver_at;
        p->len = dgram.len;
        gather(p->buf.data(), dgram);
        d.inbox.publish();
    }

    Direction dir_[2]; // indexed by the receiving peer's side
    Bottleneck bottleneck_; // towards the receiver
};

// ---------------------------------------------------------------------------------------------------
// UdpLink

// sendmmsg()/recvmmsg() state, one per peer so each thread has its own
struct MmsgBufs
{
    mmsghdr send_msgs[Batch];
    iovec send_iovs[Batch * Batch]; // the datagrams of up to Batch GSO messages, in up to MaxPieces each
    char send_ctrl[Batch][CMSG_SPACE(sizeof(uint16_t))];
    unsigned char recv_bufs[Batch][65536];
    char recv_ctrl[Batch][CMSG_SPACE(sizeof(int))];
};

size_t add_iovs(iovec* iovs, Packet const& p)
{
    iovs[0] = { const_cast<unsigned char*>(p.buf.data()), p.len };
    return 1;
}

// A socket stays in the namespace it was created in, so switch only around socket().
int socket_in_netns(std::string const& path)
{
    if (path.empty())
        return socket(AF_INET, SOCK_DGRAM, 0);
    int const self = open("/proc/thread-self/ns/net", O_RDONLY | O_CLOEXEC);
    int const ns = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (self < 0 || ns < 0 || setns(ns, CLONE_NEWNET) != 0)
    {
        std::perror(path.c_str());
        std::exit(1);
    }
    int const fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (setns(self, CLONE_NEWNET) != 0)
    {
        std::perror("setns back");
        std::exit(1);
    }
    close(ns);
    close(self);
    return fd;
}

// The host's UDP datagrams dropped for a full socket receive buffer so far (RcvbufErrors in /proc/net/snmp),
// or 0 if it cannot be read.
uint64_t udp_rcvbuf_errors()
{
    std::FILE* const f = std::fopen("/proc/net/snmp", "r");
    if (f == nullptr)
    {
        return 0;
    }
    char names[1024];
    char values[1024];
    uint64_t errors = 0;
    while (std::fgets(names, sizeof(names), f) != nullptr && std::fgets(values, sizeof(values), f) != nullptr)
    {
        if (std::strncmp(names, "Udp:", 4) != 0)
        {
            continue;
        }
        // the header line names the columns of the value line below it
        char* name_save = nullptr;
        char* value_save = nullptr;
        char* name = strtok_r(names, " \n", &name_save);
        char* value = strtok_r(values, " \n", &value_save);
        for (; name != nullptr && value != nullptr;
             name = strtok_r(nullptr, " \n", &name_save), value = strtok_r(nullptr, " \n", &value_save))
        {
            if (std::strcmp(name, "RcvbufErrors") == 0)
            {
                errors = std::strtoull(value, nullptr, 10);
            }
        }
        break;
    }
    std::fclose(f);
    return errors;
}

class UdpLink final : public Link
{
public:
    [[nodiscard]] std::string name() const override
    {
        return opt.gso && opt.gro ? "udp+gso+gro" : opt.gso ? "udp+gso" : opt.gro ? "udp+gro" : opt.mmsg ? "udp+mmsg" : "udp";
    }

    // Datagrams the kernel dropped for a full receive buffer since the link was made. The counter is the
    // host's, so another program's drops count too: run on an otherwise quiet host.
    [[nodiscard]] uint64_t drops() const override
    {
        return udp_rcvbuf_errors() - rcvbuf_errors_at_start_;
    }

    void open(Peer& peer) override
    {
        End& e = end_[peer.side];
        e.fd = socket_in_netns(opt.netns[peer.side]);
        int buf = 8 << 20;
        int const rcvbuf = peer.side == 1 && opt.rcvbuf >= 0 ? opt.rcvbuf : buf;
        if (rcvbuf > 0)
        {
            setsockopt(e.fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
        }
        setsockopt(e.fd, SOL_SOCKET, SO_SNDBUF, &buf, sizeof(buf));
        socklen_t len = sizeof(peer.addr);
        if (bind(e.fd, reinterpret_cast<sockaddr*>(&peer.addr), sizeof(peer.addr)) != 0 ||
            getsockname(e.fd, reinterpret_cast<sockaddr*>(&peer.addr), &len) != 0) // the port, if it was 0
        {
            std::perror("bind");
            std::exit(1);
        }
        int on = 1;
        if (opt.gro && setsockopt(e.fd, IPPROTO_UDP, UDP_GRO, &on, sizeof(on)) != 0)
        {
            std::perror("UDP_GRO");
            std::exit(1);
        }
        if (opt.mmsg)
        {
            e.mm = std::make_unique<MmsgBufs>();
            e.outbox.reserve(MaxQueued);
        }
        if (opt.zerocopy)
        {
            e.refs.reserve(MaxQueued);
            e.copies.reset(new std::array<unsigned char, 2048>[MaxQueued]); // not zeroed: each slot is written before it is sent
        }
    }

    void send(Peer& from, utp_callback_arguments const* a) override
    {
        End& e = end_[from.side];
        Datagram const d = datagram_of(a);
        if (opt.zerocopy)
        {
            if (from.is_kept(a))
            {
                e.refs.push_back(d);
                ++e.n_kept;
                ++e.zc_queued;
            }
            else
            {
                auto& copy = e.copies[e.n_copies++];
                gather(copy.data(), d);
                e.refs.push_back({ { { { copy.data(), d.len } } }, 1, d.len });
                ++e.zc_copied;
            }
            if (e.refs.size() == MaxQueued)
            {
                flush(from);
            }
        }
        else if (opt.mmsg)
        {
            Packet& p = e.outbox.emplace_back();
            p.len = d.len;
            gather(p.buf.data(), d);
            if (e.outbox.size() == MaxQueued)
            {
                flush(from);
            }
        }
        else
        {
            iovec iovs[Datagram::MaxPieces];
            msghdr m = {};
            m.msg_name = const_cast<sockaddr*>(a->address);
            m.msg_namelen = a->address_len;
            m.msg_iov = iovs;
            m.msg_iovlen = add_iovs(iovs, d);
            sendmsg(e.fd, &m, 0);
            ++from.send_calls;
        }
    }

    void receive(Peer& peer) override
    {
        End& e = end_[peer.side];
        if (!opt.mmsg)
        {
            unsigned char buf[65536];
            for (;;)
            {
                ssize_t const n = recvfrom(e.fd, buf, sizeof(buf), MSG_DONTWAIT, nullptr, nullptr);
                ++peer.recv_calls;
                if (n < 0)
                {
                    return;
                }
                peer.process_udp(buf, static_cast<size_t>(n));
            }
        }
        auto& bufs = e.mm->recv_bufs;
        auto& ctrl = e.mm->recv_ctrl;
        mmsghdr msgs[Batch];
        iovec iovs[Batch];
        for (;;)
        {
            for (size_t i = 0; i < Batch; ++i)
            {
                iovs[i] = { bufs[i], sizeof(bufs[i]) };
                msgs[i] = {};
                msgs[i].msg_hdr.msg_iov = &iovs[i];
                msgs[i].msg_hdr.msg_iovlen = 1;
                msgs[i].msg_hdr.msg_control = ctrl[i];
                msgs[i].msg_hdr.msg_controllen = sizeof(ctrl[i]);
            }
            int const n = recvmmsg(e.fd, msgs, Batch, MSG_DONTWAIT, nullptr);
            ++peer.recv_calls;
            if (n <= 0)
            {
                return;
            }
            for (int i = 0; i < n; ++i)
            {
                size_t const len = msgs[i].msg_len;
                size_t const seg = gro_segment(msgs[i].msg_hdr, len);
                for (size_t off = 0; off < len; off += seg)
                {
                    peer.process_udp(bufs[i] + off, std::min(seg, len - off));
                }
            }
            if (static_cast<size_t>(n) < Batch)
            {
                return;
            }
        }
    }

    void flush(Peer& peer) override
    {
        End& e = end_[peer.side];
        if (opt.zerocopy)
        {
            send_batch(peer, e, e.refs);
            e.refs.clear();
            e.n_copies = 0;
            e.n_kept = 0;
        }
        else if (opt.mmsg)
        {
            send_batch(peer, e, e.outbox);
            e.outbox.clear();
        }
    }

    void flush_kept(Peer& peer) override
    {
        if (opt.zerocopy && end_[peer.side].n_kept > 0)
        {
            flush(peer);
        }
    }

    void wait(Peer* only) override
    {
        if (only != nullptr)
        {
            pollfd fd{ end_[only->side].fd, POLLIN, 0 };
            poll(&fd, 1, 5);
            return;
        }
        pollfd fds[2] = { { end_[0].fd, POLLIN, 0 }, { end_[1].fd, POLLIN, 0 } };
        poll(fds, 2, 5);
    }

    void print_stats() const override
    {
        if (opt.zerocopy)
        {
            std::printf(" zc_queued %llu zc_copied %llu",
                        static_cast<unsigned long long>(end_[0].zc_queued + end_[1].zc_queued),
                        static_cast<unsigned long long>(end_[0].zc_copied + end_[1].zc_copied));
        }
    }

private:
    uint64_t const rcvbuf_errors_at_start_ = udp_rcvbuf_errors();
    static constexpr size_t MaxQueued = Batch * 4; // datagrams batched before a flush

    // one peer's socket and send batch; that peer's thread uses it
    struct End
    {
        int fd = -1;
        std::unique_ptr<MmsgBufs> mm; // --mmsg
        std::vector<Packet> outbox; // --mmsg: copies of the datagrams to send
        std::vector<Datagram> refs; // --zerocopy-batch: the datagrams to send, in libutp's buffers or `copies`
        std::unique_ptr<std::array<unsigned char, 2048>[]> copies; // the ones libutp does not keep
        size_t n_copies = 0;
        size_t n_kept = 0; // refs into libutp's buffers: send before libutp may free them
        uint64_t zc_queued = 0;
        uint64_t zc_copied = 0;
    };

    // --gro: the size of the segments a coalesced read holds
    static size_t gro_segment(msghdr& h, size_t len)
    {
        for (cmsghdr* c = CMSG_FIRSTHDR(&h); c != nullptr; c = CMSG_NXTHDR(&h, c))
        {
            if (c->cmsg_level == IPPROTO_UDP && c->cmsg_type == UDP_GRO)
            {
                int size = 0;
                std::memcpy(&size, CMSG_DATA(c), sizeof(size));
                return size > 0 ? static_cast<size_t>(size) : len;
            }
        }
        return len;
    }

    // Send a batch in sendmmsg() calls. With --gso, consecutive datagrams of one size (the last may be
    // shorter) go out as one message that the kernel segments.
    template<typename Out>
    static void send_batch(Peer& peer, End& e, Out const& out)
    {
        size_t next = 0;
        while (next < out.size())
        {
            mmsghdr* const msgs = e.mm->send_msgs;
            iovec* const iovs = e.mm->send_iovs;
            size_t n_msgs = 0;
            size_t n_iovs = 0;
            constexpr size_t MaxIovs = sizeof(e.mm->send_iovs) / sizeof(iovec);
            while (next < out.size() && n_msgs < Batch && n_iovs + Datagram::MaxPieces <= MaxIovs)
            {
                size_t const start = next;
                size_t const first_iov = n_iovs;
                size_t const seg = out[start].len;
                size_t bytes = 0;
                do
                {
                    n_iovs += add_iovs(&iovs[n_iovs], out[next]);
                    bytes += out[next].len;
                    ++next;
                } while (opt.gso && next < out.size() && next - start < Batch &&
                         n_iovs + Datagram::MaxPieces <= MaxIovs &&
                         out[next - 1].len == seg && out[next].len <= seg && bytes + out[next].len <= 65000);
                mmsghdr& m = msgs[n_msgs];
                m = {};
                m.msg_hdr.msg_name = &peer.other->addr;
                m.msg_hdr.msg_namelen = sizeof(sockaddr_in);
                m.msg_hdr.msg_iov = &iovs[first_iov];
                m.msg_hdr.msg_iovlen = n_iovs - first_iov;
                if (next - start > 1)
                {
                    m.msg_hdr.msg_control = e.mm->send_ctrl[n_msgs];
                    m.msg_hdr.msg_controllen = sizeof(e.mm->send_ctrl[n_msgs]);
                    cmsghdr* c = CMSG_FIRSTHDR(&m.msg_hdr);
                    c->cmsg_level = IPPROTO_UDP;
                    c->cmsg_type = UDP_SEGMENT;
                    c->cmsg_len = CMSG_LEN(sizeof(uint16_t));
                    auto const size = static_cast<uint16_t>(seg);
                    std::memcpy(CMSG_DATA(c), &size, sizeof(size));
                }
                ++n_msgs;
            }
            size_t sent = 0;
            while (sent < n_msgs)
            {
                int const r = sendmmsg(e.fd, msgs + sent, n_msgs - sent, 0);
                ++peer.send_calls;
                if (r <= 0)
                {
                    break; // a full socket buffer drops the rest, like a full NIC queue; libutp resends
                }
                sent += r;
            }
        }
    }

    End end_[2]; // indexed by side
};

// ---------------------------------------------------------------------------------------------------
// Run

// the sender's thread
unsigned char payload[64 * 1024];
Clock::time_point end_time; // set by the thread that sets done, read after both have joined

void fill_send_window()
{
#ifdef UTP_HAS_WRITE_REF
    if (opt.write_ref)
    {
        fill_send_window_ref();
        return;
    }
#endif
    while (writable && bytes_sent < opt.bytes_to_send)
    {
        unsigned char* from = payload;
        size_t want = std::min<uint64_t>(opt.write_chunk, opt.bytes_to_send - bytes_sent);
        if (source)
        {
            size_t const at = bytes_sent % opt.source_size;
            from = &source[at];
            want = std::min(want, opt.source_size - at);
        }
        if (opt.verify)
        {
            for (size_t i = 0; i < want; ++i)
            {
                from[i] = pattern(bytes_sent + i);
            }
        }
        ssize_t const n = sender.write(send_sock, from, want);
        bytes_sent += n > 0 ? n : 0;
        if (n < static_cast<ssize_t>(want))
        {
            writable = false;
        }
    }
}

// Feed every datagram that has reached the peer to its context, send the ACKs it deferred, then send
// what that queued.
void drain(Peer& peer)
{
    bool const held = peer.hold_time();
    net->receive(peer);
    peer.issue_deferred_acks();
    if (held)
    {
        peer.clear_time();
    }
    net->flush(peer);
}

// One pass of a peer's loop, after waiting for packets.
void step(Peer& peer)
{
    drain(peer);
    peer.check_timeouts();
    net->flush(peer);
}

// time series, written from the loop that runs the sender
struct Series
{
    FILE* out = stdout;
    Clock::time_point start;
    Clock::time_point next;
    uint64_t sampled = 0;
    double cpu_sampled = 0;
    uint64_t drops_sampled = 0;
    clockid_t thread_clock[2] = {};
    double thread_sampled[2] = {};

    void begin(double cpu_start)
    {
        start = Clock::now();
        next = start + std::chrono::milliseconds(opt.sample_ms);
        cpu_sampled = cpu_start;
        if (opt.sample_ms > 0)
        {
            std::fprintf(out, "t_s,mib_s,cpu_pct,delay_ms,queue_ms,drops,link_mbit%s\n",
                         opt.threaded ? ",snd_cpu_pct,rcv_cpu_pct" : "");
        }
    }

    void maybe_sample()
    {
        if (opt.sample_ms <= 0 || Clock::now() < next)
        {
            return;
        }
        double const interval = opt.sample_ms / 1000.0;
        double const cpu_now = cpu_seconds();
        uint32 delay_us = 0;
        sender.api.get_delays(send_sock, &delay_us, nullptr, nullptr); // "ours": the delay LEDBAT steers by
        auto const now = Clock::now();
        uint64_t const got = bytes_received.load(std::memory_order_relaxed);
        uint64_t const drops = net->drops();
        std::fprintf(out, "%.3f,%.1f,%.0f,%.1f,%.1f,%llu,%g", since(start), (got - sampled) / 1048576.0 / interval,
                     100 * (cpu_now - cpu_sampled) / interval, delay_us / 1000.0, ms(net->queued(now)),
                     static_cast<unsigned long long>(drops - drops_sampled), net->rate(now) * 8e9 / 1e6);
        if (opt.threaded)
        {
            for (int i = 0; i < 2; ++i)
            {
                double const now_i = clock_seconds(thread_clock[i]);
                std::fprintf(out, ",%.0f", 100 * (now_i - thread_sampled[i]) / interval);
                thread_sampled[i] = now_i;
            }
        }
        std::fputc('\n', out);
        sampled = got;
        cpu_sampled = cpu_now;
        drops_sampled = drops;
        next += std::chrono::milliseconds(opt.sample_ms);
    }
};

Series series;

bool finished()
{
    return opt.seconds > 0 ? since(series.start) >= opt.seconds :
                             bytes_received.load(std::memory_order_relaxed) >= opt.bytes_to_send;
}

void set_done()
{
    if (!done.exchange(true))
    {
        end_time = Clock::now();
        net->wake();
    }
}

void pin(int cpu)
{
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    if (int const err = pthread_setaffinity_np(pthread_self(), sizeof(set), &set); err != 0)
    {
        std::fprintf(stderr, "can't pin to CPU %d: %s\n", cpu, std::strerror(err));
    }
}

std::atomic<bool> go{ false };
double thread_cpu[2] = {}; // CPU seconds of each thread's loop, read after join

void run_sender()
{
    pthread_setname_np(pthread_self(), "utp-snd"); // for perf report --comms
    pin(opt.cpus[sender.side]);
    while (!go.load(std::memory_order_acquire))
    {
    }
    double const c0 = clock_seconds(CLOCK_THREAD_CPUTIME_ID);
    for (;;)
    {
        fill_send_window();
        net->flush(sender);
        if (done.load(std::memory_order_relaxed) || finished())
        {
            set_done();
            break;
        }
        net->wait(&sender);
        step(sender);
        series.maybe_sample();
    }
    thread_cpu[sender.side] = clock_seconds(CLOCK_THREAD_CPUTIME_ID) - c0;
}

void run_receiver()
{
    pthread_setname_np(pthread_self(), "utp-rcv");
    pin(opt.cpus[receiver.side]);
    while (!go.load(std::memory_order_acquire))
    {
    }
    double const c0 = clock_seconds(CLOCK_THREAD_CPUTIME_ID);
    while (!done.load(std::memory_order_relaxed))
    {
        net->wait(&receiver);
        step(receiver);
        if (opt.seconds <= 0 && finished())
        {
            set_done();
        }
    }
    thread_cpu[receiver.side] = clock_seconds(CLOCK_THREAD_CPUTIME_ID) - c0;
}

void run_threads()
{
    std::thread s(run_sender);
    std::thread r(run_receiver);
    pthread_getcpuclockid(s.native_handle(), &series.thread_clock[sender.side]);
    pthread_getcpuclockid(r.native_handle(), &series.thread_clock[receiver.side]);
    go.store(true, std::memory_order_release);
    s.join();
    r.join();
}

void run_single()
{
    for (;;)
    {
        fill_send_window();
        net->flush(sender);
        if (finished())
        {
            break;
        }
        net->wait(nullptr);
        step(receiver);
        step(sender);
        series.maybe_sample();
    }
    end_time = Clock::now();
}

// ---------------------------------------------------------------------------------------------------
// Report

void print_result(double cpu_start)
{
    double const wall = std::chrono::duration<double>(end_time - series.start).count();
    double const cpu = cpu_seconds() - cpu_start;
    uint64_t const got = bytes_received.load();
    double const gib = got / 1073741824.0;
    std::printf("utp-bench link %s mib %.0f wall_s %.3f MiB/s %.1f cpu_s %.2f cpu_s/GiB %.3f drops %llu"
                " send_calls %llu recv_calls %llu",
                net->name().c_str(), got / 1048576.0, wall, got / 1048576.0 / wall, cpu, cpu / gib,
                static_cast<unsigned long long>(net->drops()),
                static_cast<unsigned long long>(sender.send_calls + receiver.send_calls),
                static_cast<unsigned long long>(sender.recv_calls + receiver.recv_calls));
    std::printf(" snd_packets %llu rcv_packets %llu", static_cast<unsigned long long>(sender.packets_out),
                static_cast<unsigned long long>(receiver.packets_out));
    if (opt.threaded)
    {
        std::printf(" snd_cpu_s/GiB %.3f rcv_cpu_s/GiB %.3f", thread_cpu[sender.side] / gib,
                    thread_cpu[receiver.side] / gib);
    }
    net->print_stats();
    if (source)
    {
        std::printf(" source_mib %zu write_ref %d", opt.source_size >> 20, opt.write_ref ? 1 : 0);
    }
    if (opt.lib[0] != nullptr || opt.lib[1] != nullptr)
    {
        std::printf(" sender_lib %s receiver_lib %s", opt.lib[0] ? opt.lib[0] : "linked", opt.lib[1] ? opt.lib[1] : "linked");
    }
    if (opt.verify)
    {
        std::printf(" verify_errors %llu", static_cast<unsigned long long>(verify_errors));
    }
    std::printf("\n");
}
} // namespace

int main(int argc, char** argv)
{
    if (!parse(argc, argv))
    {
        return 2;
    }
    if (opt.csv != nullptr && (series.out = std::fopen(opt.csv, "w")) == nullptr)
    {
        std::perror(opt.csv);
        return 2;
    }
    MemoryLink memory;
    UdpLink udp;
    net = opt.udp ? static_cast<Link*>(&udp) : &memory;
    std::memset(payload, 0x5a, sizeof(payload));
    if (opt.source_size > 0)
    {
        source.reset(new unsigned char[opt.source_size]); // not zeroed: the memset below writes it once
        std::memset(source.get(), 0x5a, opt.source_size); // fault the pages in before the run
    }

    run_start = Clock::now();
    // the in-memory link opens no sockets: any two addresses do
    uint16_t const port = opt.udp ? opt.port : 51413;
    open_peer(receiver, sender, port);
    open_peer(sender, receiver, port == 0 ? 0 : static_cast<uint16_t>(port + 1));
    if (opt.hold_time && sender.api.hold_time == nullptr && receiver.api.hold_time == nullptr)
    {
        std::fprintf(stderr, "--hold-time needs a libutp with utp_context_hold_time()\n");
        return 2;
    }
    send_sock = sender.api.create_socket(sender.ctx);
#ifdef UTP_HAS_WRITE_REF
    if (opt.write_ref && !start_write_ref())
    {
        return 2;
    }
#endif
    // libutp's first clock read (it sets the process-wide have_posix_clocks) happens here, before any thread
    sender.connect(send_sock, receiver.addr);

    double const cpu_start = cpu_seconds();
    series.begin(cpu_start);
    if (opt.threaded)
    {
        run_threads();
    }
    else
    {
        run_single();
    }
    print_result(cpu_start);
    if (series.out != stdout)
    {
        std::fclose(series.out);
    }
    return 0;
}
