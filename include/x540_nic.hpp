#pragma once
// ============================================================================
// tt-neuro-netsec — Intel X540-T2 (ixgbe 10GbE) Hardware Integration Engine
//   - Zero-subprocess sysfs + SIOCETHTOOL discovery & PCIe fabric locality map
//   - True Zero-Copy Linux AF_PACKET TPACKET_V3 mmap ring buffer
//   - Multi-Queue PACKET_FANOUT_HASH matching Intel X540 16-queue RSS
//   - Hardware VLAN offload (TP_STATUS_VLAN_VALID) tag reconstruction
//   - Safe L2 unicast port-to-port wire injector for closed-loop validation
// ============================================================================
#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#ifdef __linux__
#include <arpa/inet.h>
#include <errno.h>
#include <linux/ethtool.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/net_tstamp.h>
#include <linux/sockios.h>
#include <net/if.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace netsec {

struct X540NicInfo {
    std::string ifname;
    std::string driver;
    std::string fw_version;
    std::string pci_bdf;
    std::string mac_addr;
    std::string ipv4_addr;
    std::string operstate;
    std::string duplex;
    std::string link_speed_pcie;
    std::string max_speed_pcie;
    uint32_t    mtu            = 0;
    uint32_t    pcie_width     = 0;
    uint32_t    pcie_max_width = 0;
    int32_t     link_mbps      = -1;
    int32_t     numa_node      = -1;
    uint32_t    rx_ring_cur    = 0;
    uint32_t    rx_ring_max    = 0;
    uint32_t    tx_ring_cur    = 0;
    uint32_t    tx_ring_max    = 0;
    uint32_t    rss_queues_cur = 0;
    uint32_t    rss_queues_max = 0;
    bool        is_x540        = false;
    bool        link_up        = false;
    bool        vlan_rx_offload = false;
    bool        hw_timestamping = false;
    bool        rss_symmetric   = false;
    std::string rss_key_prefix;

    // Live hardware / sysfs counters
    uint64_t    rx_packets       = 0;
    uint64_t    tx_packets       = 0;
    uint64_t    rx_bytes         = 0;
    uint64_t    tx_bytes         = 0;
    uint64_t    rx_errors        = 0;
    uint64_t    rx_dropped       = 0;
    uint64_t    rx_missed_errors = 0;
    uint64_t    rx_crc_errors    = 0;
    uint64_t    fdir_match       = 0;
    uint64_t    fdir_miss        = 0;
    uint64_t    fdir_overflow    = 0;
    uint64_t    aer_total        = 0;
    std::array<uint64_t, 16> rx_queue_pkts{};

    // PCIe locality relative to Tenstorrent Grayskull cards
    std::string tt_locality_summary;
    bool        shares_switch_with_tt0 = false;
    bool        shares_switch_with_tt1 = false;
    std::string pcie_advisory;
};

class X540NicInventory {
    static std::string read_trim(const std::string& p) {
        std::ifstream f(p);
        if (!f) return "";
        std::string s;
        std::getline(f, s);
        while (!s.empty() && (s.back() == '\n' || s.back() == '\r' || s.back() == ' ')) s.pop_back();
        return s;
    }

    static uint64_t read_u64(const std::string& p) {
        std::string s = read_trim(p);
        if (s.empty()) return 0;
        try { return std::stoull(s, nullptr, 0); } catch (...) { return 0; }
    }

    static uint64_t read_aer_file(const std::string& p) {
        std::ifstream f(p);
        if (!f) return 0;
        std::string line;
        while (std::getline(f, line)) {
            if (line.find("TOTAL_ERR_") != std::string::npos) {
                std::istringstream iss(line);
                std::string k;
                uint64_t v = 0;
                if (iss >> k >> v) return v;
            }
        }
        return 0;
    }

    static std::vector<std::string> split_pci_path(const std::string& bdf) {
        std::vector<std::string> out;
        if (bdf.empty()) return out;
        std::error_code ec;
        auto canon = std::filesystem::canonical("/sys/bus/pci/devices/" + bdf, ec);
        if (ec) return out;
        for (const auto& part : canon) {
            std::string s = part.string();
            if (s.size() >= 12 && s[4] == ':' && s[7] == ':' && s[10] == '.') {
                out.push_back(s);
            }
        }
        return out;
    }

    // Returns deepest shared bridge BDF (empty if only root bus 0000:00 is shared)
    static std::string deepest_shared_bridge(const std::string& bdf_a, const std::string& bdf_b) {
        auto pa = split_pci_path(bdf_a);
        auto pb = split_pci_path(bdf_b);
        size_t n = std::min(pa.size(), pb.size());
        std::string shared;
        for (size_t i = 0; i < n; ++i) {
            if (pa[i] == pb[i]) shared = pa[i];
            else break;
        }
        return shared;
    }

    static void query_ethtool(X540NicInfo& info) {
#ifdef __linux__
        int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
        if (fd < 0) return;

        // IPv4 address
        struct ifreq ifr{};
        std::strncpy(ifr.ifr_name, info.ifname.c_str(), IFNAMSIZ - 1);
        if (::ioctl(fd, SIOCGIFADDR, &ifr) == 0) {
            auto* sin = reinterpret_cast<struct sockaddr_in*>(&ifr.ifr_addr);
            char ipbuf[INET_ADDRSTRLEN]{};
            if (::inet_ntop(AF_INET, &sin->sin_addr, ipbuf, sizeof(ipbuf))) {
                info.ipv4_addr = ipbuf;
            }
        }

        // Driver & firmware info
        struct ethtool_drvinfo drv{};
        drv.cmd = ETHTOOL_GDRVINFO;
        ifr.ifr_data = reinterpret_cast<char*>(&drv);
        if (::ioctl(fd, SIOCETHTOOL, &ifr) == 0) {
            info.driver = drv.driver;
            info.fw_version = drv.fw_version;
        }

        // Ring sizes
        struct ethtool_ringparam rp{};
        rp.cmd = ETHTOOL_GRINGPARAM;
        ifr.ifr_data = reinterpret_cast<char*>(&rp);
        if (::ioctl(fd, SIOCETHTOOL, &ifr) == 0) {
            info.rx_ring_cur = rp.rx_pending;
            info.rx_ring_max = rp.rx_max_pending;
            info.tx_ring_cur = rp.tx_pending;
            info.tx_ring_max = rp.tx_max_pending;
        }

        // RSS Combined Channels
        struct ethtool_channels ch{};
        ch.cmd = ETHTOOL_GCHANNELS;
        ifr.ifr_data = reinterpret_cast<char*>(&ch);
        if (::ioctl(fd, SIOCETHTOOL, &ifr) == 0) {
            info.rss_queues_cur = ch.combined_count > 0 ? ch.combined_count : ch.rx_count;
            info.rss_queues_max = ch.max_combined > 0 ? ch.max_combined : ch.max_rx;
        }

        // Hardware timestamping capability
        struct ethtool_ts_info ts{};
        ts.cmd = ETHTOOL_GET_TS_INFO;
        ifr.ifr_data = reinterpret_cast<char*>(&ts);
        if (::ioctl(fd, SIOCETHTOOL, &ifr) == 0) {
            info.hw_timestamping = (ts.so_timestamping & SOF_TIMESTAMPING_RX_HARDWARE) != 0;
        }

        // Toeplitz RSS Hash Key Symmetry Audit (ETHTOOL_GRSSH)
        {
            struct ethtool_rxfh rxfh_sz{};
            rxfh_sz.cmd = ETHTOOL_GRSSH;
            ifr.ifr_data = reinterpret_cast<char*>(&rxfh_sz);
            if (::ioctl(fd, SIOCETHTOOL, &ifr) == 0 && rxfh_sz.key_size >= 16 && rxfh_sz.key_size <= 256) {
                size_t total_sz = sizeof(struct ethtool_rxfh) +
                                  rxfh_sz.indir_size * sizeof(uint32_t) +
                                  rxfh_sz.key_size;
                std::vector<uint8_t> rbuf(total_sz, 0);
                auto* r = reinterpret_cast<struct ethtool_rxfh*>(rbuf.data());
                r->cmd        = ETHTOOL_GRSSH;
                r->indir_size = rxfh_sz.indir_size;
                r->key_size   = rxfh_sz.key_size;
                ifr.ifr_data  = reinterpret_cast<char*>(r);
                if (::ioctl(fd, SIOCETHTOOL, &ifr) == 0 && r->key_size >= 16) {
                    const uint8_t* key = reinterpret_cast<const uint8_t*>(r->rss_config) +
                                         r->indir_size * sizeof(uint32_t);
                    char kb[32]{};
                    std::snprintf(kb, sizeof(kb), "%02x:%02x:%02x:%02x...", key[0], key[1], key[2], key[3]);
                    info.rss_key_prefix = kb;
                    // Toeplitz IPv4/IPv6 4-tuple symmetry requires key[i] == key[i+4] for first 12 bytes
                    bool sym = true;
                    for (uint32_t i = 0; i + 4 < std::min<uint32_t>(r->key_size, 16); ++i) {
                        if (key[i] != key[i + 4]) { sym = false; break; }
                    }
                    info.rss_symmetric = sym;
                }
            }
        }

        // Hardware NIC statistics (rx_missed_errors, rx_crc_errors, fdir_*, rx_queue_N_packets)
        if (drv.n_stats > 0 && drv.n_stats <= 4096) {
            size_t n = drv.n_stats;
            std::vector<uint8_t> str_buf(sizeof(ethtool_gstrings) + n * ETH_GSTRING_LEN, 0);
            auto* gs = reinterpret_cast<ethtool_gstrings*>(str_buf.data());
            gs->cmd = ETHTOOL_GSTRINGS;
            gs->string_set = ETH_SS_STATS;
            gs->len = static_cast<uint32_t>(n);
            ifr.ifr_data = reinterpret_cast<char*>(gs);

            std::vector<uint8_t> val_buf(sizeof(ethtool_stats) + n * sizeof(uint64_t), 0);
            auto* es = reinterpret_cast<ethtool_stats*>(val_buf.data());
            es->cmd = ETHTOOL_GSTATS;
            es->n_stats = static_cast<uint32_t>(n);

            if (::ioctl(fd, SIOCETHTOOL, &ifr) == 0) {
                ifr.ifr_data = reinterpret_cast<char*>(es);
                if (::ioctl(fd, SIOCETHTOOL, &ifr) == 0) {
                    const char* names = reinterpret_cast<const char*>(gs->data);
                    for (size_t i = 0; i < n; ++i) {
                        std::string nm(names + i * ETH_GSTRING_LEN,
                                       strnlen(names + i * ETH_GSTRING_LEN, ETH_GSTRING_LEN));
                        uint64_t v = es->data[i];
                        if (nm == "rx_missed_errors") info.rx_missed_errors = v;
                        else if (nm == "rx_crc_errors") info.rx_crc_errors = v;
                        else if (nm == "fdir_match") info.fdir_match = v;
                        else if (nm == "fdir_miss") info.fdir_miss = v;
                        else if (nm == "fdir_overflow") info.fdir_overflow = v;
                        else if (nm.rfind("rx_queue_", 0) == 0 && nm.size() > 17 &&
                                 nm.substr(nm.size() - 8) == "_packets") {
                            int q = std::atoi(nm.c_str() + 9);
                            if (q >= 0 && q < 16) info.rx_queue_pkts[static_cast<size_t>(q)] = v;
                        }
                    }
                }
            }
        }
        ::close(fd);
#else
        (void)info;
#endif
    }

public:
    static std::vector<std::string> discover_tt_bdfs() {
        std::vector<std::string> bdfs;
        std::error_code ec;
        for (int id = 0; id < 8; ++id) {
            std::string link = "/sys/class/tenstorrent/tenstorrent!" + std::to_string(id) + "/device";
            auto p = std::filesystem::read_symlink(link, ec);
            if (!ec) bdfs.push_back(p.filename().string());
        }
        return bdfs;
    }

    static std::vector<X540NicInfo> discover(bool x540_only = true) {
        std::vector<X540NicInfo> out;
        auto tt_bdfs = discover_tt_bdfs();
        std::error_code ec;
        if (!std::filesystem::exists("/sys/class/net", ec)) return out;

        std::vector<std::string> names;
        for (const auto& entry : std::filesystem::directory_iterator("/sys/class/net", ec)) {
            names.push_back(entry.path().filename().string());
        }
        std::sort(names.begin(), names.end());

        for (const auto& ifn : names) {
            std::string dev_dir = "/sys/class/net/" + ifn + "/device";
            if (!std::filesystem::exists(dev_dir, ec)) continue;

            std::string vendor = read_trim(dev_dir + "/vendor");
            std::string devid  = read_trim(dev_dir + "/device");
            bool is_x540 = (vendor == "0x8086" && (devid == "0x1528" || devid == "0x1515" || devid == "0x1563"));
            if (x540_only && !is_x540) continue;

            X540NicInfo info;
            info.ifname  = ifn;
            info.is_x540 = is_x540;
            auto canon_dev = std::filesystem::canonical(dev_dir, ec);
            if (!ec) info.pci_bdf = canon_dev.filename().string();

            info.mac_addr  = read_trim("/sys/class/net/" + ifn + "/address");
            info.operstate = read_trim("/sys/class/net/" + ifn + "/operstate");
            info.duplex    = read_trim("/sys/class/net/" + ifn + "/duplex");
            info.mtu       = static_cast<uint32_t>(read_u64("/sys/class/net/" + ifn + "/mtu"));
            info.link_up   = (info.operstate == "up");
            std::string sp = read_trim("/sys/class/net/" + ifn + "/speed");
            if (!sp.empty()) {
                try { info.link_mbps = std::stoi(sp); } catch (...) {}
            }
            std::string nn = read_trim(dev_dir + "/numa_node");
            if (!nn.empty()) {
                try { info.numa_node = std::stoi(nn); } catch (...) {}
            }

            info.link_speed_pcie = read_trim(dev_dir + "/current_link_speed");
            info.max_speed_pcie  = read_trim(dev_dir + "/max_link_speed");
            info.pcie_width      = static_cast<uint32_t>(read_u64(dev_dir + "/current_link_width"));
            info.pcie_max_width  = static_cast<uint32_t>(read_u64(dev_dir + "/max_link_width"));
            info.aer_total       = read_aer_file(dev_dir + "/aer_dev_correctable") +
                                   read_aer_file(dev_dir + "/aer_dev_nonfatal");

            std::string st = "/sys/class/net/" + ifn + "/statistics/";
            info.rx_packets = read_u64(st + "rx_packets");
            info.tx_packets = read_u64(st + "tx_packets");
            info.rx_bytes   = read_u64(st + "rx_bytes");
            info.tx_bytes   = read_u64(st + "tx_bytes");
            info.rx_errors  = read_u64(st + "rx_errors");
            info.rx_dropped = read_u64(st + "rx_dropped");

            query_ethtool(info);

            // Compute PCIe switch locality vs Tenstorrent Grayskull cards
            std::ostringstream loc;
            for (size_t i = 0; i < tt_bdfs.size(); ++i) {
                std::string br = deepest_shared_bridge(info.pci_bdf, tt_bdfs[i]);
                if (!br.empty()) {
                    if (i == 0) info.shares_switch_with_tt0 = true;
                    if (i == 1) info.shares_switch_with_tt1 = true;
                    if (!loc.str().empty()) loc << "; ";
                    loc << "SHARED PCIe switch [" << br << "] with TT dev" << i << " (" << tt_bdfs[i] << ")";
                }
            }
            if (loc.str().empty()) {
                info.tt_locality_summary = tt_bdfs.empty()
                    ? "No Tenstorrent cards detected"
                    : "Root-Complex separated from Tenstorrent cards";
            } else {
                info.tt_locality_summary = loc.str();
            }

            if (info.is_x540 && info.pcie_width > 0 && info.pcie_width < info.pcie_max_width) {
                std::ostringstream adv;
                adv << "PCIe slot trained at " << info.link_speed_pcie << " x" << info.pcie_width
                    << " (card supports x" << info.pcie_max_width << "); ~"
                    << (info.pcie_width * 4) << " Gbps bidirectional ceiling";
                info.pcie_advisory = adv.str();
            } else {
                info.pcie_advisory = "Full PCIe link width negotiated";
            }

            out.push_back(std::move(info));
        }
        return out;
    }

    static bool read_one(const std::string& ifname, X540NicInfo& out) {
        auto all = discover(false);
        for (auto& n : all) {
            if (n.ifname == ifname) {
                out = std::move(n);
                return true;
            }
        }
        return false;
    }

    static bool parse_mac(const std::string& s, std::array<uint8_t, 6>& mac) {
        unsigned b[6]{};
        if (std::sscanf(s.c_str(), "%x:%x:%x:%x:%x:%x", &b[0], &b[1], &b[2], &b[3], &b[4], &b[5]) != 6) {
            return false;
        }
        for (int i = 0; i < 6; ++i) mac[static_cast<size_t>(i)] = static_cast<uint8_t>(b[i]);
        return true;
    }
};

// ============================================================================
// Zero-Copy Linux AF_PACKET TPACKET_V3 + PACKET_FANOUT_HASH Multi-Queue Engine
// ============================================================================
struct TPacketV3Config {
    std::string iface           = "enp12s0f0";
    uint32_t    num_workers     = 1;        // 1..16 (uses PACKET_FANOUT_HASH when >1)
    uint32_t    block_size      = 65536;    // 64 KiB per TPACKET_V3 block
    uint32_t    block_nr        = 64;       // 64 blocks = 4 MiB mmap ring per worker
    uint32_t    frame_size      = 2048;     // min frame slot
    uint32_t    retire_tov_ms   = 15;       // low-latency block retire timeout
    bool        promiscuous     = false;    // PACKET_MR_PROMISC (auto-cleaned on close)
    bool        rx_only         = true;     // ignore PACKET_OUTGOING duplicates
    uint16_t    fanout_group_id = 0x5401;   // unique per-process fanout group
    // Optional L2 MAC filter (used in isolated port-to-port wire tests)
    bool                   filter_mac = false;
    std::array<uint8_t, 6> filter_src_mac{};
    std::array<uint8_t, 6> filter_dst_mac{};
};

struct TPacketV3Stats {
    uint64_t packets_captured   = 0;
    uint64_t bytes_captured     = 0;
    uint64_t vlan_reconstructed = 0;
    uint64_t hw_timestamps      = 0;
    uint64_t sw_timestamps      = 0;
    uint64_t kernel_packets     = 0;
    uint64_t kernel_drops       = 0;
    uint64_t blocks_processed   = 0;
    double   elapsed_sec        = 0.0;
    bool     permission_error   = false;
    std::string error_msg;
    std::vector<uint64_t> per_worker_packets;
};

class TPacketV3Capture {
public:
    using PacketCallback = std::function<void(uint32_t worker_id, double ts_sec,
                                              const uint8_t* frame, uint32_t cap_len,
                                              uint32_t wire_len)>;

    static TPacketV3Stats capture(
        const TPacketV3Config& cfg,
        double duration_sec,
        uint64_t max_packets,
        const std::atomic<bool>& stop_flag,
        const PacketCallback& cb)
    {
        TPacketV3Stats total;
#ifndef __linux__
        total.error_msg = "TPACKET_V3 capture requires Linux";
        return total;
#else
        uint32_t n_workers = std::clamp(cfg.num_workers, 1u, 16u);
        unsigned int ifindex = ::if_nametoindex(cfg.iface.c_str());
        if (ifindex == 0) {
            total.error_msg = "Unknown network interface: " + cfg.iface;
            return total;
        }

        struct WorkerCtx {
            int      fd = -1;
            uint8_t* ring = nullptr;
            size_t   ring_bytes = 0;
            uint64_t pkts = 0;
            uint64_t bytes = 0;
            uint64_t vlan_re = 0;
            uint64_t hw_ts = 0;
            uint64_t sw_ts = 0;
            uint64_t k_pkts = 0;
            uint64_t k_drops = 0;
            uint64_t blocks = 0;
            bool     perm_err = false;
            std::string err;
        };

        std::vector<WorkerCtx> workers(n_workers);
        uint16_t fanout_id = static_cast<uint16_t>((::getpid() & 0xFFFF) ^ cfg.fanout_group_id);
        if (fanout_id == 0) fanout_id = 0x5401;

        auto cleanup_all = [&]() {
            for (auto& w : workers) {
                if (w.ring && w.ring != MAP_FAILED) {
                    ::munmap(w.ring, w.ring_bytes);
                    w.ring = nullptr;
                }
                if (w.fd >= 0) {
                    ::close(w.fd);
                    w.fd = -1;
                }
            }
        };

        // Open, configure TPACKET_V3 ring, bind, and join PACKET_FANOUT_HASH for every worker
        for (uint32_t i = 0; i < n_workers; ++i) {
            auto& w = workers[i];
            w.fd = ::socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
            if (w.fd < 0) {
                total.permission_error = (errno == EPERM || errno == EACCES);
                total.error_msg = std::string("socket(AF_PACKET) failed: ") + std::strerror(errno) +
                                  " (requires CAP_NET_RAW or sudo)";
                cleanup_all();
                return total;
            }

            int ver = TPACKET_V3;
            if (::setsockopt(w.fd, SOL_PACKET, PACKET_VERSION, &ver, sizeof(ver)) < 0) {
                total.error_msg = std::string("setsockopt(TPACKET_V3) failed: ") + std::strerror(errno);
                cleanup_all();
                return total;
            }

            // Enable hardware+software timestamps (best-effort; some virtual NICs omit HW TS)
            int ts_flags = SOF_TIMESTAMPING_RX_HARDWARE | SOF_TIMESTAMPING_RAW_HARDWARE |
                           SOF_TIMESTAMPING_RX_SOFTWARE | SOF_TIMESTAMPING_SOFTWARE;
            (void)::setsockopt(w.fd, SOL_PACKET, PACKET_TIMESTAMP, &ts_flags, sizeof(ts_flags));

            struct tpacket_req3 req{};
            req.tp_block_size       = cfg.block_size;
            req.tp_block_nr         = cfg.block_nr;
            req.tp_frame_size       = cfg.frame_size;
            req.tp_frame_nr         = (cfg.block_size / cfg.frame_size) * cfg.block_nr;
            req.tp_retire_blk_tov   = cfg.retire_tov_ms;
            req.tp_feature_req_word = TP_FT_REQ_FILL_RXHASH;

            if (::setsockopt(w.fd, SOL_PACKET, PACKET_RX_RING, &req, sizeof(req)) < 0) {
                total.error_msg = std::string("setsockopt(PACKET_RX_RING) failed: ") + std::strerror(errno);
                cleanup_all();
                return total;
            }

            w.ring_bytes = static_cast<size_t>(req.tp_block_size) * req.tp_block_nr;
            void* mapped = ::mmap(nullptr, w.ring_bytes, PROT_READ | PROT_WRITE,
                                  MAP_SHARED | MAP_LOCKED, w.fd, 0);
            if (mapped == MAP_FAILED) {
                // Fallback without MAP_LOCKED if RLIMIT_MEMLOCK is low
                mapped = ::mmap(nullptr, w.ring_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, w.fd, 0);
            }
            if (mapped == MAP_FAILED) {
                total.error_msg = std::string("mmap(TPACKET_V3) failed: ") + std::strerror(errno);
                cleanup_all();
                return total;
            }
            w.ring = static_cast<uint8_t*>(mapped);

            struct sockaddr_ll sll{};
            sll.sll_family   = AF_PACKET;
            sll.sll_protocol = htons(ETH_P_ALL);
            sll.sll_ifindex  = static_cast<int>(ifindex);
            if (::bind(w.fd, reinterpret_cast<struct sockaddr*>(&sll), sizeof(sll)) < 0) {
                total.error_msg = std::string("bind(") + cfg.iface + ") failed: " + std::strerror(errno);
                cleanup_all();
                return total;
            }

            if (cfg.promiscuous) {
                struct packet_mreq mreq{};
                mreq.mr_ifindex = static_cast<int>(ifindex);
                mreq.mr_type    = PACKET_MR_PROMISC;
                (void)::setsockopt(w.fd, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &mreq, sizeof(mreq));
            }

            if (n_workers > 1) {
                int fanout_arg = (static_cast<int>(fanout_id) & 0xFFFF) |
                                 ((PACKET_FANOUT_HASH | PACKET_FANOUT_FLAG_DEFRAG) << 16);
                if (::setsockopt(w.fd, SOL_PACKET, PACKET_FANOUT, &fanout_arg, sizeof(fanout_arg)) < 0) {
                    total.error_msg = std::string("setsockopt(PACKET_FANOUT_HASH) failed: ") + std::strerror(errno);
                    cleanup_all();
                    return total;
                }
            }
        }

        std::atomic<uint64_t> global_pkts{0};
        std::atomic<bool> local_stop{false};
        auto t0 = std::chrono::steady_clock::now();

        auto worker_fn = [&](uint32_t wid) {
            auto& w = workers[wid];
            uint32_t blk_idx = 0;
            std::vector<uint8_t> vlan_buf;
            vlan_buf.reserve(4096);

            struct pollfd pfd{};
            pfd.fd     = w.fd;
            pfd.events = POLLIN;

            while (!stop_flag.load(std::memory_order_relaxed) &&
                   !local_stop.load(std::memory_order_relaxed)) {
                double elapsed = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
                if (duration_sec > 0.0 && elapsed >= duration_sec) break;
                if (max_packets > 0 && global_pkts.load(std::memory_order_relaxed) >= max_packets) break;

                auto* bd = reinterpret_cast<struct tpacket_block_desc*>(
                    w.ring + static_cast<size_t>(blk_idx) * cfg.block_size);

                if ((bd->hdr.bh1.block_status & TP_STATUS_USER) == 0) {
                    ::poll(&pfd, 1, 10);
                    continue;
                }

                uint32_t num_pkts = bd->hdr.bh1.num_pkts;
                uint32_t off = bd->hdr.bh1.offset_to_first_pkt;
                ++w.blocks;

                for (uint32_t p = 0; p < num_pkts; ++p) {
                    if (off + sizeof(struct tpacket3_hdr) > cfg.block_size) break;
                    auto* hdr = reinterpret_cast<struct tpacket3_hdr*>(
                        reinterpret_cast<uint8_t*>(bd) + off);

                    uint32_t mac_off = hdr->tp_mac;
                    uint32_t snaplen = hdr->tp_snaplen;
                    uint32_t wirelen = hdr->tp_len;

                    bool accept = (snaplen >= 14 && off + mac_off + snaplen <= cfg.block_size);
                    if (accept && cfg.rx_only) {
                        // sockaddr_ll sits right after tpacket3_hdr (aligned)
                        auto* sll = reinterpret_cast<struct sockaddr_ll*>(
                            reinterpret_cast<uint8_t*>(hdr) + TPACKET_ALIGN(sizeof(struct tpacket3_hdr)));
                        if (sll->sll_pkttype == PACKET_OUTGOING) accept = false;
                    }

                    const uint8_t* raw = reinterpret_cast<const uint8_t*>(hdr) + mac_off;
                    if (accept && cfg.filter_mac) {
                        if (std::memcmp(raw, cfg.filter_dst_mac.data(), 6) != 0 ||
                            std::memcmp(raw + 6, cfg.filter_src_mac.data(), 6) != 0) {
                            accept = false;
                        }
                    }

                    if (accept) {
                        double ts = static_cast<double>(hdr->tp_sec) +
                                    static_cast<double>(hdr->tp_nsec) * 1e-9;
                        if (hdr->tp_status & TP_STATUS_TS_RAW_HARDWARE) ++w.hw_ts;
                        else ++w.sw_ts;

                        const uint8_t* out_ptr = raw;
                        uint32_t out_len = snaplen;
                        // Reconstruct hardware-stripped 802.1Q VLAN tag from ixgbe offload!
                        if ((hdr->tp_status & TP_STATUS_VLAN_VALID) != 0 && snaplen >= 14 && snaplen < 65500) {
                            uint16_t tpid = (hdr->tp_status & TP_STATUS_VLAN_TPID_VALID)
                                                ? hdr->hv1.tp_vlan_tpid
                                                : 0x8100u;
                            uint16_t tci = static_cast<uint16_t>(hdr->hv1.tp_vlan_tci & 0xFFFFu);
                            vlan_buf.resize(snaplen + 4);
                            std::memcpy(vlan_buf.data(), raw, 12);
                            vlan_buf[12] = static_cast<uint8_t>((tpid >> 8) & 0xFF);
                            vlan_buf[13] = static_cast<uint8_t>(tpid & 0xFF);
                            vlan_buf[14] = static_cast<uint8_t>((tci >> 8) & 0xFF);
                            vlan_buf[15] = static_cast<uint8_t>(tci & 0xFF);
                            std::memcpy(vlan_buf.data() + 16, raw + 12, snaplen - 12);
                            out_ptr = vlan_buf.data();
                            out_len = snaplen + 4;
                            ++w.vlan_re;
                        }

                        ++w.pkts;
                        w.bytes += out_len;
                        uint64_t g = global_pkts.fetch_add(1, std::memory_order_relaxed) + 1;
                        if (cb) cb(wid, ts, out_ptr, out_len, std::max(wirelen, out_len));
                        if (max_packets > 0 && g >= max_packets) {
                            local_stop.store(true, std::memory_order_relaxed);
                            break;
                        }
                    }

                    if (hdr->tp_next_offset == 0) break;
                    off += hdr->tp_next_offset;
                }

                // Release block back to kernel
                bd->hdr.bh1.block_status = TP_STATUS_KERNEL;
                blk_idx = (blk_idx + 1) % cfg.block_nr;
            }

            // Collect exact kernel drop counters before closing socket
            struct tpacket_stats_v3 kst{};
            socklen_t klen = sizeof(kst);
            if (::getsockopt(w.fd, SOL_PACKET, PACKET_STATISTICS, &kst, &klen) == 0) {
                w.k_pkts  = kst.tp_packets;
                w.k_drops = kst.tp_drops;
            }
        };

        std::vector<std::thread> threads;
        threads.reserve(n_workers);
        for (uint32_t i = 0; i < n_workers; ++i) {
            threads.emplace_back(worker_fn, i);
        }
        for (auto& th : threads) th.join();

        total.elapsed_sec = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
        total.per_worker_packets.resize(n_workers, 0);
        for (uint32_t i = 0; i < n_workers; ++i) {
            total.packets_captured   += workers[i].pkts;
            total.bytes_captured     += workers[i].bytes;
            total.vlan_reconstructed += workers[i].vlan_re;
            total.hw_timestamps      += workers[i].hw_ts;
            total.sw_timestamps      += workers[i].sw_ts;
            total.kernel_packets     += workers[i].k_pkts;
            total.kernel_drops       += workers[i].k_drops;
            total.blocks_processed   += workers[i].blocks;
            total.per_worker_packets[i] = workers[i].pkts;
        }
        cleanup_all();
        return total;
#endif
    }
};

// ============================================================================
// Safe Unicast Port-to-Port L2 Wire Injector (enp12s0f0 -> enp12s0f1)
// ============================================================================
class X540WireInjector {
    int fd_ = -1;
    std::array<uint8_t, 6> src_mac_{};
    std::array<uint8_t, 6> dst_mac_{};

public:
    X540WireInjector() = default;
    ~X540WireInjector() { close(); }

    bool open(const std::string& tx_iface,
              const std::array<uint8_t, 6>& src_mac,
              const std::array<uint8_t, 6>& dst_mac,
              std::string& err) {
#ifndef __linux__
        err = "Raw L2 wire injection requires Linux";
        return false;
#else
        src_mac_ = src_mac;
        dst_mac_ = dst_mac;
        fd_ = ::socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
        if (fd_ < 0) {
            err = std::string("TX socket(AF_PACKET) failed: ") + std::strerror(errno);
            return false;
        }
        unsigned int ifindex = ::if_nametoindex(tx_iface.c_str());
        if (ifindex == 0) {
            err = "Unknown TX interface: " + tx_iface;
            close();
            return false;
        }
        struct sockaddr_ll sll{};
        sll.sll_family   = AF_PACKET;
        sll.sll_protocol = htons(ETH_P_ALL);
        sll.sll_ifindex  = static_cast<int>(ifindex);
        if (::bind(fd_, reinterpret_cast<struct sockaddr*>(&sll), sizeof(sll)) < 0) {
            err = std::string("TX bind(") + tx_iface + ") failed: " + std::strerror(errno);
            close();
            return false;
        }
        int sndbuf = 8 * 1024 * 1024;
        (void)::setsockopt(fd_, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));
        return true;
#endif
    }

    // Rewrites L2 dst/src MAC strictly to our peer X540 port & transmits on copper wire
    bool send_unicast_frame(const uint8_t* frame, size_t len) {
#ifdef __linux__
        if (fd_ < 0 || !frame || len < 14 || len > 1518) return false;
        uint8_t buf[1522];
        size_t wire_len = std::max<size_t>(len, 60); // 60B min Ethernet frame (excl. FCS)
        std::memcpy(buf, frame, len);
        if (wire_len > len) std::memset(buf + len, 0, wire_len - len);
        std::memcpy(buf, dst_mac_.data(), 6);
        std::memcpy(buf + 6, src_mac_.data(), 6);
        ssize_t n = ::send(fd_, buf, wire_len, 0);
        return n == static_cast<ssize_t>(wire_len);
#else
        (void)frame; (void)len; return false;
#endif
    }

    void close() {
#ifdef __linux__
        if (fd_ >= 0) { ::close(fd_); fd_ = -1; }
#endif
    }
};

} // namespace netsec
