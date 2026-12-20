#pragma once
// ============================================================================
// tt-neuro-netsec — DoS-Resistant Bounded LRU Flow Table & 64-D Temporal Engine
// Extracts 64 tile-aligned features + 8-step temporal spike/reservoir frames
// ============================================================================
#include "netsec_types.hpp"
#include "packet_dpi.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <list>
#include <random>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace netsec {

struct FlowKeyHash {
    uint64_t seed = 0x9E3779B97F4A7C15ULL;

    static inline uint64_t mix64(uint64_t x) {
        x ^= x >> 30;
        x *= 0xBF58476D1CE4E5B9ULL;
        x ^= x >> 27;
        x *= 0x94D049BB133111EBULL;
        x ^= x >> 31;
        return x;
    }

    size_t operator()(const FlowKey& k) const noexcept {
        uint64_t h = seed ^ (static_cast<uint64_t>(k.ip_version) << 56) ^
                     (static_cast<uint64_t>(k.proto) << 48) ^
                     (static_cast<uint64_t>(k.src_port) << 16) ^
                     static_cast<uint64_t>(k.dst_port);
        uint64_t s0, s1, d0, d1;
        std::memcpy(&s0, k.src_ip.data(), 8);
        std::memcpy(&s1, k.src_ip.data() + 8, 8);
        std::memcpy(&d0, k.dst_ip.data(), 8);
        std::memcpy(&d1, k.dst_ip.data() + 8, 8);
        h = mix64(h ^ s0);
        h = mix64(h ^ s1);
        h = mix64(h ^ d0);
        h = mix64(h ^ d1);
        return static_cast<size_t>(h);
    }
};

struct IpKey {
    uint8_t ver = 4;
    std::array<uint8_t, 16> ip{};
    bool operator==(const IpKey& o) const { return ver == o.ver && ip == o.ip; }
};

struct IpKeyHash {
    uint64_t seed = 0x517CC1B727220A95ULL;
    size_t operator()(const IpKey& k) const noexcept {
        uint64_t a, b;
        std::memcpy(&a, k.ip.data(), 8);
        std::memcpy(&b, k.ip.data() + 8, 8);
        return static_cast<size_t>(FlowKeyHash::mix64(seed ^ a ^ (b << 1) ^ k.ver));
    }
};

// Bounded per-source fan-out & SYN-rate tracker (defeats stealth port scans & SYN floods)
struct SrcHostTracker {
    double   first_ts    = 0.0;
    double   last_ts     = 0.0;
    uint32_t syn_count   = 0;
    uint32_t total_pkts  = 0;
    // Bounded 256-bit Bloom-like bitmap for unique dst_ports & dst_ips (zero unbounded allocation!)
    std::array<uint64_t, 4> port_bits{};
    std::array<uint64_t, 4> dst_ip_bits{};

    void record(const ParsedPacket& p) {
        if (total_pkts == 0) first_ts = p.timestamp_sec;
        last_ts = std::max(last_ts, p.timestamp_sec);
        ++total_pkts;
        if (p.proto == 6 && (p.tcp_flags & 0x02u) && !(p.tcp_flags & 0x10u)) {
            ++syn_count;
        }
        uint32_t ph = static_cast<uint32_t>(p.dst_port * 2654435761u) >> 24; // 0..255
        port_bits[ph >> 6] |= (1ULL << (ph & 63u));

        uint64_t d0 = 0;
        std::memcpy(&d0, p.dst_ip.data(), 8);
        uint32_t ih = static_cast<uint32_t>(FlowKeyHash::mix64(d0)) & 255u;
        dst_ip_bits[ih >> 6] |= (1ULL << (ih & 63u));
    }

    uint32_t est_unique_ports() const {
        uint32_t bits = 0;
        for (uint64_t w : port_bits) bits += static_cast<uint32_t>(__builtin_popcountll(w));
        if (bits >= 255) return 512;
        // Linear counting estimator: -m * ln(1 - bits/m)
        return static_cast<uint32_t>(std::round(-256.0 * std::log(1.0 - bits / 256.0)));
    }

    uint32_t est_unique_dst_ips() const {
        uint32_t bits = 0;
        for (uint64_t w : dst_ip_bits) bits += static_cast<uint32_t>(__builtin_popcountll(w));
        if (bits >= 255) return 512;
        return static_cast<uint32_t>(std::round(-256.0 * std::log(1.0 - bits / 256.0)));
    }

    double syn_rate() const {
        double dur = std::max(0.05, last_ts - first_ts);
        return static_cast<double>(syn_count) / dur;
    }
};

// ============================================================================
// Elastic Sketch (Yang et al., ACM SIGCOMM 2018)
//   Heavy Part: 256 elephant buckets with vote+/vote- ostracism (lambda = 8)
//   Light Part: 4 x 512 Count-Min Sketch absorbing mice & demoted flows
//   Fixed < 16 KiB footprint, O(1) per packet, immune to DDoS table exhaustion!
// ============================================================================
class ElasticSketch {
    static constexpr size_t HEAVY_BUCKETS = 256;
    static constexpr size_t CM_ROWS       = 4;
    static constexpr size_t CM_COLS       = 512;
    static constexpr uint32_t LAMBDA_OSTRACISM = 8;

    struct HeavyBucket {
        uint64_t key_sig  = 0;
        uint32_t vote_pos = 0;
        uint32_t vote_neg = 0;
        uint8_t  flag     = 0; // 1 if ever ostracized -> query combines heavy + light
    };

    std::array<HeavyBucket, HEAVY_BUCKETS> heavy_{};
    std::array<std::array<uint32_t, CM_COLS>, CM_ROWS> light_{};
    uint64_t total_pkts_ = 0;
    uint64_t heavy_pkts_ = 0;
    uint64_t light_pkts_ = 0;
    uint64_t ostracisms_ = 0;

    static inline uint32_t cm_hash(uint64_t sig, size_t row) noexcept {
        static constexpr uint64_t SEEDS[CM_ROWS] = {
            0x9E3779B97F4A7C15ULL, 0xBF58476D1CE4E5B9ULL,
            0x94D049BB133111EBULL, 0xD6E8FEB86659FD93ULL
        };
        uint64_t x = FlowKeyHash::mix64(sig ^ SEEDS[row]);
        return static_cast<uint32_t>(x & (CM_COLS - 1));
    }

    void insert_light(uint64_t sig, uint32_t delta) noexcept {
        if (delta == 0) return;
        light_pkts_ += delta;
        for (size_t r = 0; r < CM_ROWS; ++r) {
            uint32_t& cell = light_[r][cm_hash(sig, r)];
            uint64_t sum = static_cast<uint64_t>(cell) + delta;
            cell = static_cast<uint32_t>(std::min<uint64_t>(sum, 0xFFFFFFFFULL));
        }
    }

public:
    void reset() noexcept {
        heavy_.fill(HeavyBucket{});
        for (auto& row : light_) row.fill(0);
        total_pkts_ = heavy_pkts_ = light_pkts_ = ostracisms_ = 0;
    }

    void insert(uint64_t flow_sig) noexcept {
        ++total_pkts_;
        // Guarantee non-zero key signature so 0 unambiguously marks empty bucket
        uint64_t sig = (flow_sig == 0) ? 1ULL : flow_sig;
        size_t idx = static_cast<size_t>(FlowKeyHash::mix64(sig)) & (HEAVY_BUCKETS - 1);
        HeavyBucket& b = heavy_[idx];

        if (b.key_sig == 0) {
            b.key_sig  = sig;
            b.vote_pos = 1;
            b.vote_neg = 0;
            ++heavy_pkts_;
            return;
        }
        if (b.key_sig == sig) {
            if (b.vote_pos < 0xFFFFFFFFu) ++b.vote_pos;
            ++heavy_pkts_;
            return;
        }
        // Hash collision in Heavy Part -> increment negative vote
        if (b.vote_neg < 0xFFFFFFFFu) ++b.vote_neg;
        if (static_cast<uint64_t>(b.vote_neg) >= static_cast<uint64_t>(b.vote_pos) * LAMBDA_OSTRACISM) {
            // Ostracize old heavy flow to Light Part and admit challenger
            insert_light(b.key_sig, b.vote_pos);
            b.key_sig  = sig;
            b.vote_pos = 1;
            b.vote_neg = 0;
            b.flag     = 1;
            ++ostracisms_;
            ++heavy_pkts_;
        } else {
            insert_light(sig, 1);
        }
    }

    uint32_t query(uint64_t flow_sig) const noexcept {
        uint64_t sig = (flow_sig == 0) ? 1ULL : flow_sig;
        size_t idx = static_cast<size_t>(FlowKeyHash::mix64(sig)) & (HEAVY_BUCKETS - 1);
        const HeavyBucket& b = heavy_[idx];
        uint32_t cm_est = 0xFFFFFFFFu;
        for (size_t r = 0; r < CM_ROWS; ++r) {
            cm_est = std::min(cm_est, light_[r][cm_hash(sig, r)]);
        }
        if (b.key_sig == sig) {
            uint64_t sum = static_cast<uint64_t>(b.vote_pos) + (b.flag ? cm_est : 0ULL);
            return static_cast<uint32_t>(std::min<uint64_t>(sum, 0xFFFFFFFFULL));
        }
        return cm_est;
    }

    ElasticSketchStats stats() const noexcept {
        ElasticSketchStats st;
        st.total_pkts = total_pkts_;
        st.heavy_pkts = heavy_pkts_;
        st.light_pkts = light_pkts_;
        st.ostracisms = ostracisms_;
        for (const auto& b : heavy_) {
            if (b.key_sig != 0 && b.vote_pos > 0) {
                ++st.active_elephants;
                if (b.vote_pos > st.top_elephant_pkts) st.top_elephant_pkts = b.vote_pos;
            }
        }
        return st;
    }
};

// Kitsune AfterImage (Mirsky et al., NDSS 2018): 3-horizon damped incremental statistics
struct AfterImageStats {
    static constexpr double LAMBDAS[3] = {10.0, 1.0, 0.1}; // 100ms, 1s, 10s decay horizons
    std::array<double, 3> w{};
    std::array<double, 3> ls{};
    double last_ts = 0.0;
    bool   init    = false;

    void update(double ts_sec, double val) noexcept {
        if (!init) {
            init = true;
            last_ts = ts_sec;
            for (int i = 0; i < 3; ++i) { w[i] = 1.0; ls[i] = val; }
            return;
        }
        double dt = std::clamp(ts_sec - last_ts, 0.0, 60.0);
        if (ts_sec > last_ts) last_ts = ts_sec;
        for (int i = 0; i < 3; ++i) {
            double decay = std::exp2(-LAMBDAS[i] * dt);
            w[i]  = w[i] * decay + 1.0;
            ls[i] = ls[i] * decay + val;
        }
    }

    // Ratio of short-horizon (100ms) damped packet intensity vs 10s horizon (detects micro-bursts)
    float burst_ratio() const noexcept {
        if (!init || w[2] < 1e-6) return 1.0f;
        return static_cast<float>(std::clamp((w[0] / w[2]) * 10.0, 0.0, 20.0));
    }
};

struct ActiveFlow {
    uint64_t flow_id = 0;
    FlowKey  key;
    AttackClass label = AttackClass::Benign;

    double   first_ts    = 0.0;
    double   last_ts     = 0.0;
    uint32_t fwd_pkts    = 0;
    uint32_t bwd_pkts    = 0;
    uint64_t fwd_bytes   = 0;
    uint64_t bwd_bytes   = 0;

    // Running length & TTL & window stats
    double   sum_len = 0.0, sum_len2 = 0.0;
    uint32_t min_len = 0xFFFFFFFFu, max_len = 0;
    double   sum_ttl = 0.0, sum_ttl2 = 0.0;
    double   sum_win = 0.0;
    uint32_t zero_win = 0;

    // Inter-arrival times (capped ring for periodicity/autocorrelation & Fano factor)
    static constexpr size_t MAX_IAT = 128;
    std::array<float, MAX_IAT> iats{};
    uint32_t iat_count = 0;
    double   sum_iat = 0.0, sum_iat2 = 0.0;
    double   min_iat = 1e9, max_iat = 0.0;

    // Whisper (CCS'21) + ETA (KDD'17) SPLT packet-length ring & Kitsune AfterImage damped stats
    static constexpr size_t MAX_SPLT = 32;
    std::array<float, MAX_SPLT> pkt_lens{};
    uint32_t pkt_len_count = 0;
    AfterImageStats afterimage;

    // TCP flag & packet-size counters
    uint32_t syn_cnt = 0, ack_cnt = 0, rst_cnt = 0, fin_cnt = 0, psh_cnt = 0, urg_cnt = 0;
    uint32_t malformed_flag_cnt = 0, syn_no_ack_cnt = 0;
    uint32_t small_pkt_cnt = 0, large_pkt_cnt = 0, zero_pay_cnt = 0;
    uint32_t vlan_or_frag_cnt = 0;

    // Payload & L7 accumulators
    double   sum_ent = 0.0, max_ent = 0.0, sum_chi2 = 0.0, sum_print = 0.0, sum_bient = 0.0;
    uint32_t pay_pkt_cnt = 0;

    uint32_t dns_cnt = 0, dns_txt_any_cnt = 0;
    double   sum_dns_ent = 0.0;
    uint16_t max_dns_label = 0;
    uint8_t  max_dns_depth = 0;
    std::string last_sni_or_qname;

    uint32_t tls_ch_cnt = 0;
    uint32_t tls_ja3_hash = 0;
    double   max_tls_sni_ent = 0.0;

    uint32_t http_cnt = 0, http_suspect_sum = 0, http_partial_cnt = 0;
    uint16_t max_http_uri = 0;

    double   max_icmp_pay_len = 0.0;

    // 8-step temporal sub-window stats (per-step incremental snapshots)
    struct StepBin {
        uint32_t pkts = 0;
        uint64_t bytes = 0;
        uint32_t fwd_pkts = 0;
        uint32_t syn = 0, rst = 0, malformed = 0;
        double   sum_ent = 0.0;
        double   sum_iat = 0.0;
        uint32_t iat_n   = 0;
        uint32_t pay_n   = 0;
        uint32_t dns_n   = 0;
        uint32_t http_p  = 0;
    };
    std::array<StepBin, TEMPORAL_STEPS> step_bins{};

    // LRU iterator
    std::list<FlowKey>::iterator lru_it;
};

class FlowEngine {
    size_t max_flows_;
    size_t max_hosts_;
    uint64_t next_flow_id_ = 1;
    uint64_t evicted_flows_ = 0;

    FlowKeyHash flow_hasher_;
    IpKeyHash   ip_hasher_;
    std::list<FlowKey> lru_list_;
    std::unordered_map<FlowKey, ActiveFlow, FlowKeyHash> flows_;
    std::unordered_map<IpKey, SrcHostTracker, IpKeyHash> hosts_;
    std::unordered_map<uint32_t, uint32_t> ja3_freq_;
    uint64_t total_ja3_seen_ = 0;
    ElasticSketch elastic_sketch_;

    // Normalize bidirectional 5-tuple so forward & reverse packets share one flow
    static FlowKey canonical_key(const ParsedPacket& p, bool& is_forward) {
        FlowKey k;
        k.ip_version = p.ip_version;
        k.proto      = p.proto;

        // Direction determined lexicographically on (ip, port)
        int cmp = std::memcmp(p.src_ip.data(), p.dst_ip.data(), (p.ip_version == 6) ? 16 : 4);
        if (cmp == 0) cmp = (p.src_port < p.dst_port) ? -1 : ((p.src_port > p.dst_port) ? 1 : 0);

        // Prefer client->server orientation when dst_port is a well-known service port (<1024)
        // and src_port >= 1024, keeping canonical key deterministic!
        bool src_is_service = (p.src_port > 0 && p.src_port < 1024 && p.dst_port >= 1024);
        bool dst_is_service = (p.dst_port > 0 && p.dst_port < 1024 && p.src_port >= 1024);

        if (dst_is_service && !src_is_service) {
            is_forward = true;
            k.src_ip = p.src_ip; k.dst_ip = p.dst_ip;
            k.src_port = p.src_port; k.dst_port = p.dst_port;
        } else if (src_is_service && !dst_is_service) {
            is_forward = false;
            k.src_ip = p.dst_ip; k.dst_ip = p.src_ip;
            k.src_port = p.dst_port; k.dst_port = p.src_port;
        } else if (cmp <= 0) {
            is_forward = true;
            k.src_ip = p.src_ip; k.dst_ip = p.dst_ip;
            k.src_port = p.src_port; k.dst_port = p.dst_port;
        } else {
            is_forward = false;
            k.src_ip = p.dst_ip; k.dst_ip = p.src_ip;
            k.src_port = p.dst_port; k.dst_port = p.src_port;
        }
        return k;
    }

    // Compute normalized autocorrelation periodicity peak on IAT sequence (detects C2 beaconing!)
    static float compute_iat_periodicity(const ActiveFlow& f) {
        uint32_t n = std::min<uint32_t>(f.iat_count, ActiveFlow::MAX_IAT);
        if (n < 4) return 0.0f;

        double mean = 0.0;
        for (uint32_t i = 0; i < n; ++i) mean += f.iats[i];
        mean /= n;

        double var = 0.0;
        for (uint32_t i = 0; i < n; ++i) {
            double d = f.iats[i] - mean;
            var += d * d;
        }
        // Very low coefficient of variation with non-trivial interval (>200ms) IS strong periodicity!
        double cv = (mean > 1e-4) ? std::sqrt(var / n) / mean : 10.0;
        float regularity = 0.0f;
        if (mean >= 0.15 && cv < 0.35) {
            regularity = static_cast<float>(std::clamp(1.0 - cv / 0.35, 0.0, 1.0));
        }

        // Also compute lag-1..lag-4 autocorrelation for multi-modal jittered beacons
        float max_ac = 0.0f;
        if (var > 1e-9 && n >= 6) {
            uint32_t max_lag = std::min<uint32_t>(4, n / 2);
            for (uint32_t lag = 1; lag <= max_lag; ++lag) {
                double num = 0.0;
                for (uint32_t i = 0; i + lag < n; ++i) {
                    num += (f.iats[i] - mean) * (f.iats[i + lag] - mean);
                }
                double ac = num / var;
                max_ac = std::max(max_ac, static_cast<float>(std::clamp(ac, 0.0, 1.0)));
            }
        }
        return std::max(regularity, max_ac * (mean >= 0.10 ? 0.85f : 0.25f));
    }

    // Whisper (Fu et al., ACM CCS 2021): 16-point real DFT high-frequency spectral concentration
    // Captures stealthy periodic/oscillatory packet-size & IAT patterns resistant to padding/jitter.
    static float compute_whisper_dft_hf(const ActiveFlow& f) {
        const uint32_t n = std::min<uint32_t>(16u, f.pkt_len_count);
        if (n < 6) return 0.0f;
        double mean = 0.0;
        for (uint32_t i = 0; i < n; ++i) mean += f.pkt_lens[i];
        mean /= static_cast<double>(n);

        double total_power = 0.0;
        double hf_power    = 0.0;
        const uint32_t half = n / 2;
        const double two_pi_over_n = 6.283185307179586 / static_cast<double>(n);
        for (uint32_t k = 1; k <= half; ++k) {
            double re = 0.0, im = 0.0;
            for (uint32_t t = 0; t < n; ++t) {
                double x = static_cast<double>(f.pkt_lens[t]) - mean;
                double ang = two_pi_over_n * static_cast<double>(k * t);
                re += x * std::cos(ang);
                im -= x * std::sin(ang);
            }
            double p = re * re + im * im;
            total_power += p;
            if (k >= std::max<uint32_t>(2u, half / 2)) hf_power += p;
        }
        if (total_power <= 1e-6) return 0.0f;
        return static_cast<float>(std::clamp(hf_power / total_power, 0.0, 1.0));
    }

public:
    explicit FlowEngine(size_t max_flows = 65536, size_t max_hosts = 16384, uint64_t hash_seed = 0)
        : max_flows_(max_flows), max_hosts_(max_hosts),
          flows_(1024, FlowKeyHash{hash_seed ? hash_seed : std::random_device{}()}),
          hosts_(1024, IpKeyHash{hash_seed ? (hash_seed ^ 0xA5A5A5A5ULL) : std::random_device{}()}) {}

    void reset() {
        lru_list_.clear();
        flows_.clear();
        hosts_.clear();
        ja3_freq_.clear();
        total_ja3_seen_ = 0;
        evicted_flows_ = 0;
        elastic_sketch_.reset();
    }

    // Flush active flow & host micro-batch state while retaining the rolling JA3 population prior
    void flush_flows_only() {
        lru_list_.clear();
        flows_.clear();
        hosts_.clear();
        if (total_ja3_seen_ > 65536) {
            total_ja3_seen_ = 0;
            for (auto& kv : ja3_freq_) {
                kv.second = std::max<uint32_t>(1, kv.second / 2);
                total_ja3_seen_ += kv.second;
            }
        }
    }

    size_t active_flow_count() const { return flows_.size(); }
    uint64_t evicted_flow_count() const { return evicted_flows_; }
    ElasticSketchStats sketch_stats() const { return elastic_sketch_.stats(); }
    const ElasticSketch& elastic_sketch() const { return elastic_sketch_; }

    // Ingest one parsed packet; optionally returns an evicted completed flow record
    bool ingest(const ParsedPacket& p, AttackClass gt_label = AttackClass::Benign,
                FlowFeatureRecord* evicted_out = nullptr) {
        if (p.ip_version != 4 && p.ip_version != 6) return false;

        // Track per-source host fan-out (bounded table against source-IP spoofing DoS)
        IpKey sk{p.ip_version, p.src_ip};
        if (hosts_.size() >= max_hosts_ && hosts_.find(sk) == hosts_.end()) {
            // Evict oldest-bucket element in O(1) amortized
            hosts_.erase(hosts_.begin());
        }
        hosts_[sk].record(p);

        bool is_fwd = true;
        FlowKey fk = canonical_key(p, is_fwd);
        elastic_sketch_.insert(static_cast<uint64_t>(flow_hasher_(fk)));

        auto it = flows_.find(fk);
        if (it == flows_.end()) {
            if (flows_.size() >= max_flows_) {
                // Evict least-recently-used flow
                FlowKey old_key = lru_list_.back();
                lru_list_.pop_back();
                auto oit = flows_.find(old_key);
                if (oit != flows_.end()) {
                    if (evicted_out) *evicted_out = materialize_flow(oit->second);
                    flows_.erase(oit);
                    ++evicted_flows_;
                }
            }
            lru_list_.push_front(fk);
            ActiveFlow af;
            af.flow_id  = next_flow_id_++;
            af.key      = fk;
            af.label    = gt_label;
            af.first_ts = p.timestamp_sec;
            af.last_ts  = p.timestamp_sec;
            af.lru_it   = lru_list_.begin();
            auto [ins_it, _] = flows_.emplace(fk, std::move(af));
            it = ins_it;
        } else {
            // Move to MRU front
            lru_list_.splice(lru_list_.begin(), lru_list_, it->second.lru_it);
            if (gt_label != AttackClass::Benign) it->second.label = gt_label;
        }

        ActiveFlow& f = it->second;
        uint32_t prev_pkts = f.fwd_pkts + f.bwd_pkts;
        double iat = 0.0;
        if (prev_pkts > 0) {
            iat = std::max(0.0, p.timestamp_sec - f.last_ts);
            f.sum_iat  += iat;
            f.sum_iat2 += iat * iat;
            f.min_iat   = std::min(f.min_iat, iat);
            f.max_iat   = std::max(f.max_iat, iat);
            f.iats[f.iat_count % ActiveFlow::MAX_IAT] = static_cast<float>(iat);
            ++f.iat_count;
        }
        f.first_ts = std::min(f.first_ts, p.timestamp_sec);
        f.last_ts  = std::max(f.last_ts, p.timestamp_sec);

        if (is_fwd) {
            ++f.fwd_pkts;
            f.fwd_bytes += p.wire_len;
        } else {
            ++f.bwd_pkts;
            f.bwd_bytes += p.wire_len;
        }

        double plen = static_cast<double>(p.wire_len);
        f.sum_len  += plen;
        f.sum_len2 += plen * plen;
        f.min_len   = std::min(f.min_len, p.wire_len);
        f.max_len   = std::max(f.max_len, p.wire_len);
        f.pkt_lens[f.pkt_len_count % ActiveFlow::MAX_SPLT] = static_cast<float>(plen);
        ++f.pkt_len_count;
        f.afterimage.update(p.timestamp_sec, plen);

        f.sum_ttl  += p.ttl;
        f.sum_ttl2 += static_cast<double>(p.ttl) * p.ttl;

        if (p.wire_len <= 80)   ++f.small_pkt_cnt;
        if (p.wire_len >= 1200) ++f.large_pkt_cnt;
        if (p.payload_len == 0) ++f.zero_pay_cnt;
        if (p.vlan_depth > 1 || p.ip_fragmented || p.malformed) ++f.vlan_or_frag_cnt;

        bool malformed_tcp = false;
        if (p.proto == 6) {
            f.sum_win += p.tcp_window;
            if (p.tcp_window == 0) ++f.zero_win;
            uint8_t fl = p.tcp_flags;
            bool fin = (fl & 0x01u) != 0;
            bool syn = (fl & 0x02u) != 0;
            bool rst = (fl & 0x04u) != 0;
            bool psh = (fl & 0x08u) != 0;
            bool ack = (fl & 0x10u) != 0;
            bool urg = (fl & 0x20u) != 0;
            if (fin) ++f.fin_cnt;
            if (syn) ++f.syn_cnt;
            if (rst) ++f.rst_cnt;
            if (psh) ++f.psh_cnt;
            if (ack) ++f.ack_cnt;
            if (urg) ++f.urg_cnt;
            if (syn && !ack) ++f.syn_no_ack_cnt;
            // Null scan (0x00), Xmas (FIN+PSH+URG), SYN+FIN, SYN+RST
            if (fl == 0 || (fin && psh && urg) || (syn && fin) || (syn && rst) || (fin && !ack && !syn)) {
                ++f.malformed_flag_cnt;
                malformed_tcp = true;
            }
        }

        if (p.payload_len > 0) {
            ++f.pay_pkt_cnt;
            f.sum_ent   += p.payload_entropy;
            f.max_ent    = std::max(f.max_ent, static_cast<double>(p.payload_entropy));
            f.sum_chi2  += p.payload_chi2_unif;
            f.sum_print += p.payload_printable;
            f.sum_bient += p.payload_bigram_ent;
        }

        if (p.is_dns) {
            ++f.dns_cnt;
            f.sum_dns_ent += p.dns_label_entropy;
            f.max_dns_label = std::max(f.max_dns_label, p.dns_max_label_len);
            f.max_dns_depth = std::max(f.max_dns_depth, p.dns_subdomain_depth);
            if (p.dns_qtype == 16 || p.dns_qtype == 10 || p.dns_qtype == 255) { // TXT, NULL, ANY
                ++f.dns_txt_any_cnt;
            }
            if (!p.dns_qname.empty()) f.last_sni_or_qname = p.dns_qname;
        }

        if (p.is_tls_client_hello) {
            ++f.tls_ch_cnt;
            f.tls_ja3_hash = p.tls_ja3_hash;
            f.max_tls_sni_ent = std::max(f.max_tls_sni_ent, static_cast<double>(p.tls_sni_entropy));
            if (!p.tls_sni.empty()) f.last_sni_or_qname = p.tls_sni;
            if (ja3_freq_.size() < 4096 || ja3_freq_.count(p.tls_ja3_hash)) {
                ++ja3_freq_[p.tls_ja3_hash];
            }
            ++total_ja3_seen_;
        }

        if (p.is_http) {
            ++f.http_cnt;
            f.max_http_uri = std::max(f.max_http_uri, p.http_uri_len);
            f.http_suspect_sum += p.http_suspect_score;
            if (p.http_partial_header) ++f.http_partial_cnt;
        }

        if (p.proto == 1 || p.proto == 58) {
            f.max_icmp_pay_len = std::max(f.max_icmp_pay_len, static_cast<double>(p.payload_len));
        }

        // Update 8-step temporal bin (index cycles / distributes across 8 temporal slots)
        uint32_t bin_idx = (prev_pkts < TEMPORAL_STEPS) ? prev_pkts : (prev_pkts % TEMPORAL_STEPS);
        auto& sb = f.step_bins[bin_idx];
        ++sb.pkts;
        sb.bytes += p.wire_len;
        if (is_fwd) ++sb.fwd_pkts;
        if (p.proto == 6 && (p.tcp_flags & 0x02u)) ++sb.syn;
        if (p.proto == 6 && (p.tcp_flags & 0x04u)) ++sb.rst;
        if (malformed_tcp) ++sb.malformed;
        if (p.payload_len > 0) { sb.sum_ent += p.payload_entropy; ++sb.pay_n; }
        if (prev_pkts > 0) { sb.sum_iat += iat; ++sb.iat_n; }
        if (p.is_dns) ++sb.dns_n;
        if (p.http_partial_header) ++sb.http_p;

        return true;
    }

    FlowFeatureRecord materialize_flow(const ActiveFlow& f) const {
        FlowFeatureRecord rec;
        rec.flow_id       = f.flow_id;
        rec.key           = f.key;
        rec.first_ts_sec  = f.first_ts;
        rec.last_ts_sec   = f.last_ts;
        rec.total_packets = f.fwd_pkts + f.bwd_pkts;
        rec.total_bytes   = f.fwd_bytes + f.bwd_bytes;
        rec.ja3_hash      = f.tls_ja3_hash;
        rec.sni_or_qname  = f.last_sni_or_qname;
        rec.ground_truth  = f.label;

        const double pkts = std::max<double>(1.0, rec.total_packets);
        const double dur_s = std::max(0.001, f.last_ts - f.first_ts);
        const double dur_ms = dur_s * 1000.0;
        const double mean_len = f.sum_len / pkts;
        const double var_len  = std::max(0.0, f.sum_len2 / pkts - mean_len * mean_len);
        const double std_len  = std::sqrt(var_len);

        const double mean_ttl = f.sum_ttl / pkts;
        const double var_ttl  = std::max(0.0, f.sum_ttl2 / pkts - mean_ttl * mean_ttl);

        const double iat_n = std::max<double>(1.0, f.iat_count);
        const double mean_iat_ms = (f.iat_count > 0) ? (f.sum_iat / iat_n) * 1000.0 : 0.0;
        const double var_iat_ms2 = (f.iat_count > 0)
            ? std::max(0.0, (f.sum_iat2 / iat_n) * 1e6 - mean_iat_ms * mean_iat_ms) : 0.0;
        const double std_iat_ms  = std::sqrt(var_iat_ms2);
        const double iat_cv      = (mean_iat_ms > 1e-3) ? std_iat_ms / mean_iat_ms : 0.0;
        const double iat_fano    = (mean_iat_ms > 1e-3) ? var_iat_ms2 / mean_iat_ms : 0.0;
        const float  periodicity = compute_iat_periodicity(f);

        // Source-host fan-out lookup
        uint32_t uniq_ports = 1, uniq_ips = 1;
        double src_syn_rate = 0.0;
        IpKey sk{f.key.ip_version, f.key.src_ip};
        auto hit = hosts_.find(sk);
        if (hit != hosts_.end()) {
            uniq_ports   = std::max<uint32_t>(1, hit->second.est_unique_ports());
            uniq_ips     = std::max<uint32_t>(1, hit->second.est_unique_dst_ips());
            src_syn_rate = hit->second.syn_rate();
        }

        // JA3 rarity score with small-batch empirical-Bayes smoothing (prevents cold-start FP spikes)
        float ja3_rarity = 0.0f;
        if (f.tls_ch_cnt > 0 && total_ja3_seen_ > 0) {
            auto jit = ja3_freq_.find(f.tls_ja3_hash);
            double freq = (jit != ja3_freq_.end()) ? static_cast<double>(jit->second) : 1.0;
            double raw_r = std::clamp(1.0 - freq / std::max<double>(10.0, total_ja3_seen_), 0.0, 1.0);
            if (total_ja3_seen_ < 40) {
                // Shrink small-window JA3 estimates smoothly toward benign population prior (0.75)
                double alpha = static_cast<double>(total_ja3_seen_) / 40.0;
                ja3_rarity = static_cast<float>(alpha * raw_r + (1.0 - alpha) * 0.75);
            } else {
                ja3_rarity = static_cast<float>(raw_r);
            }
        }

        auto& x = rec.features;
        x[0]  = static_cast<float>(std::log1p(pkts));
        x[1]  = static_cast<float>(std::log1p(static_cast<double>(rec.total_bytes)));
        x[2]  = static_cast<float>(std::log1p(dur_ms));
        x[3]  = static_cast<float>(std::log1p(pkts / dur_s));
        x[4]  = static_cast<float>(std::log1p(static_cast<double>(rec.total_bytes) / dur_s));
        x[5]  = static_cast<float>(mean_len / 1500.0);
        x[6]  = static_cast<float>(std_len / 1500.0);
        x[7]  = static_cast<float>((f.min_len == 0xFFFFFFFFu ? 0.0 : f.min_len) / 1500.0);
        x[8]  = static_cast<float>(f.max_len / 1500.0);
        x[9]  = static_cast<float>(f.fwd_pkts / pkts);
        x[10] = static_cast<float>(static_cast<double>(f.fwd_bytes) / std::max<double>(1.0, rec.total_bytes));
        x[11] = static_cast<float>(std::log1p(static_cast<double>(f.bwd_bytes + 1) / static_cast<double>(f.fwd_bytes + 1)));

        x[12] = static_cast<float>(std::log1p(mean_iat_ms));
        x[13] = static_cast<float>(std::log1p(std_iat_ms));
        x[14] = static_cast<float>(std::log1p((f.iat_count > 0 ? f.min_iat : 0.0) * 1000.0));
        x[15] = static_cast<float>(std::log1p(f.max_iat * 1000.0));
        x[16] = static_cast<float>(std::min(5.0, iat_cv));
        x[17] = periodicity;
        x[18] = static_cast<float>(std::log1p(std::min(1e5, iat_fano)));

        x[19] = (f.key.proto == 6)  ? 1.0f : 0.0f;
        x[20] = (f.key.proto == 17) ? 1.0f : 0.0f;
        x[21] = (f.key.proto == 1 || f.key.proto == 58) ? 1.0f : 0.0f;
        x[22] = (f.key.ip_version == 6) ? 1.0f : 0.0f;

        x[23] = static_cast<float>(f.syn_cnt / pkts);
        x[24] = static_cast<float>(f.ack_cnt / pkts);
        x[25] = static_cast<float>(f.rst_cnt / pkts);
        x[26] = static_cast<float>(f.fin_cnt / pkts);
        x[27] = static_cast<float>(f.psh_cnt / pkts);
        x[28] = static_cast<float>(f.urg_cnt / pkts);
        x[29] = static_cast<float>(f.malformed_flag_cnt / pkts);
        x[30] = static_cast<float>(f.syn_no_ack_cnt / pkts);

        x[31] = static_cast<float>(f.small_pkt_cnt / pkts);
        x[32] = static_cast<float>(f.large_pkt_cnt / pkts);
        x[33] = static_cast<float>(f.zero_pay_cnt / pkts);
        x[34] = static_cast<float>(mean_ttl / 255.0);
        x[35] = static_cast<float>(std::sqrt(var_ttl) / 64.0);
        x[36] = static_cast<float>((f.sum_win / pkts) / 65535.0);
        x[37] = static_cast<float>(f.zero_win / pkts);

        x[38] = (f.key.dst_port > 0 && f.key.dst_port < 1024) ? 1.0f : 0.0f;
        x[39] = (f.key.dst_port >= 49152) ? 1.0f : 0.0f;
        x[40] = static_cast<float>(f.key.dst_port) / 65535.0f;
        x[41] = static_cast<float>(f.key.src_port) / 65535.0f;

        x[42] = static_cast<float>(std::log1p(static_cast<double>(uniq_ports)));
        x[43] = static_cast<float>(std::log1p(static_cast<double>(uniq_ips)));
        x[44] = static_cast<float>(std::log1p(src_syn_rate));

        const double pn = std::max<double>(1.0, f.pay_pkt_cnt);
        x[45] = (f.pay_pkt_cnt > 0) ? static_cast<float>(f.sum_ent / pn / 8.0) : 0.0f;
        x[46] = static_cast<float>(f.max_ent / 8.0);
        x[47] = (f.pay_pkt_cnt > 0) ? static_cast<float>(f.sum_chi2 / pn) : 0.0f;
        x[48] = (f.pay_pkt_cnt > 0) ? static_cast<float>(f.sum_print / pn) : 0.0f;
        x[49] = (f.pay_pkt_cnt > 0) ? static_cast<float>(f.sum_bient / pn / 8.0) : 0.0f;

        x[50] = static_cast<float>(f.dns_cnt / pkts);
        x[51] = (f.dns_cnt > 0) ? static_cast<float>(f.sum_dns_ent / f.dns_cnt / 6.0) : 0.0f;
        x[52] = static_cast<float>(std::min(1.0, f.max_dns_label / 63.0));
        x[53] = (f.dns_cnt > 0) ? static_cast<float>(f.dns_txt_any_cnt / static_cast<double>(f.dns_cnt)) : 0.0f;
        x[54] = static_cast<float>(std::min(1.0, f.max_dns_depth / 10.0));

        x[55] = (f.tls_ch_cnt > 0) ? 1.0f : 0.0f;
        x[56] = static_cast<float>(f.max_tls_sni_ent / 6.0);
        x[57] = ja3_rarity;

        x[58] = (f.http_cnt > 0) ? 1.0f : 0.0f;
        x[59] = static_cast<float>(std::min(1.0, f.max_http_uri / 512.0));
        x[60] = static_cast<float>(std::min(1.0, f.http_suspect_sum / 4.0));
        x[61] = (f.http_cnt > 0) ? static_cast<float>(f.http_partial_cnt / static_cast<double>(f.http_cnt)) : 0.0f;

        x[62] = static_cast<float>(std::min(1.0, f.max_icmp_pay_len / 1024.0));
        x[63] = static_cast<float>(f.vlan_or_frag_cnt / pkts);

        for (float& v : x) v = sanitize_f32(v, 20.0f);

        // Populate 8-step temporal window modulating aggregate features with per-step dynamics
        for (uint32_t t = 0; t < TEMPORAL_STEPS; ++t) {
            rec.temporal[t] = x;
            const auto& sb = f.step_bins[t];
            if (sb.pkts > 0) {
                double sp = static_cast<double>(sb.pkts);
                rec.temporal[t][0]  = static_cast<float>(std::log1p(sp));
                rec.temporal[t][1]  = static_cast<float>(std::log1p(static_cast<double>(sb.bytes)));
                rec.temporal[t][5]  = static_cast<float>((static_cast<double>(sb.bytes) / sp) / 1500.0);
                rec.temporal[t][9]  = static_cast<float>(sb.fwd_pkts / sp);
                rec.temporal[t][23] = static_cast<float>(sb.syn / sp);
                rec.temporal[t][25] = static_cast<float>(sb.rst / sp);
                rec.temporal[t][29] = static_cast<float>(sb.malformed / sp);
                if (sb.pay_n > 0) {
                    rec.temporal[t][45] = static_cast<float>((sb.sum_ent / sb.pay_n) / 8.0);
                }
                if (sb.iat_n > 0) {
                    rec.temporal[t][12] = static_cast<float>(std::log1p((sb.sum_iat / sb.iat_n) * 1000.0));
                }
                rec.temporal[t][50] = static_cast<float>(sb.dns_n / sp);
                rec.temporal[t][61] = static_cast<float>(sb.http_p / sp);
            } else {
                // Silent step -> zero dynamic packet/byte rates while retaining static context
                rec.temporal[t][0] *= 0.15f;
                rec.temporal[t][1] *= 0.15f;
                rec.temporal[t][3] *= 0.15f;
            }
        }
        rec.whisper_hf_energy      = compute_whisper_dft_hf(f);
        rec.afterimage_burst_ratio = f.afterimage.burst_ratio();
        return rec;
    }

    std::vector<FlowFeatureRecord> flush_all() {
        std::vector<FlowFeatureRecord> out;
        out.reserve(flows_.size());
        for (const auto& kv : flows_) {
            out.push_back(materialize_flow(kv.second));
        }
        std::sort(out.begin(), out.end(), [](const auto& a, const auto& b) {
            return a.flow_id < b.flow_id;
        });
        return out;
    }
};

} // namespace netsec
