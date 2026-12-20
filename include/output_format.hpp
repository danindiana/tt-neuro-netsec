#pragma once
// ============================================================================
// tt-neuro-netsec — Alert Formatters (Human TUI Table, JSONL, CEF, SARIF)
// ============================================================================
#include "netsec_types.hpp"

#include <cstdio>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

namespace netsec {

inline std::string json_escape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (char c : s) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n";  break;
            case '\r': out += "\\r";  break;
            case '\t': out += "\\t";  break;
            default:
                if (static_cast<unsigned char>(c) < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned char>(c));
                    out += buf;
                } else {
                    out.push_back(c);
                }
        }
    }
    return out;
}

inline std::string verdict_to_jsonl(const FlowVerdict& v) {
    std::ostringstream oss;
    oss << std::fixed << std::setprecision(4)
        << "{\"flow_id\":" << v.flow_id
        << ",\"timestamp\":" << std::setprecision(6) << v.timestamp_sec
        << ",\"src_ip\":\"" << format_ip(v.key.src_ip, v.key.ip_version) << "\""
        << ",\"src_port\":" << v.key.src_port
        << ",\"dst_ip\":\"" << format_ip(v.key.dst_ip, v.key.ip_version) << "\""
        << ",\"dst_port\":" << v.key.dst_port
        << ",\"proto\":" << static_cast<int>(v.key.proto)
        << ",\"is_anomaly\":" << (v.is_anomaly ? "true" : "false")
        << ",\"anomaly_prob\":" << std::setprecision(4) << v.anomaly_prob
        << ",\"threshold\":" << v.threshold_used
        << ",\"predicted_class\":\"" << attack_class_name(v.predicted_class) << "\""
        << ",\"experts\":{\"snn\":" << v.experts.p_snn
        << ",\"lsm\":" << v.experts.p_lsm
        << ",\"ae\":" << v.experts.p_ae
        << ",\"hdc\":" << v.experts.p_hdc
        << ",\"dpi\":" << v.experts.p_dpi << "}"
        << ",\"conformal_p\":" << v.conformal_p_val
        << ",\"conformal_conf\":" << v.conformal_conf
        << ",\"drift_uncertain\":" << (v.drift_uncertain ? "true" : "false")
        << ",\"deepaid_ref_proto\":" << static_cast<int>(v.deepaid_ref_proto)
        << ",\"top_features\":[\"" << feature_name(v.top_feature_idx[0])
        << "\",\"" << feature_name(v.top_feature_idx[1])
        << "\",\"" << feature_name(v.top_feature_idx[2]) << "\"]"
        << ",\"top_feature_delta\":[" << std::setprecision(2) << v.top_feature_delta[0]
        << "," << v.top_feature_delta[1] << "," << v.top_feature_delta[2] << "]}";
    return oss.str();
}

inline std::string verdict_to_cef(const FlowVerdict& v) {
    int sev = static_cast<int>(std::clamp(v.anomaly_prob * 10.0f, 1.0f, 10.0f));
    std::ostringstream oss;
    oss << "CEF:0|Tenstorrent|tt-neuro-netsec|" << TT_NEURO_VERSION
        << "|" << attack_class_name(v.predicted_class)
        << "|Neuromorphic Anomaly Detected|" << sev << "|"
        << "src=" << format_ip(v.key.src_ip, v.key.ip_version)
        << " spt=" << v.key.src_port
        << " dst=" << format_ip(v.key.dst_ip, v.key.ip_version)
        << " dpt=" << v.key.dst_port
        << " proto=" << static_cast<int>(v.key.proto)
        << " cn1=" << std::fixed << std::setprecision(4) << v.anomaly_prob
        << " cn1Label=AnomalyProb"
        << " msg=" << v.explanation;
    return oss.str();
}

inline std::string verdicts_to_sarif(const std::vector<FlowVerdict>& verdicts, const std::string& source_name) {
    std::ostringstream oss;
    oss << "{\n"
        << "  \"version\": \"2.1.0\",\n"
        << "  \"$schema\": \"https://json.schemastore.org/sarif-2.1.0.json\",\n"
        << "  \"runs\": [{\n"
        << "    \"tool\": {\n"
        << "      \"driver\": {\n"
        << "        \"name\": \"tt-neuro-netsec\",\n"
        << "        \"version\": \"" << TT_NEURO_VERSION << "\",\n"
        << "        \"informationUri\": \"https://github.com/danindiana/tt-neuro-netsec\"\n"
        << "      }\n"
        << "    },\n"
        << "    \"results\": [\n";
    bool first = true;
    for (const auto& v : verdicts) {
        if (!v.is_anomaly) continue;
        if (!first) oss << ",\n";
        first = false;
        std::string msg = std::string(attack_class_name(v.predicted_class)) +
                          " (" + format_ip(v.key.src_ip, v.key.ip_version) + ":" + std::to_string(v.key.src_port) +
                          " -> " + format_ip(v.key.dst_ip, v.key.ip_version) + ":" + std::to_string(v.key.dst_port) +
                          ", prob=" + std::to_string(v.anomaly_prob) + ", drivers: " + v.explanation + ")";
        oss << "      {\n"
            << "        \"ruleId\": \"" << attack_class_name(v.predicted_class) << "\",\n"
            << "        \"level\": \"" << (v.anomaly_prob >= 0.80f ? "error" : "warning") << "\",\n"
            << "        \"message\": { \"text\": \"" << json_escape(msg) << "\" },\n"
            << "        \"locations\": [{ \"physicalLocation\": { \"artifactLocation\": { \"uri\": \""
            << json_escape(source_name) << "\" } } }]\n"
            << "      }";
    }
    oss << "\n    ]\n  }]\n}\n";
    return oss.str();
}

inline void print_alert_table(const std::vector<FlowVerdict>& verdicts, size_t max_rows = 25) {
    std::cout << "\n"
              << "┌────────┬──────────────────────┬──────────────────────┬───────┬────────────────────┬───────┬───────────────────────────────┐\n"
              << "│ FlowID │ Source               │ Destination          │ Prob  │ Class              │ Votes │ Top Drivers                   │\n"
              << "├────────┼──────────────────────┼──────────────────────┼───────┼────────────────────┼───────┼───────────────────────────────┤\n";
    size_t shown = 0;
    for (const auto& v : verdicts) {
        if (!v.is_anomaly) continue;
        if (shown >= max_rows) break;
        std::string src = format_ip(v.key.src_ip, v.key.ip_version) + ":" + std::to_string(v.key.src_port);
        std::string dst = format_ip(v.key.dst_ip, v.key.ip_version) + ":" + std::to_string(v.key.dst_port);
        if (src.size() > 20) src.resize(20);
        if (dst.size() > 20) dst.resize(20);

        char votes[6];
        votes[0] = (v.experts.p_snn >= 0.5f) ? 'S' : '.';
        votes[1] = (v.experts.p_lsm >= 0.5f) ? 'L' : '.';
        votes[2] = (v.experts.p_ae  >= 0.5f) ? 'A' : '.';
        votes[3] = (v.experts.p_hdc >= 0.5f) ? 'H' : '.';
        votes[4] = (v.experts.p_dpi >= 0.5f) ? 'D' : '.';
        votes[5] = '\0';

        std::string drv = v.explanation;
        if (drv.size() > 29) drv.resize(29);

        std::cout << "│ " << std::right << std::setw(6) << v.flow_id
                  << " │ " << std::left << std::setw(20) << src
                  << " │ " << std::setw(20) << dst
                  << " │ " << std::right << std::fixed << std::setprecision(3) << std::setw(5) << v.anomaly_prob
                  << " │ " << std::left << std::setw(18) << attack_class_name(v.predicted_class)
                  << " │ " << votes
                  << " │ " << std::setw(29) << drv << " │\n";
        ++shown;
    }
    std::cout << "└────────┴──────────────────────┴──────────────────────┴───────┴────────────────────┴───────┴───────────────────────────────┘\n"
              << "  Votes legend: S=SNN-LIF  L=LSM-Reservoir  A=Neuro-AE  H=HDC-VSA  D=DPI-Spectral\n";
}

} // namespace netsec
