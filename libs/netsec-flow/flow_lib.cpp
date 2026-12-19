// ============================================================================
// libs/netsec-flow/flow_lib.cpp — Modular Compilation Unit for libnetsec_flow.a
// ============================================================================
#include "flow_engine.hpp"
#include "traffic_gen.hpp"

namespace netsec::flow {

std::vector<FlowFeatureRecord> extract_flows_from_wire(const std::vector<WirePacket>& pkts, size_t max_flows) {
    return SyntheticTrafficGenerator::packets_to_flows(pkts, max_flows);
}

std::vector<WirePacket> build_benchmark_corpus(uint32_t n_benign, uint32_t n_attack_per_class,
                                               uint64_t seed, bool include_adversarial) {
    SyntheticTrafficGenerator gen(seed);
    return gen.generate_dataset(n_benign, n_attack_per_class, include_adversarial);
}

} // namespace netsec::flow
