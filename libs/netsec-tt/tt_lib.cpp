// ============================================================================
// libs/netsec-tt/tt_lib.cpp — Modular Compilation Unit for libnetsec_tt.a
// ============================================================================
#include "tt_telemetry.hpp"
#include "tt_grayskull_backend.hpp"

namespace netsec::tt_hw {

std::vector<TTCardTelemetry> probe_cards() { return discover_tt_cards(); }
bool has_tt_metal_support() { return TTGrayskullBackend::compiled_with_tt_metal(); }

} // namespace netsec::tt_hw
