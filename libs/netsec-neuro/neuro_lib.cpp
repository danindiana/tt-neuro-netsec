// ============================================================================
// libs/netsec-neuro/neuro_lib.cpp — Modular Compilation Unit for libnetsec_neuro.a
// ============================================================================
#include "neuro_ensemble.hpp"
#include "output_format.hpp"

namespace netsec::neuro {

EvalMetrics evaluate_verdict_quality(const std::vector<FlowVerdict>& verdicts) {
    return compute_eval_metrics(verdicts);
}

std::string format_alert_jsonl(const FlowVerdict& v) { return verdict_to_jsonl(v); }
std::string format_alert_cef(const FlowVerdict& v)   { return verdict_to_cef(v); }
std::string format_report_sarif(const std::vector<FlowVerdict>& v, const std::string& src) {
    return verdicts_to_sarif(v, src);
}

} // namespace netsec::neuro
