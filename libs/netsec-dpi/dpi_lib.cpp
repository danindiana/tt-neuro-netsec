// ============================================================================
// libs/netsec-dpi/dpi_lib.cpp — Modular Compilation Unit for libnetsec_dpi.a
// ============================================================================
#include "packet_dpi.hpp"
#include "pcap_io.hpp"
#include "live_capture.hpp"

namespace netsec::dpi {

ParsedPacket parse_wire_frame(const uint8_t* data, size_t cap_len, uint32_t wire_len, double ts_sec) {
    return parse_ethernet_packet(data, cap_len, wire_len, ts_sec);
}

PacketFilter compile_filter(const std::string& expr) {
    return PacketFilter::parse(expr);
}

PcapReader::Stats stream_pcap_file(
    const std::string& path,
    const std::function<bool(const ParsedPacket&)>& on_pkt,
    uint64_t max_packets)
{
    return PcapReader::read_file(path, [&](double ts, const uint8_t* data, uint32_t cap, uint32_t wire) {
        return on_pkt(parse_ethernet_packet(data, cap, wire, ts));
    }, max_packets);
}

} // namespace netsec::dpi
