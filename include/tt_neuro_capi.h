#ifndef TT_NEURO_CAPI_H
#define TT_NEURO_CAPI_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct tt_neuro_ctx tt_neuro_ctx_t;

typedef struct {
    uint64_t flow_id;
    uint8_t  ip_version;
    uint8_t  proto;
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t  src_ip[16];
    uint8_t  dst_ip[16];
    uint8_t  is_anomaly;
    uint8_t  predicted_class;
    float    anomaly_prob;
    float    p_snn;
    float    p_lsm;
    float    p_ae;
    float    p_hdc;
    float    p_dpi;
    uint32_t top_feat_idx[3];
    float    top_feat_delta[3];
    float    conformal_p_val;
    float    conformal_conf;
    uint8_t  drift_uncertain;
    uint8_t  deepaid_ref_proto;
    uint8_t  fast_path_screened;
    uint8_t  _pad0;
} tt_neuro_verdict_c;

typedef struct {
    uint64_t total_pkts;
    uint64_t heavy_pkts;
    uint64_t light_pkts;
    uint64_t ostracisms;
    uint32_t active_elephants;
    uint32_t top_elephant_pkts;
} tt_neuro_sketch_stats_c;

typedef struct {
    int32_t  dev_id;
    double   temp_c;
    double   power_w;
    double   aiclk_mhz;
    uint64_t aer_total;
    char     board_type[64];
} tt_neuro_telemetry_c;

/* Lifecycle */
tt_neuro_ctx_t* tt_neuro_create(void);
void            tt_neuro_destroy(tt_neuro_ctx_t* ctx);

/* Model load / quick synthetic train */
int tt_neuro_load_model(tt_neuro_ctx_t* ctx, const char* model_path);
int tt_neuro_train_synthetic(tt_neuro_ctx_t* ctx, uint32_t benign_flows, uint32_t epochs, uint64_t seed);
int tt_neuro_save_model(tt_neuro_ctx_t* ctx, const char* model_path);

/* Enable Tenstorrent Grayskull silicon backend (if compiled with TT_METAL_ENABLED) */
int tt_neuro_enable_grayskull(tt_neuro_ctx_t* ctx, int primary_dev, int enable_dual, const char* kernel_dir);

/* Packet ingestion -> flow evaluation */
int tt_neuro_ingest_ethernet(tt_neuro_ctx_t* ctx, const uint8_t* frame, size_t len, double ts_sec);
uint64_t tt_neuro_ingest_demo_wave(tt_neuro_ctx_t* ctx, uint32_t benign_flows, uint32_t attacks_per_class, uint64_t seed);
uint64_t tt_neuro_ingest_benign_burst(tt_neuro_ctx_t* ctx, uint32_t burst_flows, uint64_t seed);
size_t tt_neuro_flush_and_evaluate(tt_neuro_ctx_t* ctx, tt_neuro_verdict_c* out_buf, size_t max_out);

/* Live state queries & interactive controls (CUSUM homeostasis, threshold, live calibration, Elastic Sketch) */
int tt_neuro_get_homeostasis(tt_neuro_ctx_t* ctx, float* theta_out, int* frozen_out);
int tt_neuro_get_sketch_stats(tt_neuro_ctx_t* ctx, tt_neuro_sketch_stats_c* out);
int tt_neuro_set_threshold(tt_neuro_ctx_t* ctx, float theta);
int tt_neuro_calibrate_live(tt_neuro_ctx_t* ctx, const char* iface, double duration_sec,
                            uint32_t workers, const char* save_path,
                            uint32_t* out_flows, float* out_theta);
int tt_neuro_is_grayskull_active(tt_neuro_ctx_t* ctx);
/* Card selection mode: 0=CPU, 1=Card0(e150), 2=Card1(e75), 3=DualBoth(196c) */
int tt_neuro_set_card_mode(tt_neuro_ctx_t* ctx, int mode);
int tt_neuro_get_card_mode(tt_neuro_ctx_t* ctx);
int tt_neuro_get_available_card_mask(tt_neuro_ctx_t* ctx);
int tt_neuro_backend_describe(tt_neuro_ctx_t* ctx, char* buf, size_t buf_len);

/* Evaluate raw 64-D feature matrix directly (B rows x 64 floats) */
size_t tt_neuro_evaluate_features(tt_neuro_ctx_t* ctx, const float* features_bx64, size_t batch_size,
                                  tt_neuro_verdict_c* out_buf, size_t max_out);

typedef struct {
    char     ifname[32];
    char     driver[32];
    char     fw_version[32];
    char     pci_bdf[32];
    char     mac_addr[24];
    char     ipv4_addr[24];
    char     operstate[16];
    char     duplex[16];
    char     pcie_speed[24];
    char     pcie_max_speed[24];
    char     rss_key_prefix[24];
    char     tt_locality[128];
    char     pcie_advisory[128];
    uint32_t mtu;
    int32_t  numa_node;
    uint32_t pcie_width;
    uint32_t pcie_max_width;
    int32_t  link_mbps;
    uint32_t rss_queues;
    uint32_t rss_queues_max;
    uint32_t rx_ring_cur;
    uint32_t rx_ring_max;
    uint32_t tx_ring_cur;
    uint32_t tx_ring_max;
    uint8_t  is_x540;
    uint8_t  link_up;
    uint8_t  hw_timestamping;
    uint8_t  rss_symmetric;
    uint8_t  shares_tt1_switch;
    uint64_t rx_packets;
    uint64_t tx_packets;
    uint64_t rx_bytes;
    uint64_t tx_bytes;
    uint64_t rx_errors;
    uint64_t rx_dropped;
    uint64_t rx_missed_errors;
    uint64_t rx_crc_errors;
    uint64_t fdir_match;
    uint64_t fdir_miss;
    uint64_t fdir_overflow;
    uint64_t aer_total;
    uint64_t rx_queue_pkts[16];
} tt_neuro_nic_telemetry_c;

/* Hardware telemetry query */
int tt_neuro_read_telemetry(int dev_id, tt_neuro_telemetry_c* out);
size_t tt_neuro_read_x540_telemetry(tt_neuro_nic_telemetry_c* out_arr, size_t max_out);
size_t tt_neuro_read_all_nics_telemetry(tt_neuro_nic_telemetry_c* out_arr, size_t max_out);
int tt_neuro_capture_tpacket_v3(tt_neuro_ctx_t* ctx, const char* iface, double duration_sec,
                                uint32_t workers, uint64_t max_pkts,
                                uint64_t* out_pkts, uint64_t* out_drops);
const char* tt_neuro_class_name(uint8_t cls_id);
const char* tt_neuro_feature_name(uint32_t feat_idx);
const char* tt_neuro_version(void);

#ifdef __cplusplus
}
#endif

#endif /* TT_NEURO_CAPI_H */
