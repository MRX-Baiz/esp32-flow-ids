#pragma once
#include <stdint.h>
#include <math.h>
// feature order
// 0: down_up_ratio
// 1: fwd_header_size_tot
// 2: fwd_header_size_min
// 3: fwd_header_size_max
// 4: bwd_header_size_tot
// 5: bwd_header_size_min
// 6: bwd_header_size_max
// 7: fwd_pkts_payload.tot
// 8: fwd_pkts_payload.avg
// 9: bwd_pkts_payload.tot
// 10: bwd_pkts_payload.avg
// 11: flow_pkts_payload.tot
// 12: flow_pkts_payload.avg
// 13: fwd_iat.tot
// 14: fwd_iat.avg
// 15: bwd_iat.tot
// 16: bwd_iat.avg
// 17: flow_iat.tot
// 18: flow_iat.avg
// 19: fwd_pkts_per_sec
// 20: bwd_pkts_per_sec
// 21: flow_pkts_per_sec
// 22: pkts_difference
// 23: data_pkts_difference
// 24: fwd_pkts_tot
// 25: bwd_pkts_tot
// 26: flow_SYN_flag_count
// 27: flow_ACK_flag_count
// 28: flow_FIN_flag_count
// 29: flow_RST_flag_count
// 30: fwd_PSH_flag_count
// 31: bwd_PSH_flag_count
#define N_FEATURES 32
#define N_CLASSES 7
#define NORMAL_CLASS 3
static const char *CLASS_NAMES[N_CLASSES] = {"HTTP_Flood", "ICMP_Flood", "MQTT_Flood", "Normal", "Port_Scanning", "TCP_Flood", "UDP_Flood"};
