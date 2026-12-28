// Feature check: the TTGO computes the 32 flow features itself, from the packets it sends and receives.
// Rules copied from Zeek FlowMeter (commit 047f297): fwd = side of the first packet; header = TCP header
// length, 8 for UDP and ICMP; payload = IP length - IP header - header; IAT in microseconds;
// rates = packets / (last - first packet time); flags counted per packet.
// 5-second windows, like Farm-Flow. A UDP packet to port 9999 restarts the windows (test sync).
// Output: one CSV line per flow ("F,...") and one per window ("W,..."). Set your Wi-Fi name and password below.

#include <WiFi.h>
#include <WiFiUdp.h>
#include "esp_netif.h"
#include "esp_netif_net_stack.h"
#include "lwip/netif.h"
#include "lwip/pbuf.h"
#include "esp_timer.h"
#include "model_common.h"
#include "DT.h"

const char *WIFI_NAME = "YOUR_WIFI_NAME";      // set your own
const char *WIFI_PASS = "YOUR_WIFI_PASSWORD";  // set your own

const int64_t WINDOW_US = 5000000;   // 5 s
const int TABLE = 256;               // flows per window (power of 2); enough for the parity test
const uint16_t SYNC_PORT = 9999;

const char *FEATURE_NAMES[N_FEATURES] = {
  "down_up_ratio", "fwd_header_size_tot", "fwd_header_size_min", "fwd_header_size_max",
  "bwd_header_size_tot", "bwd_header_size_min", "bwd_header_size_max",
  "fwd_pkts_payload.tot", "fwd_pkts_payload.avg", "bwd_pkts_payload.tot", "bwd_pkts_payload.avg",
  "flow_pkts_payload.tot", "flow_pkts_payload.avg", "fwd_iat.tot", "fwd_iat.avg", "bwd_iat.tot",
  "bwd_iat.avg", "flow_iat.tot", "flow_iat.avg", "fwd_pkts_per_sec", "bwd_pkts_per_sec",
  "flow_pkts_per_sec", "pkts_difference", "data_pkts_difference", "fwd_pkts_tot", "bwd_pkts_tot",
  "flow_SYN_flag_count", "flow_ACK_flag_count", "flow_FIN_flag_count", "flow_RST_flag_count",
  "fwd_PSH_flag_count", "bwd_PSH_flag_count"};

struct Flow {
  uint32_t peer;                 // other side's IPv4 address
  uint16_t pa, pb;               // TCP/UDP: peer port, my port | ICMP: type, code
  uint8_t proto, used, origIsPeer;
  uint8_t hminF, hmaxF, hminB, hmaxB;
  uint32_t nF, nB, dataF, dataB, hdrF, hdrB, payF, payB;
  uint32_t syn, ack, fin, rst, pshF, pshB;
  uint32_t first, last, lastF, lastB;  // microseconds since boot (wraps after 71 min; differences stay right)
  uint32_t iatF, iatB, iatFlow;        // microseconds
};

Flow *active = nullptr, *spare = nullptr;
int activeCount = 0;
uint32_t notCounted = 0;
volatile bool syncRequested = false;
volatile int64_t syncTime = 0;
uint32_t myIp = 0;
volatile uint32_t dbg[7];   // packets seen in, out; dropped: not IPv4, not for this board, other protocol, fragment, short
portMUX_TYPE mux = portMUX_INITIALIZER_UNLOCKED;
netif_input_fn realInput = nullptr;
netif_linkoutput_fn realOutput = nullptr;
WiFiServer web(80);
WiFiUDP echoUdp, syncUdp;

static inline uint32_t hashKey(uint32_t peer, uint16_t a, uint16_t b, uint8_t p) {
  uint32_t h = peer * 2654435761u ^ (((uint32_t)a << 16) | b) * 2246822519u ^ p * 3266489917u;
  return h ^ (h >> 15);
}

// One packet: find its flow and update the counters (runs inside the network stack).
void countPacket(struct pbuf *p, bool incoming) {
  int64_t now64 = esp_timer_get_time();
  uint32_t now = (uint32_t)now64;
  uint8_t h[96];
  uint16_t len = pbuf_copy_partial(p, h, sizeof(h), 0);
  dbg[incoming ? 0 : 1]++;
  if (len < 34 || h[12] != 0x08 || h[13] != 0x00) { dbg[2]++; return; }  // IPv4 only
  int ihl = (h[14] & 0x0F) * 4;
  int l4 = 14 + ihl;
  uint32_t src, dst;
  memcpy(&src, h + 26, 4);
  memcpy(&dst, h + 30, 4);
  if ((incoming ? dst : src) != myIp) { dbg[3]++; return; }
  uint32_t peer = incoming ? src : dst;
  uint8_t proto = h[23];
  if (proto != 1 && proto != 6 && proto != 17) { dbg[4]++; return; }
  if ((h[20] & 0x1F) != 0 || h[21] != 0) { dbg[5]++; return; }  // skip later fragments
  uint16_t ipLen = (h[16] << 8) | h[17];

  uint16_t pa = 0, pb = 0;
  uint8_t flags = 0;
  int hdr = 8;                                              // UDP and ICMP
  if (proto == 1) {
    if (len < l4 + 2) { dbg[6]++; return; }
    uint8_t type = h[l4], code = h[l4 + 1];
    pa = (type == 0) ? 8 : type;                            // echo reply joins its request
    pb = (type == 0 || type == 8) ? 0 : code;
  } else {
    if (len < l4 + 4) { dbg[6]++; return; }
    uint16_t sport = (h[l4] << 8) | h[l4 + 1], dport = (h[l4 + 2] << 8) | h[l4 + 3];
    pa = incoming ? sport : dport;
    pb = incoming ? dport : sport;
    if (proto == 6) {
      if (len < l4 + 14) { dbg[6]++; return; }
      hdr = (h[l4 + 12] >> 4) * 4;
      flags = h[l4 + 13];
    }
  }
  int pay = (int)ipLen - ihl - hdr;
  if (pay < 0) pay = 0;

  if (incoming && proto == 17 && pb == SYNC_PORT) { syncTime = now64; syncRequested = true; }

  portENTER_CRITICAL(&mux);
  uint32_t i = hashKey(peer, pa, pb, proto) & (TABLE - 1);
  int probes = 0;
  while (active[i].used && !(active[i].peer == peer && active[i].pa == pa && active[i].pb == pb &&
                             active[i].proto == proto)) {
    i = (i + 1) & (TABLE - 1);
    if (++probes >= TABLE) { notCounted++; portEXIT_CRITICAL(&mux); return; }
  }
  Flow &f = active[i];
  if (!f.used) {
    f.used = 1; f.peer = peer; f.pa = pa; f.pb = pb; f.proto = proto;
    f.origIsPeer = incoming; f.first = now;
    activeCount++;
  }
  bool fwd = (incoming == (bool)f.origIsPeer);
  if (fwd && f.nF > 0) f.iatF += now - f.lastF;
  if (!fwd && f.nB > 0) f.iatB += now - f.lastB;
  if (f.nF + f.nB > 0) f.iatFlow += now - f.last;
  if (fwd) {
    f.nF++; f.hdrF += hdr; f.payF += pay; if (pay > 0) f.dataF++;
    if (f.hminF == 0 || hdr < f.hminF) f.hminF = hdr;
    if (hdr > f.hmaxF) f.hmaxF = hdr;
    if (flags & 0x08) f.pshF++;
    f.lastF = now;
  } else {
    f.nB++; f.hdrB += hdr; f.payB += pay; if (pay > 0) f.dataB++;
    if (f.hminB == 0 || hdr < f.hminB) f.hminB = hdr;
    if (hdr > f.hmaxB) f.hmaxB = hdr;
    if (flags & 0x08) f.pshB++;
    f.lastB = now;
  }
  if (flags & 0x01) f.fin++;
  if (flags & 0x02) f.syn++;
  if (flags & 0x04) f.rst++;
  if (flags & 0x10) f.ack++;
  f.last = now;
  portEXIT_CRITICAL(&mux);
}

err_t countIn(struct pbuf *p, struct netif *n) { countPacket(p, true); return realInput(p, n); }
err_t countOut(struct netif *n, struct pbuf *p) { countPacket(p, false); return realOutput(n, p); }

void installHooks() {
  esp_netif_t *sta = esp_netif_get_handle_from_ifkey("WIFI_STA_DEF");
  if (!sta) return;
  struct netif *n = (struct netif *)esp_netif_get_netif_impl(sta);
  if (!n || !n->input || !n->linkoutput || n->input == countIn) return;
  realInput = n->input; realOutput = n->linkoutput;
  n->input = countIn; n->linkoutput = countOut;
  Serial.println("# hooks installed");
}

// The 32 features, in the same order as in training (computed in double, stored as float).
void features(const Flow &f, float *x) {
  double nF = f.nF, nB = f.nB, n = nF + nB;
  double dur = (uint32_t)(f.last - f.first) / 1e6;
  double v[N_FEATURES] = {
    nF > 0 ? nB / nF : 0,
    (double)f.hdrF, (double)f.hminF, (double)f.hmaxF, (double)f.hdrB, (double)f.hminB, (double)f.hmaxB,
    (double)f.payF, nF > 0 ? f.payF / nF : 0, (double)f.payB, nB > 0 ? f.payB / nB : 0,
    (double)f.payF + f.payB, n > 0 ? ((double)f.payF + f.payB) / n : 0,
    (double)f.iatF, nF > 1 ? f.iatF / (nF - 1) : 0, (double)f.iatB, nB > 1 ? f.iatB / (nB - 1) : 0,
    (double)f.iatFlow, n > 1 ? f.iatFlow / (n - 1) : 0,
    dur > 0 ? nF / dur : 0, dur > 0 ? nB / dur : 0, dur > 0 ? n / dur : 0,
    nF - nB, (double)f.dataF - (double)f.dataB, nF, nB,
    (double)f.syn, (double)f.ack, (double)f.fin, (double)f.rst, (double)f.pshF, (double)f.pshB};
  for (int k = 0; k < N_FEATURES; k++) x[k] = (float)v[k];
}

String ip(uint32_t a) { return IPAddress(a).toString(); }

void setup() {
  Serial.begin(115200);
  delay(500);
  active = (Flow *)calloc(TABLE, sizeof(Flow));
  spare = (Flow *)calloc(TABLE, sizeof(Flow));
  if (!active || !spare) { Serial.println("# not enough memory"); while (true) delay(1000); }
  Serial.printf("# flow table: %d flows x %d bytes x 2 | free heap %lu | largest block %lu\n", TABLE, (int)sizeof(Flow),
                (unsigned long)ESP.getFreeHeap(), (unsigned long)ESP.getMaxAllocHeap());
  WiFi.mode(WIFI_STA);
  WiFi.setSleep(false);
  WiFi.begin(WIFI_NAME, WIFI_PASS);
  Serial.print("H,window,proto,orig_ip,orig_port,resp_ip,resp_port,dt_class");
  for (int k = 0; k < N_FEATURES; k++) Serial.printf(",%s", FEATURE_NAMES[k]);
  Serial.println();
}

void serveTests() {
  WiFiClient c = web.available();                 // tiny web server on port 80
  if (c) {
    uint32_t t = millis();
    while (c.connected() && millis() - t < 300) {
      String line = c.readStringUntil('\n');
      if (line == "\r" || line.length() == 0) break;
    }
    c.print("HTTP/1.0 200 OK\r\nContent-Length: 12\r\n\r\nhello farm!\n");
    c.stop();
  }
  int n = echoUdp.parsePacket();                  // UDP echo on port 5683
  if (n > 0) {
    uint8_t buf[256];
    int r = echoUdp.read(buf, sizeof(buf));
    echoUdp.beginPacket(echoUdp.remoteIP(), echoUdp.remotePort());
    echoUdp.write(buf, r);
    echoUdp.endPacket();
  }
  if (syncUdp.parsePacket() > 0) syncUdp.flush();  // sync packets are only read and dropped
}

void loop() {
  static bool started = false;
  static int64_t windowStart = 0;
  static int window = 0;

  if (WiFi.status() == WL_CONNECTED && !started) {
    myIp = (uint32_t)WiFi.localIP();
    installHooks();
    web.begin();
    echoUdp.begin(5683);
    syncUdp.begin(SYNC_PORT);
    windowStart = esp_timer_get_time();
    started = true;
    Serial.printf("# board IP %s | windows of 5 s start now\n", WiFi.localIP().toString().c_str());
  }
  if (!started) return;
  if (WiFi.status() == WL_CONNECTED) {          // the Wi-Fi driver can reset the hooks: check every time
    myIp = (uint32_t)WiFi.localIP();
    installHooks();
  }
  serveTests();

  int64_t now = esp_timer_get_time();
  bool sync = syncRequested;
  if (!sync && now - windowStart < WINDOW_US) return;

  // close the window: swap tables (the spare one is always empty)
  portENTER_CRITICAL(&mux);
  Flow *done = active;
  active = spare;
  spare = done;
  int n = activeCount;
  activeCount = 0;
  uint32_t lost = notCounted;
  notCounted = 0;
  int64_t st = syncTime;
  syncRequested = false;
  portEXIT_CRITICAL(&mux);

  // features and DT decision for every flow of the finished window
  float x[N_FEATURES];
  uint32_t cycles = 0;
  for (int i = 0; i < TABLE; i++) {
    Flow &f = done[i];
    if (!f.used) continue;
    uint32_t c0 = ESP.getCycleCount();
    features(f, x);
    int cls = predict_DT(x);
    cycles += ESP.getCycleCount() - c0;
    bool tcpudp = f.proto != 1;
    uint32_t oip = f.origIsPeer ? f.peer : myIp, rip = f.origIsPeer ? myIp : f.peer;
    uint16_t op = tcpudp ? (f.origIsPeer ? f.pa : f.pb) : f.pa;
    uint16_t rp = tcpudp ? (f.origIsPeer ? f.pb : f.pa) : f.pb;
    Serial.printf("F,%d,%u,%s,%u,%s,%u,%s", window, f.proto, ip(oip).c_str(), op, ip(rip).c_str(), rp,
                  CLASS_NAMES[cls]);
    for (int k = 0; k < N_FEATURES; k++) Serial.printf(",%.9g", x[k]);
    Serial.println();
  }
  Serial.printf("W,%d,%d,%lu,%lu,%.1f,%lld\n", window, n, (unsigned long)lost,
                (unsigned long)ESP.getFreeHeap(), cycles / (float)getCpuFrequencyMhz(), (long long)windowStart);
  memset(done, 0, TABLE * sizeof(Flow));          // ready for the next swap
  Serial.printf("D,seen in %lu out %lu | dropped: not IPv4 %lu, not this board %lu, other protocol %lu, fragment %lu, short %lu | board IP %s\n",
                (unsigned long)dbg[0], (unsigned long)dbg[1], (unsigned long)dbg[2], (unsigned long)dbg[3],
                (unsigned long)dbg[4], (unsigned long)dbg[5], (unsigned long)dbg[6], ip(myIp).c_str());
  for (int k = 0; k < 7; k++) dbg[k] = 0;

  if (sync) {
    windowStart = st;
    window = 0;
    Serial.printf("S,%lld\n", (long long)st);
  } else {
    windowStart += WINDOW_US;
    window++;
  }
}
