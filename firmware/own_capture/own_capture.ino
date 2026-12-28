// Recording sketch: live_pilot.ino with one change:
// up to 32 + 16 flows' features (F lines) per window instead of 2 + 2 (Serial stays at 115200).
// Live test: the TTGO computes the 32 Farm-Flow features of its own flows every 5 s
// (FlowMeter 047f297 rules) and runs the 4 models (DT, MLP, LGBM, XGB) on every flow.
// The Mac starts each run with a UDP "sync" packet to port 9999 (payload = run name); the board learns the
// Mac's address from it, restarts its windows, and sends normal MQTT sensor messages to the Mac every 2 s.
// Output per window: W line (counters, costs), C lines (decisions per model, per group), a few F lines.
// Group 0 = traffic from the Mac except the board's MQTT connection (attack candidates; the address is used only
// for labels, never as a feature). Group 1 = all other flows (the board's own MQTT traffic, other devices).

#include <WiFi.h>
#include <WiFiUdp.h>
#include "esp_netif.h"
#include "esp_netif_net_stack.h"
#include "lwip/netif.h"
#include "lwip/pbuf.h"
#include "esp_timer.h"
#include "secrets.h"      // WIFI_NAME, WIFI_PASS: private
#include "model_common.h"
#include "DT.h"
#include "MLP.h"
#include "LGBM.h"
#include "XGB.h"

const int64_t WINDOW_US = 5000000;      // 5 s, as Farm-Flow
const int MAIN_N = 1024;                // flows per window (power of 2)
const int SIDE_N = 256;                 // flows that arrive while a window is being processed
const int MAX_PROBES = 32;              // table search limit per packet (keeps the network task fast)
const uint16_t SYNC_PORT = 9999, MQTT_PORT = 1883;
// Recording: print the features of up to LOG_G0 flows from the Mac (table order = hash order,
// a pseudo-random sample) and up to LOG_G1 other flows (the board's own MQTT link) per window.
const int LOG_G0 = 32, LOG_G1 = 16;
const uint32_t PUBLISH_MS = 2000;

typedef int (*model_fn)(const float *);
model_fn MODELS[4] = {predict_DT, predict_MLP, predict_LGBM, predict_XGB};
const char *MODEL_NAMES[4] = {"DT", "MLP", "LGBM", "XGB"};

struct Flow {                           // 80 bytes
  uint32_t peer;                        // other side's IPv4 address
  uint16_t pa, pb;                      // TCP/UDP: peer port, my port | ICMP: type, code
  uint8_t proto, used, origIsPeer, hminF, hmaxF, hminB, hmaxB, pad;
  uint16_t nF, nB, dataF, dataB;
  uint16_t syn, ack, fin, rst, pshF, pshB;
  uint32_t hdrF, hdrB, payF, payB;
  uint32_t first, last, lastF, lastB;   // microseconds since boot (32-bit; differences stay right)
  uint32_t iatF, iatB, iatFlow;         // microseconds
};

Flow *mainT = nullptr, *sideT = nullptr;
volatile bool frozen = false;           // true while the loop reads mainT: new packets go to sideT
uint32_t lostPkts = 0, pktsIn = 0, pktsOut = 0;
volatile bool syncRequested = false;
volatile int64_t syncTime = 0;
volatile uint32_t ctrlIp = 0;           // the Mac (learned from the sync packet)
char syncName[33] = "";
uint32_t myIp = 0;
portMUX_TYPE mux = portMUX_INITIALIZER_UNLOCKED;
netif_input_fn realInput = nullptr;
netif_linkoutput_fn realOutput = nullptr;
WiFiServer web(80), mqttTrap(MQTT_PORT);
WiFiUDP syncUdp;
WiFiClient mq;
uint32_t mqttSent = 0, mqttFail = 0, lastPub = 0, lastTry = 0;
uint16_t msgNo = 0;

static inline uint32_t hashKey(uint32_t peer, uint16_t a, uint16_t b, uint8_t p) {
  uint32_t h = peer * 2654435761u ^ (((uint32_t)a << 16) | b) * 2246822519u ^ p * 3266489917u;
  return h ^ (h >> 15);
}

static Flow *findFlow(Flow *t, int n, uint32_t peer, uint16_t pa, uint16_t pb, uint8_t proto) {
  uint32_t i = hashKey(peer, pa, pb, proto) & (n - 1);
  for (int k = 0; k < MAX_PROBES; k++) {
    Flow &f = t[i];
    if (!f.used || (f.peer == peer && f.pa == pa && f.pb == pb && f.proto == proto)) return &f;
    i = (i + 1) & (n - 1);
  }
  return nullptr;                       // table too full: packet not counted
}

// One packet: find its flow and update the counters (runs inside the network task).
void countPacket(struct pbuf *p, bool incoming) {
  int64_t now64 = esp_timer_get_time();
  uint32_t now = (uint32_t)now64;
  uint8_t h[96];
  uint16_t len = pbuf_copy_partial(p, h, sizeof(h), 0);
  if (len < 34 || h[12] != 0x08 || h[13] != 0x00) return;    // IPv4 only
  int ihl = (h[14] & 0x0F) * 4, l4 = 14 + ihl;
  uint32_t src, dst;
  memcpy(&src, h + 26, 4);
  memcpy(&dst, h + 30, 4);
  if ((incoming ? dst : src) != myIp) return;
  uint32_t peer = incoming ? src : dst;
  uint8_t proto = h[23];
  if (proto != 1 && proto != 6 && proto != 17) return;
  if ((h[20] & 0x1F) != 0 || h[21] != 0) return;             // later fragments
  uint16_t ipLen = (h[16] << 8) | h[17];
  uint16_t pa = 0, pb = 0;
  uint8_t flags = 0;
  int hdr = 8;                                                 // UDP and ICMP
  if (proto == 1) {
    if (len < l4 + 2) return;
    uint8_t type = h[l4], code = h[l4 + 1];
    pa = (type == 0) ? 8 : type;                               // echo reply joins its request
    pb = (type == 0 || type == 8) ? 0 : code;
  } else {
    if (len < l4 + 4) return;
    uint16_t sport = (h[l4] << 8) | h[l4 + 1], dport = (h[l4 + 2] << 8) | h[l4 + 3];
    pa = incoming ? sport : dport;
    pb = incoming ? dport : sport;
    if (proto == 6) {
      if (len < l4 + 14) return;
      hdr = (h[l4 + 12] >> 4) * 4;
      flags = h[l4 + 13];
    }
  }
  int pay = (int)ipLen - ihl - hdr;
  if (pay < 0) pay = 0;

  portENTER_CRITICAL(&mux);
  if (incoming) pktsIn++; else pktsOut++;
  if (incoming && proto == 17 && pb == SYNC_PORT) {           // sync packet from the Mac
    syncTime = now64; syncRequested = true; ctrlIp = src;
    int n = len - (l4 + 8);
    if (n > 32) n = 32;
    if (n < 0) n = 0;
    for (int k = 0; k < n; k++) { char c = h[l4 + 8 + k]; syncName[k] = (c >= 32 && c < 127 && c != ',') ? c : '_'; }
    syncName[n] = 0;
  }
  Flow *f = frozen ? findFlow(sideT, SIDE_N, peer, pa, pb, proto) : findFlow(mainT, MAIN_N, peer, pa, pb, proto);
  if (!f) { lostPkts++; portEXIT_CRITICAL(&mux); return; }
  if (!f->used) {
    memset(f, 0, sizeof(Flow));
    f->used = 1; f->peer = peer; f->pa = pa; f->pb = pb; f->proto = proto;
    f->origIsPeer = incoming; f->first = now;
  }
  bool fwd = (incoming == (bool)f->origIsPeer);
  if (fwd && f->nF > 0) f->iatF += now - f->lastF;
  if (!fwd && f->nB > 0) f->iatB += now - f->lastB;
  if (f->nF + f->nB > 0) f->iatFlow += now - f->last;
  if (fwd) {
    if (f->nF < 65535) f->nF++;
    f->hdrF += hdr; f->payF += pay; if (pay > 0 && f->dataF < 65535) f->dataF++;
    if (f->hminF == 0 || hdr < f->hminF) f->hminF = hdr;
    if (hdr > f->hmaxF) f->hmaxF = hdr;
    if (flags & 0x08) f->pshF++;
    f->lastF = now;
  } else {
    if (f->nB < 65535) f->nB++;
    f->hdrB += hdr; f->payB += pay; if (pay > 0 && f->dataB < 65535) f->dataB++;
    if (f->hminB == 0 || hdr < f->hminB) f->hminB = hdr;
    if (hdr > f->hmaxB) f->hmaxB = hdr;
    if (flags & 0x08) f->pshB++;
    f->lastB = now;
  }
  if (flags & 0x01) f->fin++;
  if (flags & 0x02) f->syn++;
  if (flags & 0x04) f->rst++;
  if (flags & 0x10) f->ack++;
  f->last = now;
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

// The 32 features, same order and rules as in training (see feature_parity).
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

// Minimal MQTT 3.1.1 client (CONNECT + PUBLISH QoS 0): normal "sensor" traffic to the broker on the Mac.
void mqttConnect() {
  if (!mq.connect(IPAddress(ctrlIp), MQTT_PORT, 500)) return;
  const char *id = "ttgo-greenhouse-1";
  uint8_t pkt[48];
  int idl = strlen(id), k = 0;
  pkt[k++] = 0x10; pkt[k++] = 12 + idl;
  const uint8_t vh[10] = {0, 4, 'M', 'Q', 'T', 'T', 4, 0x02, 0, 60};
  memcpy(pkt + k, vh, 10); k += 10;
  pkt[k++] = 0; pkt[k++] = idl; memcpy(pkt + k, id, idl); k += idl;
  mq.write(pkt, k);
}

void mqttPublish() {
  char msg[64];
  int ml = snprintf(msg, sizeof(msg), "{\"n\":%u,\"temp\":%.1f,\"hum\":%u}", msgNo, 22.0 + (msgNo % 10) * 0.1, 55 + msgNo % 5);
  msgNo++;
  const char *topic = "farm/greenhouse1/ttgo";
  int tl = strlen(topic), k = 0;
  uint8_t pkt[128];
  pkt[k++] = 0x30; pkt[k++] = 2 + tl + ml; pkt[k++] = 0; pkt[k++] = tl;
  memcpy(pkt + k, topic, tl); k += tl; memcpy(pkt + k, msg, ml); k += ml;
  if (mq.write(pkt, k) == (size_t)k) mqttSent++; else mqttFail++;
}

void services() {
  WiFiClient c = web.available();              // tiny web server (HTTP flood target)
  if (c) {
    uint32_t t = millis();
    while (c.connected() && millis() - t < 100) {
      String line = c.readStringUntil('\n');
      if (line == "\r" || line.length() == 0) break;
    }
    c.print("HTTP/1.0 200 OK\r\nContent-Length: 12\r\n\r\nhello farm!\n");
    c.stop();
  }
  WiFiClient m = mqttTrap.available();         // port 1883 open, like the broker in Farm-Flow
  if (m) m.stop();
  if (syncUdp.parsePacket() > 0) syncUdp.flush();
  if (ctrlIp == 0) return;                     // MQTT starts after the first sync
  while (mq.available()) mq.read();            // drop broker answers (CONNACK)
  if (millis() - lastPub >= PUBLISH_MS) {
    lastPub = millis();
    if (mq.connected()) mqttPublish(); else mqttFail++;
  }
  if (!mq.connected() && millis() - lastTry > 3000) { lastTry = millis(); mqttConnect(); }
}

void setup() {
  Serial.begin(115200);                 // at 230400 some lines were garbled
  delay(500);
  mainT = (Flow *)calloc(MAIN_N, sizeof(Flow));
  sideT = (Flow *)calloc(SIDE_N, sizeof(Flow));
  if (!mainT || !sideT) { Serial.println("# not enough memory"); while (true) delay(1000); }
  Serial.printf("# own capture | flow tables %d + %d x %d bytes | free heap %lu | largest block %lu\n", MAIN_N, SIDE_N,
                (int)sizeof(Flow), (unsigned long)ESP.getFreeHeap(), (unsigned long)ESP.getMaxAllocHeap());
  WiFi.mode(WIFI_STA);
  WiFi.setSleep(false);
  WiFi.begin(WIFI_NAME, WIFI_PASS);
  Serial.println("# W,run,window,flows,lost_pkts,pkts_in,pkts_out,free_heap,min_free_heap,feat_us,DT_us,MLP_us,LGBM_us,XGB_us,mqtt_sent,mqtt_fail");
  Serial.print("# C,run,window,model,group");
  for (int c = 0; c < N_CLASSES; c++) Serial.printf(",%s", CLASS_NAMES[c]);
  Serial.println();
}

void loop() {
  static bool started = false;
  static int64_t windowStart = 0;
  static int window = 0, run = 0;

  if (WiFi.status() == WL_CONNECTED) {
    myIp = (uint32_t)WiFi.localIP();
    installHooks();
    if (!started) {
      web.begin(); mqttTrap.begin(); syncUdp.begin(SYNC_PORT);
      windowStart = esp_timer_get_time(); started = true;
      Serial.printf("# board IP %s | waiting for a sync packet from the Mac (UDP port 9999)\n", WiFi.localIP().toString().c_str());
    }
  }
  if (!started) return;
  services();

  int64_t now = esp_timer_get_time();
  bool sync = syncRequested;
  if (!sync && now - windowStart < WINDOW_US) return;

  // close the window: freeze the main table; packets arriving now go to the side table
  portENTER_CRITICAL(&mux);
  frozen = true;
  uint32_t lost = lostPkts, pin = pktsIn, pout = pktsOut;
  lostPkts = pktsIn = pktsOut = 0;
  int64_t st = syncTime;
  syncRequested = false;
  char name[33];
  memcpy(name, syncName, sizeof(name));
  uint32_t ctrl = ctrlIp;
  portEXIT_CRITICAL(&mux);

  // features + 4 models for every flow of the finished window
  static uint16_t counts[4][2][N_CLASSES];
  memset(counts, 0, sizeof(counts));
  uint32_t cyc[5] = {0, 0, 0, 0, 0};
  int flows = 0, shown[2] = {0, 0};
  float x[N_FEATURES];
  for (int i = 0; i < MAIN_N; i++) {
    Flow &f = mainT[i];
    if (!f.used) continue;
    if (f.proto == 17 && f.pb == SYNC_PORT && f.origIsPeer) continue;   // sync packets are not traffic
    flows++;
    // group 0 = traffic from the Mac, except the board's own MQTT connection to the broker on the Mac
    // (a long flow: in some windows its first packet is the broker's, so "who sent first" is not enough)
    int g = (f.peer == ctrl && !(f.proto == 6 && f.pa == MQTT_PORT)) ? 0 : 1;
    uint32_t c0 = ESP.getCycleCount();
    features(f, x);
    cyc[0] += ESP.getCycleCount() - c0;
    int cls[4];
    for (int m = 0; m < 4; m++) {
      c0 = ESP.getCycleCount();
      cls[m] = MODELS[m](x);
      cyc[m + 1] += ESP.getCycleCount() - c0;
      counts[m][g][cls[m]]++;
    }
    if (shown[g] < (g == 0 ? LOG_G0 : LOG_G1)) {   // logged flows are saved for analysis
      shown[g]++;
      uint32_t oip = f.origIsPeer ? f.peer : myIp, rip = f.origIsPeer ? myIp : f.peer;
      bool tu = f.proto != 1;
      uint16_t op = tu ? (f.origIsPeer ? f.pa : f.pb) : f.pa, rp = tu ? (f.origIsPeer ? f.pb : f.pa) : f.pb;
      Serial.printf("F,%d,%d,%d,%u,%s,%u,%s,%u,%s,%s,%s,%s", run, window, g, f.proto, ip(oip).c_str(), op, ip(rip).c_str(), rp,
                    CLASS_NAMES[cls[0]], CLASS_NAMES[cls[1]], CLASS_NAMES[cls[2]], CLASS_NAMES[cls[3]]);
      for (int k = 0; k < N_FEATURES; k++) Serial.printf(",%.9g", x[k]);
      Serial.println();
    }
  }
  memset(mainT, 0, MAIN_N * sizeof(Flow));

  // move the flows that arrived meanwhile into the main table, then unfreeze
  portENTER_CRITICAL(&mux);
  for (int i = 0; i < SIDE_N; i++) {
    if (!sideT[i].used) continue;
    Flow *d = findFlow(mainT, MAIN_N, sideT[i].peer, sideT[i].pa, sideT[i].pb, sideT[i].proto);
    if (d) *d = sideT[i];
    sideT[i].used = 0;
  }
  frozen = false;
  portEXIT_CRITICAL(&mux);

  float mhz = getCpuFrequencyMhz();
  Serial.printf("W,%d,%d,%d,%lu,%lu,%lu,%lu,%lu,%.0f,%.0f,%.0f,%.0f,%.0f,%lu,%lu\n", run, window, flows, (unsigned long)lost,
                (unsigned long)pin, (unsigned long)pout, (unsigned long)ESP.getFreeHeap(), (unsigned long)ESP.getMinFreeHeap(),
                cyc[0] / mhz, cyc[1] / mhz, cyc[2] / mhz, cyc[3] / mhz, cyc[4] / mhz, (unsigned long)mqttSent, (unsigned long)mqttFail);
  mqttSent = mqttFail = 0;
  for (int m = 0; m < 4; m++)
    for (int g = 0; g < 2; g++) {
      int tot = 0;
      for (int c = 0; c < N_CLASSES; c++) tot += counts[m][g][c];
      if (tot == 0) continue;
      Serial.printf("C,%d,%d,%s,%d", run, window, MODEL_NAMES[m], g);
      for (int c = 0; c < N_CLASSES; c++) Serial.printf(",%u", counts[m][g][c]);
      Serial.println();
    }

  if (sync) {
    run++;
    windowStart = st;
    window = 0;
    Serial.printf("S,%d,%lld,%s,%s\n", run, (long long)st, name, ip(ctrl).c_str());
  } else {
    windowStart += WINDOW_US;
    window++;
  }
}
