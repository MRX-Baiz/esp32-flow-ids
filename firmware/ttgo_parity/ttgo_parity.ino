// TTGO parity and timing test
// Runs the 4 board models on 1,814 test flows stored in flash.
// Checks the answers against Python and measures time per decision with the CPU cycle counter.
// Wi-Fi is off in this test: inference only.

#include "model_common.h"
#include "DT.h"
#include "MLP.h"
#include "LGBM.h"
#include "XGB.h"
#include "parity_data.h"
#include "esp_timer.h"

typedef int (*model_fn)(const float *);
const char *MODEL_NAMES[4] = {"DT", "MLP", "LGBM", "XGB"};
model_fn MODELS[4] = {predict_DT, predict_MLP, predict_LGBM, predict_XGB};
const int REPS = 5;
static uint32_t cyc[PARITY_N];

int cmp_u32(const void *a, const void *b) {
  uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;
  return (x > y) - (x < y);
}

void setup() {
  Serial.begin(115200);
  delay(2000);
  unsigned long mhz = getCpuFrequencyMhz();
  Serial.printf("\n=== TTGO parity test | CPU %lu MHz | flows %d | repetitions %d\n", mhz, PARITY_N, REPS);
  Serial.printf("free heap at start: %lu bytes | min free heap: %lu bytes\n",
                (unsigned long)ESP.getFreeHeap(), (unsigned long)ESP.getMinFreeHeap());

  // cost of reading the cycle counter twice (subtracted from every measurement)
  uint32_t overhead = 0xFFFFFFFF;
  for (int i = 0; i < 1000; i++) {
    uint32_t a = ESP.getCycleCount();
    uint32_t b = ESP.getCycleCount();
    if (b - a < overhead) overhead = b - a;
  }
  Serial.printf("timer overhead: %lu cycles\n", (unsigned long)overhead);

  float x[N_FEATURES];
  for (int m = 0; m < 4; m++) {
    int same = 0, first_bad = -1;
    uint64_t total = 0;
    uint32_t worst = 0;
    int64_t pass_us = 0;
    for (int rep = 0; rep < REPS; rep++) {
      int64_t w0 = esp_timer_get_time();
      for (int r = 0; r < PARITY_N; r++) {
        memcpy(x, PARITY_X[r], sizeof(x));
        uint32_t t0 = ESP.getCycleCount();
        int p = MODELS[m](x);
        uint32_t t1 = ESP.getCycleCount();
        uint32_t c = (t1 - t0 > overhead) ? (t1 - t0 - overhead) : 0;
        total += c;
        if (c > worst) worst = c;
        if (rep == REPS - 1) cyc[r] = c;
        if (rep == 0) {
          if (p == PARITY_PY[r][m]) same++;
          else if (first_bad < 0) first_bad = r;
        }
      }
      if (rep == REPS - 1) pass_us = esp_timer_get_time() - w0;
    }
    qsort(cyc, PARITY_N, sizeof(uint32_t), cmp_u32);
    float to_us = 1.0f / (float)mhz;
    Serial.printf("%-5s same as Python: %d/%d (%.2f%%) | per decision: mean %.2f us, median %.2f us, p99 %.2f us, max %.2f us | one pass %lld us\n",
                  MODEL_NAMES[m], same, PARITY_N, 100.0f * same / PARITY_N,
                  (float)total / (REPS * PARITY_N) * to_us, cyc[PARITY_N / 2] * to_us,
                  cyc[(PARITY_N * 99) / 100] * to_us, worst * to_us, (long long)pass_us);
    if (first_bad >= 0)
      Serial.printf("      first different flow: row %d, board says %s, Python says %s\n", first_bad,
                    CLASS_NAMES[MODELS[m](PARITY_X[first_bad])], CLASS_NAMES[PARITY_PY[first_bad][m]]);
  }
  Serial.printf("free heap at end: %lu bytes | min free heap: %lu bytes\n",
                (unsigned long)ESP.getFreeHeap(), (unsigned long)ESP.getMinFreeHeap());
  Serial.println("=== done");
}

void loop() {}
