// DT: input 32 floats in feature order, output class index
#pragma once
#include <stdint.h>
#include <math.h>
static const int16_t DT_feat[33] = {22, 0, 2, 3, 6, -1, -1, 26, -1, -1, 27, 14, -1, -1, 19, -1, -1, 3, 5, 2, -1, -1, 3, -1, -1, 31, 0, -1, -1, 28, -1, -1, -1};
static const float DT_thr[33] = {1072.0f, 0.0384614989f, 22.0f, 14.0f, 10.0f, 1.0f, 1.0f, 0.5f, 1.0f, 1.0f, 0.5f, 1054685.5f, 1.0f, 1.0f, 1181.0874f, 1.0f, 1.0f, 28.0f, 22.0f, 22.0f, 1.0f, 1.0f, 22.0f, 1.0f, 1.0f, 1.5f, 0.354166478f, 1.0f, 1.0f, 0.5f, 1.0f, 1.0f, 1.0f};
static const int16_t DT_left[33] = {1, 2, 3, 4, 5, -1, -1, 8, -1, -1, 11, 12, -1, -1, 15, -1, -1, 18, 19, 20, -1, -1, 23, -1, -1, 26, 27, -1, -1, 30, -1, -1, -1};
static const int16_t DT_right[33] = {32, 17, 10, 7, 6, -1, -1, 9, -1, -1, 14, 13, -1, -1, 16, -1, -1, 25, 22, 21, -1, -1, 24, -1, -1, 29, 28, -1, -1, 31, -1, -1, -1};
static const uint8_t DT_cls[33] = {0, 0, 0, 0, 0, 6, 2, 0, 5, 5, 0, 0, 4, 4, 0, 0, 4, 0, 0, 0, 3, 4, 0, 2, 3, 0, 0, 0, 0, 0, 3, 0, 1};
static const int16_t DT_root[1] = {0};
static const float DT_bias[7] = {0.0f, 0.0f, 0.0f, 0.0f, 0.0f, 0.0f, 0.0f};
static inline int predict_DT(const float *x) {
    float s[7];
    for (int c = 0; c < 7; c++) s[c] = DT_bias[c];
    for (int t = 0; t < 1; t++) {
        int n = DT_root[t];
        while (DT_feat[n] >= 0)
            n = (x[DT_feat[n]] <= DT_thr[n]) ? DT_left[n] : DT_right[n];
        s[DT_cls[n]] += DT_thr[n];
    }
    int best = 0;
    for (int c = 1; c < 7; c++) if (s[c] > s[best]) best = c;
    return best;
}
