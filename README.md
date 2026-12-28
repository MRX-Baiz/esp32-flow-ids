# Flow-based intrusion detection on an ESP32

Code to build a flow table from the Farm-Flow recordings, train small intrusion detectors, run them on a
TTGO LoRa32 (ESP32) that computes the flow features itself, and test the board under attack.

## Contents

| Folder | What is in it |
|---|---|
| `notebooks/` | Google Colab notebooks, numbered in the order to run them |
| `scripts/` | Audit of the published Farm-Flow CSV files |
| `firmware/ttgo_parity/` | Checks the models on the board against Python and times them |
| `firmware/feature_parity/` | The board computes the features; compared with a laptop capture |
| `firmware/live_pilot/` | Live detection sketch, attack script, and the logs of the live runs |
| `firmware/own_capture/` | Same sketch, printing more flows per window (used for the repeated runs) |
| `figures/` | Figures drawn from the live-run logs |

## Data

The dataset is not included. Download `farm-flow.zip` from
[Zenodo record 10964648](https://zenodo.org/records/10964648) (CC BY 4.0; Ferreira et al., 2025,
doi:10.1016/j.compeleceng.2024.109892). The expected file has MD5 `deb59838482c4ebbdb9fd3a78f69ec82`.
`firmware/ttgo_parity/parity_data.h` holds features of 1,814 flows derived from this dataset.

## Versions used

| Part | Version |
|---|---|
| Google Colab | Ubuntu 24.04, Python 3.13.18, pandas 2.2.3, matplotlib 3.10.0 |
| Flow extraction | Zeek 7.0.11, zeek-flowmeter commit `047f297` |
| Board | TTGO LoRa32 V2.1, ESP32 Arduino core 3.3.10 |
| Live test | mosquitto 2.0.21, nmap 7.993, slowhttptest 1.10.0 |

The versions of numpy, scikit-learn, xgboost, lightgbm, joblib, pyarrow and dpkt were not recorded.

## Check the included results (no board needed)

These need only Python 3.

```bash
cd firmware/feature_parity
python3 compare_counts.py parity_test3.pcap board_log_2026-12-13_1408.csv
```

```bash
cd firmware/live_pilot
python3 analyze_pilot.py board_log_2026-12-16_0125.txt attack_log_2026-12-16_0125.csv
```

```bash
cd firmware/live_pilot
python3 extract_own_capture.py board_log_2026-12-16_0125.txt attack_log_2026-12-16_0125.csv
```

The first prints, for each flow, whether the board and the capture agree. The second prints the live detection
results. The third rebuilds `own_capture_flows_2026-12-16_0125.csv`.

## Notebooks (Google Colab)

1. In Google Drive, create the folder `MyDrive/esp32-flow-ids`. Use another path only if you also change it in the code.
2. Put `farm-flow.zip` in its `data/` folder.
3. For notebook 5, put `parity_test3.pcap` and `board_log_2026-12-13_1408.csv` (from `firmware/feature_parity/`)
   in a `parity/` folder.
4. For notebook 6, put the logs from `firmware/live_pilot/` in a `live/` folder.
5. Run each notebook from top to bottom, in this order.

| Notebook | Needs | Saves |
|---|---|---|
| `0_feature_definitions` (optional) | the zip | nothing |
| `1_build_data` | the zip | `data/flows_by_folder/` |
| `2_label_flows` | step 1 | `data/flows_labelled/` |
| `3_train_models` | step 2 | `data/*.parquet`, `data/parity_set_v1.csv`, `results/`, `models/` |
| `4_export_to_c` | step 3 | `c_models/`, `board_parity/` |
| `5_feature_parity` | step 2, `parity/` | `parity/parity_pairs_v1.csv` |
| `6_live_analysis` | step 2, `live/` | `results/`, `figures/` |

Notebook 1 installs Zeek and FlowMeter itself.

## Board setup

1. In the Arduino IDE, install "esp32 by Espressif Systems", version 3.3.10.
2. Select the TTGO LoRa32 board, open a sketch from `firmware/`, and upload at 115200 baud.
3. Open the serial monitor at 115200 baud.

## Model check on the board

Upload `firmware/ttgo_parity`. It needs no Wi-Fi and prints how many of the 1,814 answers match Python, with the
time per decision.

## Feature check

1. Set your Wi-Fi name and password at the top of `feature_parity.ino`, upload it, and note the board's IP address.
2. On the laptop, capture the traffic, for example `sudo tcpdump -i en0 -w parity.pcap host <board-ip>`.
3. Run `python3 parity_traffic.py <board-ip>` and save the serial output to a `.csv` file.
4. Compare with `compare_counts.py`, or with Zeek and FlowMeter in notebook 5 (change the two file names there).

## Live test

Use this only against a device you own, on an isolated network where nothing else is connected.
`live_attacks.py` and `log_serial.py` were written for macOS; `live_attacks.py` uses the interface `en0`.
Install `mosquitto`, `nmap` and `slowhttptest`.

1. Copy `secrets.h.example` to `secrets.h`, set your network, and upload the sketch (`live_pilot` for a single
   pass, `own_capture` for the repeated runs). Note the board's IP address, then close the serial monitor.
2. In `firmware/live_pilot/`, start the broker: `mosquitto -c mosquitto_test.conf -v 2>&1 | tee broker_log.txt`
3. In a second terminal, record the board: `python3 log_serial.py`
4. In a third terminal, start the attacks: `sudo python3 live_attacks.py <board-ip>`
   (add `phase2` for 5 repeats of the 6 attacks).
5. Analyse with `analyze_pilot.py`. Notebook 6 lists the included log file names; change them for new runs.

## Audit of the published files

```bash
python3 scripts/audit_farmflow.py --data path/to/Datasets/Farm-Flows.csv --out audit_output --quick-score
```

Needs numpy, pandas and scikit-learn.

## Limits

- The notebooks were tidied (comments, paths, layout) after the runs and have not been run again since.
- Some library versions were not recorded, so numbers may differ slightly on newer versions.

## Citation

See `CITATION.cff`, or use "Cite this repository" on GitHub.

## Licence

The code is under the MIT licence (see `LICENSE`). The licence does not cover Farm-Flow data or files
derived from it, such as `firmware/ttgo_parity/parity_data.h`: those keep the dataset's CC BY 4.0 licence.
