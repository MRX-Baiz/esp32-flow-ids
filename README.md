# Flow-based intrusion detection on an ESP32

Code to build a flow table from the Farm-Flow recordings, train small intrusion detectors, run them on a
TTGO LoRa32 (ESP32) that computes the flow features itself, and test the board under attack.

## Contents

| Folder | What is in it |
|---|---|
| `notebooks/` | Google Colab notebooks, numbered in the order to run them |
| `scripts/` | Audit of the published Farm-Flow CSV files |
| `firmware/ttgo_parity/` | Checks the models on the board against Python and times them |
| `firmware/feature_parity/` | Board computes the features; compared with Zeek and FlowMeter |
| `firmware/live_pilot/` | Live detection sketch, attack script, logs of the live runs |
| `firmware/own_capture/` | Same sketch, recording more flows per window |
| `figures/` | Figures drawn from the live-run logs |

## Data

The dataset is not included. Download `farm-flow.zip` from
[Zenodo record 10964648](https://zenodo.org/records/10964648) (CC BY 4.0; Ferreira et al., 2025,
doi:10.1016/j.compeleceng.2024.109892) and put it in `data/` inside your project folder on Google Drive.
`firmware/ttgo_parity/parity_data.h` holds features of 1,814 flows derived from this dataset.

The notebooks expect the project folder `/content/drive/MyDrive/esp32-flow-ids`. Change the path in the code if yours differs.

## Run order

1. `0_feature_definitions` (optional)
2. `1_build_data` installs Zeek 7.0 and zeek-flowmeter and builds the flow table
3. `2_label_flows`
4. `3_train_models`
5. `4_export_to_c`
6. `5_feature_parity`
7. `6_live_analysis`

The notebooks were tidied (comments, paths, layout) after the runs and have not been run again since.
Library versions are not pinned.

## Board

TTGO LoRa32 V2.1, Arduino IDE, ESP32 core 3.3.10. Upload at 115200 baud.
For `live_pilot` and `own_capture`, copy `secrets.h.example` to `secrets.h` and set your network.

## Live test

`firmware/live_pilot/live_attacks.py` sends floods and scans. Use it only against a device you own, on an
isolated network. It needs `nmap` and `slowhttptest`.

## Licence

The code is under the MIT licence (see `LICENSE`). The licence does not cover Farm-Flow data or files
derived from it, such as `firmware/ttgo_parity/parity_data.h`: those keep the dataset's CC BY 4.0 licence.
