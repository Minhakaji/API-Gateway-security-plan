#!/usr/bin/env bash
# Tải bộ dữ liệu HTTP CSIC 2010 (bản sao công khai trên GitHub) vào data/raw/.
# Nguồn gốc: Spanish National Research Council (CSIC), https://www.isi.csic.es/dataset/
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d)"
git clone --depth 1 https://github.com/Monkey-D-Groot/Machine-Learning-on-CSIC-2010.git "$TMP/csic"
mkdir -p "$ROOT/data/raw"
cp "$TMP/csic/normalTrafficTraining.txt" "$TMP/csic/anomalousTrafficTest.txt" "$ROOT/data/raw/"
rm -rf "$TMP"
echo "Đã tải CSIC 2010 vào $ROOT/data/raw/"
