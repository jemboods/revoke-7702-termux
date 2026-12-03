#!/data/data/com.termux/files/usr/bin/bash
# Install Revoke EIP-7702 di Termux — jalankan sekali saja: bash install.sh
# Tool ini Python murni tanpa library tambahan, jadi cukup install Python.
set -e
echo "== Update Termux =="
pkg update -y
echo "== Install Python =="
pkg install -y python
echo "== Tes tool =="
cd "$(dirname "$0")"
python revoke_7702.py --selftest
echo ""
echo "SELESAI. Isi chain.txt + privatekey.txt, lalu jalanin:  bash run.sh"
