#!/data/data/com.termux/files/usr/bin/bash
# Install Revoke ALL (semua chain) - jalanin SEKALI saja: bash install.sh
set -e
echo "== Install python (kalau belum ada) =="
pkg update -y
pkg install -y python
echo
echo "== Tes internal tool =="
python revoke_all.py --selftest
echo
echo "Install selesai. Isi chain.txt + privatekey.txt, lalu jalanin: bash run.sh"
