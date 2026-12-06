#!/data/data/com.termux/files/usr/bin/bash
# update.sh - ambil versi terbaru revoke_all.py dari repo GitHub.
# File pribadi kamu (privatekey.txt, chain.txt, sponsor.txt) TIDAK disentuh.
set -e
cd "$(dirname "$0")"
URL="https://raw.githubusercontent.com/jemboods/revoke-7702-termux/main/revoke_all.py"
echo "Mengunduh versi terbaru dari GitHub..."
if command -v curl >/dev/null 2>&1; then
  curl -fsSL "$URL" -o revoke_all.py.new
elif command -v wget >/dev/null 2>&1; then
  wget -q "$URL" -O revoke_all.py.new
else
  python3 -c "import urllib.request,sys; urllib.request.urlretrieve(sys.argv[1], 'revoke_all.py.new')" "$URL"
fi
python3 -m py_compile revoke_all.py.new
mv revoke_all.py.new revoke_all.py
python3 revoke_all.py --selftest
echo "Update selesai. privatekey.txt / chain.txt / sponsor.txt kamu TIDAK berubah."
