# Revoke EIP-7702 — Termux (Python)

---

# 🇮🇩 Bahasa Indonesia

Tool untuk mencabut **delegasi EIP-7702** (tempelan kode smart account) dari wallet EOA, jalan di **Termux** (Android). Ini pembangunan ulang versi Python dari tool lama `revoke-7702-base` (Node/viem).

- **Bulk** — banyak wallet sekaligus, satu private key per baris
- **Tanpa library tambahan** — Python standard library saja (keccak-256, ECDSA secp256k1, RLP, dan tanda tangan transaksi tipe-4 ditulis sendiri di dalam script), jadi **tidak perlu `pip install` apa pun**
- **Config dari file** — chain di `chain.txt`, private key di `privatekey.txt`, tidak ditanya-tanya di layar
- **Aman** — tidak ada transaksi sebelum kamu ketik `REVOKE`; setelah tiap transaksi, tool mengecek ulang kode wallet sampai benar-benar bersih

> Ini revoke **delegasi EIP-7702**, bukan revoke allowance token ERC-20. Dua hal yang berbeda.

## Apa itu delegasi EIP-7702?

Sejak upgrade Pectra, wallet biasa (EOA) bisa "menempelkan" kode smart account dari kontrak delegate — misalnya untuk batch transaction atau gas sponsorship dari dApp tertentu. Wallet yang terdelegasi kodenya diawali `0xef0100` + alamat delegate. Selama tempelan itu ada, eksekusi wallet kamu mengikuti logika kontrak delegate itu. Revoke = membersihkan tempelan itu dengan authorization baru yang menunjuk alamat nol, sehingga wallet kembali polos seperti EOA biasa.

## Cara Install di Termux

### 1. Install Termux

Install Termux dari sumber resminya (jangan dari Play Store — versi Play Store sudah tidak dirawat):

- Situs resmi: [termux.dev](https://termux.dev/en/)
- F-Droid: [f-droid.org/en/packages/com.termux](https://f-droid.org/en/packages/com.termux/)
- GitHub (APK resmi): [github.com/termux/termux-app/releases](https://github.com/termux/termux-app/releases)

### 2. Buka Termux, update paketnya dulu (dari nol banget)

Begitu Termux pertama kali dibuka, jalankan ini satu-satu:

```
pkg update -y
```

```
pkg upgrade -y
```

Kalau di tengah muncul pertanyaan pilihan (Y/n atau pilihan file konfigurasi), tekan Enter saja / pilih default.

Catatan: `pkg` itu pembungkus `apt` di Termux, jadi perintah ini sama dengan `apt update` dan `apt upgrade`. Pakai salah satu saja, hasilnya sama.

### 3. Install paket yang dibutuhkan

```
pkg install -y python git nano unzip
```

- `python` — buat jalanin tool-nya
- `git` — buat clone repo ini
- `nano` — buat edit `chain.txt` dan `privatekey.txt`
- `unzip` — buat buka file ZIP (kalau kamu pakai cara ZIP di langkah berikutnya)

### 4. Ambil file tool-nya

Cara clone dari GitHub, langsung di Termux:

```
git clone https://github.com/jemboods/revoke-7702-termux.git
```

```
cd revoke-7702-termux
```

Atau kalau kamu dapat file ZIP-nya: unzip di folder Download, lalu dari Termux:

```
termux-setup-storage
```

```
cd ~/storage/downloads/revoke-7702-termux
```

### 5. Jalankan script install (sekali saja)

```
bash install.sh
```

Script ini menginstall Python (kalau belum ada) dan menjalankan tes internal tool. Kalau muncul tulisan `SELFTEST OK`, tool sehat — tesnya memverifikasi hitungan keccak, tanda tangan authorization EIP-7702, dan transaksi tipe-4 secara kriptografis (ecrecover).

### 6. Isi `chain.txt`

```
nano chain.txt
```

Isinya (default sudah Base, sama seperti tool lama):

```
RPC_URL=https://base-rpc.publicnode.com
CHAIN_ID=8453
```

Chain lain boleh diganti (harus yang sudah support EIP-7702). Tool berhenti sendiri kalau RPC ternyata nyambung ke chain yang beda dari `CHAIN_ID`. Simpan di nano: `Ctrl+X`, lalu `Y`, lalu Enter.

### 7. Isi `privatekey.txt`

```
nano privatekey.txt
```

Hapus baris contohnya, lalu isi private key kamu — **satu private key per baris**. Banyak baris = banyak wallet diproses sekaligus (bulk). Simpan: `Ctrl+X`, `Y`, Enter.

> ⚠️ **PERINGATAN:** file ini sama dengan kunci wallet kamu. Isi hanya di HP kamu sendiri. Jangan kirim file ini atau isinya ke siapa pun lewat chat, email, atau cloud. Jangan screenshot. File `privatekey.txt` di repo ini hanya berisi komentar contoh — key asli tidak pernah ikut ter-upload.

### 8. Jalankan

```
bash run.sh
```

## Cara Pakai

1. Tool membaca `chain.txt`, konek ke RPC, dan mengecek `CHAIN_ID` cocok.
2. Untuk tiap wallet dari `privatekey.txt`, tool menampilkan alamat, saldo gas, dan statusnya:
   - `TERDELEGASI ke <alamat delegate>` — wallet masih ada tempelan delegasi
   - `polos` — tidak ada delegasi, dilewati otomatis
3. Kalau tidak ada yang terdelegasi, tool berhenti dengan pesan aman.
4. Pilih yang mau direvoke: ketik `all` untuk semua, atau nomor dipisah koma (contoh `1,3`), atau Enter kosong untuk batal.
5. Tool menampilkan ringkasan (chain + jumlah wallet). Ketik persis **`REVOKE`** (huruf besar) untuk mengirim transaksi. Selain kata itu, tidak ada transaksi yang dikirim.
6. Tiap revoke = 1 transaksi tipe-4 berisi authorization ke alamat nol, dibayar wallet itu sendiri (self-sponsored). Setelah terkonfirmasi, tool memverifikasi kode wallet sudah bersih (`OK — delegasi sudah bersih, wallet polos lagi`).
7. **Verifikasi:** jalankan lagi `bash run.sh` — wallet yang berhasil harus tampil `polos` semua.

## File di Repo Ini

| File | Fungsi |
|---|---|
| `revoke_7702.py` | Script utama (satu file, tanpa dependensi) |
| `chain.txt` | Config chain: `RPC_URL` + `CHAIN_ID` |
| `privatekey.txt` | Private key kamu, satu per baris (template — isi sendiri di HP) |
| `install.sh` | Install Python + selftest, sekali jalan |
| `run.sh` | Jalanin tool |
| `README.md` | File ini |
| `Panduan-Revoke-7702-Termux.pdf` | Panduan dalam bentuk PDF |

## Troubleshooting

- **chainId RPC beda** — `RPC_URL` dan `CHAIN_ID` di `chain.txt` tidak sepasang; samakan.
- **Gagal konek ke RPC** — RPC mati atau salah tempel; ambil RPC lain dari [chainlist.org](https://chainlist.org).
- **Transaksi gagal** — chain mungkin belum support EIP-7702 / transaksi tipe-4, atau saldo gas kurang.
- **Semua wallet tampil polos padahal merasa pernah delegasi** — delegasinya mungkin di chain lain; ganti `chain.txt` ke chain itu dan jalankan lagi.

## Batasan

- Hanya membersihkan delegasi EIP-7702. Tidak menyentuh allowance token, approval NFT, atau aset apa pun.
- Self-sponsored: tidak ada sponsor gas / paymaster. Wallet tanpa saldo native tidak bisa direvoke dengan tool ini.
- Wallet yang private key-nya sudah bocor: revoke delegasi saja tidak cukup — pindahkan aset ke wallet baru.

---

# 🇬🇧 English

A tool to revoke **EIP-7702 delegations** (attached smart account code) from EOA wallets, running in **Termux** (Android). This is a Python rebuild of the older `revoke-7702-base` tool (Node/viem).

- **Bulk** — many wallets at once, one private key per line
- **Zero dependencies** — Python standard library only (keccak-256, ECDSA secp256k1, RLP, and type-4 transaction signing are implemented inside the script), so **no `pip install` needed**
- **File-based config** — the chain lives in `chain.txt`, private keys in `privatekey.txt`; nothing is asked on screen
- **Safe** — no transaction is sent before you type `REVOKE`; after each transaction the tool re-checks the wallet code until it is really clean

> This revokes **EIP-7702 delegations**, not ERC-20 token allowances. They are two different things.

## What is an EIP-7702 delegation?

Since the Pectra upgrade, a regular wallet (EOA) can attach smart account code from a delegate contract — for example for batched transactions or gas sponsorship offered by a dApp. A delegated wallet's code starts with `0xef0100` followed by the delegate address. While that attachment exists, your wallet's execution follows that delegate contract's logic. Revoking means clearing the attachment with a new authorization pointing to the zero address, so the wallet becomes a plain EOA again.

## Installation in Termux

### 1. Install Termux

Install Termux from its official sources (not the Play Store — the Play Store version is unmaintained):

- Official website: [termux.dev](https://termux.dev/en/)
- F-Droid: [f-droid.org/en/packages/com.termux](https://f-droid.org/en/packages/com.termux/)
- GitHub (official APK): [github.com/termux/termux-app/releases](https://github.com/termux/termux-app/releases)

### 2. Open Termux and update its packages first (from absolute zero)

As soon as Termux opens for the first time, run these one by one:

```
pkg update -y
```

```
pkg upgrade -y
```

If a question pops up along the way (Y/n or a configuration file choice), just press Enter / keep the default.

Note: `pkg` is Termux's wrapper around `apt`, so these are the same as `apt update` and `apt upgrade`. Use one or the other — the result is identical.

### 3. Install the required packages

```
pkg install -y python git nano unzip
```

- `python` — runs the tool
- `git` — clones this repository
- `nano` — edits `chain.txt` and `privatekey.txt`
- `unzip` — extracts the ZIP file (if you use the ZIP method in the next step)

### 4. Get the tool

Clone from GitHub, directly in Termux:

```
git clone https://github.com/jemboods/revoke-7702-termux.git
```

```
cd revoke-7702-termux
```

Or, if you received the ZIP file: unzip it into your Downloads folder, then in Termux:

```
termux-setup-storage
```

```
cd ~/storage/downloads/revoke-7702-termux
```

### 5. Run the install script (once)

```
bash install.sh
```

This installs Python (if missing) and runs the tool's internal test. If you see `SELFTEST OK`, the tool is healthy — the test cryptographically verifies the keccak implementation, the EIP-7702 authorization signature, and the type-4 transaction signature (via ecrecover).

### 6. Fill in `chain.txt`

```
nano chain.txt
```

Contents (Base by default, same as the old tool):

```
RPC_URL=https://base-rpc.publicnode.com
CHAIN_ID=8453
```

You may switch to another chain (it must support EIP-7702). The tool stops by itself if the RPC actually connects to a different chain than `CHAIN_ID`. Save in nano: `Ctrl+X`, then `Y`, then Enter.

### 7. Fill in `privatekey.txt`

```
nano privatekey.txt
```

Delete the example lines, then put your private key — **one private key per line**. Multiple lines = multiple wallets processed at once (bulk). Save: `Ctrl+X`, `Y`, Enter.

> ⚠️ **WARNING:** this file is your wallet key. Fill it in only on your own phone. Never send this file or its contents to anyone via chat, email, or cloud storage. Never screenshot it. The `privatekey.txt` in this repository contains example comments only — no real key is ever uploaded.

### 8. Run it

```
bash run.sh
```

## Usage

1. The tool reads `chain.txt`, connects to the RPC, and checks that `CHAIN_ID` matches.
2. For each wallet in `privatekey.txt`, it shows the address, gas balance, and status:
   - `TERDELEGASI ke <delegate address>` (delegated) — the wallet still has a delegation attached
   - `polos` (plain) — no delegation; skipped automatically
3. If nothing is delegated, the tool exits with a safe message.
4. Choose what to revoke: type `all` for everything, or comma-separated numbers (e.g. `1,3`), or press Enter to cancel.
5. The tool shows a summary (chain + wallet count). Type exactly **`REVOKE`** (uppercase) to send the transactions. Anything else sends nothing.
6. Each revoke is one type-4 transaction containing an authorization to the zero address, paid by the wallet itself (self-sponsored). After confirmation, the tool verifies the wallet code is clean.
7. **Verify:** run `bash run.sh` again — successfully revoked wallets should all show as plain.

## Files in This Repository

| File | Purpose |
|---|---|
| `revoke_7702.py` | Main script (single file, no dependencies) |
| `chain.txt` | Chain config: `RPC_URL` + `CHAIN_ID` |
| `privatekey.txt` | Your private keys, one per line (template — fill it in on your phone) |
| `install.sh` | Installs Python + runs the selftest, one time |
| `run.sh` | Runs the tool |
| `README.md` | This file |
| `Panduan-Revoke-7702-Termux.pdf` | The guide as a PDF |

## Troubleshooting

- **RPC chainId mismatch** — `RPC_URL` and `CHAIN_ID` in `chain.txt` don't belong together; make them match.
- **Cannot connect to the RPC** — the RPC is down or pasted wrong; get another one from [chainlist.org](https://chainlist.org).
- **Transaction fails** — the chain may not support EIP-7702 / type-4 transactions yet, or the gas balance is too low.
- **Every wallet shows as plain although you delegated before** — the delegation may be on a different chain; point `chain.txt` to that chain and run again.

## Limitations

- Cleans EIP-7702 delegations only. It does not touch token allowances, NFT approvals, or any assets.
- Self-sponsored: no gas sponsor / paymaster. A wallet with no native balance cannot be revoked with this tool.
- If a wallet's private key has leaked, revoking the delegation is not enough — move the assets to a new wallet.
