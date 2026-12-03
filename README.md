# Revoke EIP-7702 — Termux (Python)

Tool untuk mencabut **delegasi EIP-7702** (tempelan kode smart account) dari wallet EOA, jalan di **Termux** (Android). Ditulis ulang versi Python dari tool lama `revoke-7702-base`.

- **Bulk** — banyak wallet sekaligus, satu private key per baris
- **Tanpa library tambahan** — Python standard library saja (keccak-256, ECDSA secp256k1, RLP, dan tanda tangan transaksi tipe-4 ditulis sendiri di dalam script), jadi **tidak perlu `pip install` apa pun**
- **Config dari file** — chain di `chain.txt`, private key di `privatekey.txt`, tidak ditanya-tanya di layar
- **Aman** — tidak ada transaksi sebelum kamu ketik `REVOKE`; setelah tiap transaksi, tool mengecek ulang kode wallet sampai benar-benar bersih

> Ini revoke **delegasi EIP-7702**, bukan revoke allowance token ERC-20. Dua hal yang berbeda.

---

## Cara Install di Termux

### 1. Install Termux

Install Termux dari **F-Droid** atau **GitHub** (jangan dari Play Store — versi Play Store sudah tidak dirawat).

### 2. Download repo ini

Cara paling gampang, langsung dari Termux:

```bash
pkg update -y && pkg install -y git python
```

```bash
git clone https://github.com/jemboods/revoke-7702-termux.git
```

```bash
cd revoke-7702-termux
```

Atau kalau kamu dapat file ZIP-nya: unzip di folder Download, lalu dari Termux:

```bash
termux-setup-storage
```

```bash
cd ~/storage/downloads/revoke-7702-termux
```

### 3. Jalankan script install

```bash
bash install.sh
```

Script ini menginstall Python (kalau belum ada) lalu menjalankan tes internal tool. Kalau muncul tulisan:

```
SELFTEST OK
```

berarti tool sehat — tesnya memverifikasi hitungan keccak, tanda tangan authorization EIP-7702, dan transaksi tipe-4 secara kriptografis (ecrecover). Langkah install ini cukup **sekali saja**.

### 4. Isi `chain.txt`

```bash
nano chain.txt
```

Isinya (default sudah Base, sama seperti tool lama):

```
RPC_URL=https://base-rpc.publicnode.com
CHAIN_ID=8453
```

Chain lain boleh diganti (harus yang sudah support EIP-7702). Simpan di nano: `Ctrl+X`, lalu `Y`, lalu Enter.

### 5. Isi `privatekey.txt`

```bash
nano privatekey.txt
```

Hapus baris contohnya, lalu isi private key kamu — **satu private key per baris**. Banyak baris = banyak wallet diproses sekaligus (bulk). Simpan: `Ctrl+X`, `Y`, Enter.

> ⚠️ **PERINGATAN:** file ini sama dengan kunci wallet kamu. Isi hanya di HP kamu sendiri. Jangan kirim file ini atau isinya ke siapa pun lewat chat, email, atau cloud. Jangan screenshot. File `privatekey.txt` di repo ini hanya berisi komentar contoh — key asli tidak pernah ikut ter-upload.

### 6. Jalankan

```bash
bash run.sh
```

---

## Cara Pakai

1. Tool membaca `chain.txt`, konek ke RPC, dan mengecek `CHAIN_ID` cocok.
2. Untuk tiap wallet dari `privatekey.txt`, tool menampilkan alamat, saldo gas, dan statusnya:
   - `TERDELEGASI ke <alamat delegate>` — wallet masih ada tempelan delegasi
   - `polos` — tidak ada delegasi, dilewati otomatis
3. Pilih yang mau direvoke: ketik `all` untuk semua, atau nomor dipisah koma (contoh `1,3`), atau Enter kosong untuk batal.
4. Tool menampilkan ringkasan (chain + jumlah wallet). Ketik persis **`REVOKE`** (huruf besar) untuk mengirim transaksi. Selain kata itu, tidak ada transaksi yang dikirim.
5. Tiap revoke = 1 transaksi tipe-4 berisi authorization ke alamat nol, dibayar wallet itu sendiri (self-sponsored). Setelah terkonfirmasi, tool memverifikasi kode wallet sudah bersih.
6. **Verifikasi:** jalankan lagi `bash run.sh` — wallet yang berhasil harus tampil `polos` semua.

## File di Repo Ini

| File | Fungsi |
|---|---|
| `revoke_7702.py` | Script utama (satu file, tanpa dependensi) |
| `chain.txt` | Config chain: `RPC_URL` + `CHAIN_ID` |
| `privatekey.txt` | Private key kamu, satu per baris (template — isi sendiri di HP) |
| `install.sh` | Install Python + selftest, sekali jalan |
| `run.sh` | Jalanin tool |
| `PANDUAN.md` | Panduan lengkap (termasuk troubleshooting) |
| `Panduan-Revoke-7702-Termux.pdf` | Panduan yang sama dalam bentuk PDF |

## Troubleshooting

- **chainId RPC beda** — `RPC_URL` dan `CHAIN_ID` di `chain.txt` tidak sepasang; samakan.
- **Gagal konek ke RPC** — RPC mati atau salah tempel; ambil RPC lain dari [chainlist.org](https://chainlist.org).
- **Transaksi gagal** — chain mungkin belum support EIP-7702 / transaksi tipe-4, atau saldo gas kurang.
- **Semua wallet tampil polos padahal merasa pernah delegasi** — delegasinya mungkin di chain lain; ganti `chain.txt` ke chain itu dan jalankan lagi.

## Batasan

- Hanya membersihkan delegasi EIP-7702. Tidak menyentuh allowance token, approval NFT, atau aset apa pun.
- Self-sponsored: tidak ada sponsor gas / paymaster. Wallet tanpa saldo native tidak bisa direvoke dengan tool ini.
- Wallet yang private key-nya sudah bocor: revoke delegasi saja tidak cukup — pindahkan aset ke wallet baru.
