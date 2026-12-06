# Panduan Revoke ALL — Semua Chain (Termux)

Satu tool simpel untuk **satu wallet** di **chain EVM mana pun**, sekali jalan:

1. **Cabut delegasi EIP-7702** (kalau wallet terdelegasi)
2. **Revoke semua allowance token ERC-20** yang masih aktif (di-set ke 0)
3. **Revoke approval NFT** (setApprovalForAll) yang masih aktif
4. **Revoke allowance internal Permit2** (kontrak Uniswap) yang masih aktif

**Mode semua chain:** scan semua chain preset dulu (baca saja), tampilkan
ringkasan per chain, satu kali ketik `REVOKE`, lalu eksekusi per chain
berurutan. Jalanin pakai `python3 revoke_all.py --all-chains`, atau tulis
`CHAIN=all` di `chain.txt`, atau pilih menu "SEMUA chain preset sekaligus".
Chain yang saldo pembayar gas-nya 0 diskip otomatis, sisanya tetap jalan.

**Mode AUTO (bawaan, paling gampang):** tool mendeteksi sendiri di chain
preset mana saja wallet kamu terdelegasi (cek cepat, bukan scan berat), lalu
hanya chain-chain itu yang diproses full. `chain.txt` bawaan sudah
`CHAIN=auto`, jadi tinggal jalanin saja. Bisa juga `python3 revoke_all.py
--auto` atau pilih menu nomor 0.

Tanpa library tambahan, cukup Python bawaan Termux. Kamu isi chain + private key
di file terpisah sekali saja, jalanin, ketik `REVOKE`.

**Chain yang didukung preset:** Base (8453), Base Sepolia (84532), Ethereum (1),
Sepolia (11155111), BSC (56), BSC Testnet (97), Optimism (10), Arbitrum One (42161),
Polygon (137), Avalanche C-Chain (43114). Chain lain tetap bisa lewat mode custom
(isi RPC_URL + CHAIN_ID sendiri di `chain.txt`).

**Mode sponsor (opsional):** kalau wallet yang mau dibersihkan saldonya 0, cabut
delegasinya bisa dibayari wallet rescue lain. Isi `sponsor.txt` dengan private key
wallet sponsor yang ada koin gas-nya di chain yang sama, wallet utama cukup tanda
tangan, saldo 0 pun delegasinya bisa bersih. Allowance tidak ikut disponsori
(revoke `approve` memang harus dari wallet pemilik dan bayar gas sendiri), jadi
untuk allowance wallet utama tetap butuh sedikit koin gas.

---

## Yang dibutuhkan

1. HP Android + Termux (resmi: https://termux.dev/en/ — ambil dari F-Droid atau GitHub, JANGAN dari Play Store).
2. File `revoke-all-chains.zip` ini.
3. Wallet terisi **sedikit koin gas di chain tujuan** (ETH di Base/Ethereum/Optimism/Arbitrum dan testnetnya, BNB di BSC, POL di Polygon, AVAX di Avalanche). Fee cabut delegasi dan revoke allowance itu kecil, di L2 biasanya di bawah Rp100 per aksi. Di Ethereum mainnet fee mengikuti gas saat itu, cek dulu sebelum jalan.

## Langkah 1 — Siapkan Termux (sekali saja)

Buka Termux, jalankan satu-satu:

```
pkg update -y
```

```
pkg upgrade -y
```

```
pkg install -y python unzip nano
```

## Langkah 2 — Taruh file tool-nya

Unzip `revoke-all-chains.zip` di folder Download HP kamu, lalu di Termux:

```
termux-setup-storage
```

```
cd ~/storage/downloads/revoke-all-chains
```

## Langkah 3 — Install (sekali saja)

```
bash install.sh
```

Install ini memasang Python (kalau belum ada) dan menjalankan tes internal
(keccak, tanda tangan authorization 7702, transaksi tipe-4). Harus tampil
`SELFTEST OK`.

## Langkah 4 — Pilih chain (sekali saja)

Edit `chain.txt`:

```
nano chain.txt
```

Di dalamnya sudah ada daftar preset. Hapus tanda `#` di depan **satu** baris
`CHAIN=` yang kamu mau, dan kasih `#` ke baris `CHAIN=` lain yang aktif.
Contoh buat Base Sepolia:

```
CHAIN=base-sepolia
```

Chain di luar preset? Pakai blok custom di bagian bawah file yang sama
(hapus semua baris `CHAIN=`, isi `CHAIN_ID`, `RPC_URL`, `NAME`).

> Jalan pintas tanpa edit file: `python revoke_all.py --chain bsc`
> (slug: base, base-sepolia, ethereum, sepolia, bsc, bsc-testnet, optimism,
> arbitrum, polygon, avalanche). Kalau `chain.txt` dikosongkan, tool
> menampilkan menu pilihan chain tiap jalan.

## Langkah 5 — Isi private key

```
nano privatekey.txt
```

Isi private key wallet yang mau dibersihkan (satu baris, boleh pakai awalan
`0x` atau tidak). Simpan dengan Ctrl+O, Enter, Ctrl+X.

**Jangan pernah kirim isi file ini ke siapa pun, termasuk lewat chat.**

Opsional, mode sponsor:

```
nano sponsor.txt
```

Isi private key wallet rescue yang ada saldo gas-nya di chain yang sama.

## Langkah 6 — Jalanin

```
bash run.sh
```

Tool akan:

1. Nyambung ke RPC chain pilihan dan verifikasi chainId-nya cocok.
2. Nampilin alamat wallet + saldo gas.
3. Ngecek delegasi 7702 (terdelegasi ke mana, atau polos).
4. Nyari allowance aktif (Blockscout + scan log Approval), lalu **verifikasi
   satu-satu on-chain**. Cuma yang beneran aktif yang ditampilkan.
5. Nampilin RENCANA REVOKE ALL + estimasi fee. Kalau saldo pembayar gas 0,
   tool BERHENTI sebelum eksekusi dan ngasih tau harus ngapain.
6. Minta kamu ketik `REVOKE` (huruf besar). Selain itu, tidak ada yang dikirim.

Sesudah jalan, jalankan lagi buat verifikasi: harusnya tampil
"Wallet sudah bersih".

---

## Catatan penting

- **Satu chain sekali jalan.** Delegasi dan allowance itu per-chain. Wallet
  yang terdelegasi di 5 chain harus dibersihkan 5 kali, ganti `chain.txt`
  tiap kali. Persis kayak kasus wallet yang terdelegasi di Base, Ethereum,
  BSC, Optimism, dan Arbitrum sekaligus.
- **RPC publik bisa menolak scan log.** Beberapa RPC gratis menolak scan
  event Approval yang lebar. Tool otomatis muter ke daftar RPC segar dari
  chainlist.org buat chain itu. Kalau semua menolak juga, taruh RPC pribadi
  (Alchemy/Infura/dll) di mode custom `chain.txt`.
- **Testnet aman buat latihan.** Coba dulu di Base Sepolia atau Sepolia
  sebelum mainnet, biar familiar sama alurnya.
- Tool ini TIDAK memindahkan dana apa pun. Isinya cuma dua jenis transaksi:
  cabut delegasi (authorization ke alamat nol) dan `approve(spender, 0)`.
