# Panduan Revoke EIP-7702 di Termux — Cara Running dari Awal

Tool Python untuk mencabut delegasi EIP-7702 dari wallet EOA, sendirian di Termux. Ini pembangunan ulang versi Python dari tool lama `revoke-7702-base` (Node/viem) yang script utamanya hilang dari zip-nya. Tanpa library tambahan: cukup Python bawaan Termux.

Support bulk: banyak wallet sekaligus — satu private key per baris di `privatekey.txt`.

## Apa itu delegasi EIP-7702, kenapa direvoke?

Sejak upgrade Pectra, wallet biasa (EOA) bisa "menempelkan" kode smart account dari kontrak delegate — misalnya untuk batch transaction atau gas sponsorship dari dApp tertentu. Wallet yang terdelegasi kodenya diawali `0xef0100` + alamat delegate. Selama tempelan itu ada, eksekusi wallet kamu mengikuti logika kontrak delegate itu. Revoke = membersihkan tempelan itu dengan authorization baru yang menunjuk alamat nol, sehingga wallet kembali polos seperti EOA biasa.

Beda dengan revoke allowance ERC-20 (izin token) — itu tool yang berbeda (`bulk-revoke-termux`).

## Persiapan

1. Termux dari F-Droid / GitHub (bukan Play Store).
2. File `revoke-7702-termux.zip` (isi: `revoke_7702.py`, `chain.txt`, `privatekey.txt`, `install.sh`, `run.sh`, `PANDUAN.md`, PDF panduan).
3. Tiap wallet yang mau direvoke harus punya saldo native buat gas sendiri (revoke ini self-sponsored: wallet membayar tx-nya sendiri, 1 wallet = 1 transaksi tipe-4).
4. Private key wallet(-wallet) kamu. Jangan kirim lewat chat ke siapa pun — isi langsung di Termux.

## Langkah 1 — Akses storage, masuk folder

```
termux-setup-storage
```

```
cd ~/storage/downloads/revoke-7702-termux
```

```
ls
```

## Langkah 2 — Install Python (sekali saja)

```
bash install.sh
```

Berhasil kalau muncul `SELFTEST OK` — tes itu memverifikasi hitungan keccak, tanda tangan authorization 7702, dan transaksi tipe-4 secara kriptografis (ecrecover), bukan sekadar jalan.

## Langkah 3 — Cek chain.txt

```
nano chain.txt
```

Default-nya sudah terisi Base, sama seperti tool lama:

```
RPC_URL=https://base-rpc.publicnode.com
CHAIN_ID=8453
```

Kalau mau chain lain, ganti dua baris itu (chain-nya harus sudah support EIP-7702). Simpan: `Ctrl+X`, `Y`, Enter.

## Langkah 4 — Isi privatekey.txt

```
nano privatekey.txt
```

Hapus baris contohnya, isi private key kamu — **satu key per baris**. Mau bulk banyak wallet? Tulis banyak baris, satu key tiap baris. Simpan: `Ctrl+X`, `Y`, Enter.

PERINGATAN: file ini = kunci wallet kamu. Isi hanya di HP sendiri, jangan dikirim / di-upload / di-screenshot. Selesai revoke, isinya boleh dihapus lagi.

## Langkah 5 — Jalankan

```
bash run.sh
```

Tool akan:
1. Konek ke RPC dari `chain.txt`, cek chainId cocok.
2. Untuk tiap wallet: tampilkan alamat, saldo gas, dan statusnya — `TERDELEGASI ke <alamat>` atau `polos` (yang polos dilewati otomatis).
3. Kalau tidak ada yang terdelegasi, tool berhenti dengan pesan aman. Tidak ada yang perlu direvoke.

## Langkah 6 — Pilih dan eksekusi

Ketik `all` untuk merevoke semua wallet terdelegasi, atau nomor tertentu dipisah koma (contoh `1,3`), atau Enter kosong untuk batal.

Tool menampilkan ringkasan (chain, jumlah wallet). Ketik persis:

```
REVOKE
```

Baru transaksi dikirim, satu per wallet. Setelah tiap transaksi terkonfirmasi, tool mengecek ulang kode wallet-nya: berhasil kalau sudah tidak ada delegasi (`OK — delegasi sudah bersih, wallet polos lagi`).

## Langkah 7 — Verifikasi

```
bash run.sh
```

Wallet yang berhasil harus tampil `polos` semua.

## Troubleshooting

- `chainId RPC beda` — RPC_URL dan CHAIN_ID di `chain.txt` tidak sepasang; samakan.
- `Gagal konek ke RPC` — RPC mati / salah tempel; ganti dari chainlist.org.
- Tx gagal di chain tertentu — chain-nya mungkin belum support EIP-7702 / transaksi tipe-4, atau saldo gas kurang.
- Semua wallet tampil `polos` padahal merasa pernah delegasi — mungkin delegasinya di chain lain; ganti `chain.txt` ke chain itu dan jalankan lagi.

## Batasan

- Hanya membersihkan delegasi EIP-7702. Tidak menyentuh allowance token, NFT approval, atau aset apa pun.
- Self-sponsored: tidak ada sponsor gas / paymaster. Wallet tanpa saldo native tidak bisa direvoke dengan tool ini.
- Wallet yang key-nya bocor: revoke delegasi saja tidak cukup — pindahkan aset ke wallet baru.
