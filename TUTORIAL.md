# Tutorial Revoke ALL (Buat Pemula)

Tool ini ngeberesin wallet yang kena **delegasi EIP-7702** sama **izin token
(allowance) yang masih nempel**. Sekali jalan, otomatis nyari sendiri wallet
kamu terdelegasi di chain mana aja (mode AUTO), terus semuanya dicabut:
delegasi, allowance ERC-20, approval NFT, dan allowance Permit2.

Ada 2 cara pakai:

- **Cara biasa**: fee gas bayar dari wallet sendiri.
- **Cara sponsor**: cabut delegasinya dibayarin wallet lain, buat wallet yang
  saldonya kosong. Lompat ke [Cara Sponsor](#cara-sponsor-fee-dibayarin-wallet-lain).

## Bukti Sebelum dan Sesudah (dari revoke.cash)

Contoh nyata di Base Sepolia: wallet yang terdelegasi ke MetaMask tampil
seperti ini di revoke.cash, perhatikan label "EIP7702 Account" dan isi tabel
EIP7702 Delegations-nya:

![Sebelum - wallet terdelegasi](sebelum.png)

Sesudah dicabut pakai tool ini, labelnya balik jadi "EOA" dan tabelnya
kosong:

![Sesudah - wallet bersih](sesudah.png)

## Cara Biasa

Siapin: HP Android + sedikit koin gas di wallet (ETH/BNB/POL/AVAX sesuai
chain-nya).

**1. Install Termux** dari https://termux.dev/en/ (JANGAN dari Play Store,
versinya sudah jadul).

**2. Download tool ini** (tombol hijau **Code**, lalu **Download ZIP**).

**3. Buka Termux, jalanin satu-satu:**

```
pkg install -y python unzip
```

```
termux-setup-storage
```

Klik Izinkan kalau ditanya.

```
cd ~/storage/downloads
```

```
unzip revoke-7702-termux-main.zip
```

```
cd revoke-7702-termux-main
```

```
bash install.sh
```

**4. Isi private key wallet kamu:**

```
nano privatekey.txt
```

Hapus isinya, tempel private key kamu (1 baris), terus simpan: CTRL+X, lalu Y,
lalu Enter.

> PENTING: private key jangan pernah dikirim ke siapa pun lewat chat,
> termasuk ke admin atau yang ngajarin kamu. Cukup di HP kamu sendiri.

**5. Jalanin:**

```
bash run.sh
```

Tool-nya otomatis deteksi chain yang terdelegasi, terus nampilin daftar
temuannya dulu. Cek, kalau sudah benar ketik `REVOKE` dan tunggu sampai
selesai. Habis itu jalanin sekali lagi buat mastiin tampil sudah bersih.

Catatan: kalau saldo wallet kosong, delegasinya tidak bisa dicabut. Isi
sedikit koin gas dulu, atau pakai Cara Sponsor di bawah.

## Cara Sponsor (Fee Dibayarin Wallet Lain)

Buat wallet yang saldonya 0. Wallet utama cukup tanda tangan, yang bayar gas
cabut delegasinya wallet sponsor yang ada isi koin gas-nya.

Langkah 1 sampai 3 sama persis dengan Cara Biasa. Bedanya di pengisian file:

**4a. Isi private key wallet yang mau dibersihkan:**

```
nano privatekey.txt
```

**4b. Isi private key wallet sponsor:**

```
nano sponsor.txt
```

Isi dengan private key wallet sponsor (yang ada koin gas-nya), simpan:
CTRL+X, Y, Enter.

> PENTING: kedua private key jangan pernah dikirim ke siapa pun lewat chat.
> Cukup di HP yang jalanin tool ini.

**5. Jalanin:**

```
bash run.sh
```

Kalau mode sponsor aktif, di layar bakal ada tulisan alamat wallet
sponsor-nya. Cek rencananya, ketik `REVOKE`, tunggu sampai selesai, lalu
jalanin sekali lagi buat verifikasi.

Yang perlu tau soal sponsor:

- Sponsor **cuma bayarin cabut delegasi**. Revoke izin token tetap bayar dari
  wallet target sendiri, jadi kalau target saldonya 0, bagian itu diskip
  dulu. Bisa diurus belakangan pas walletnya sudah ada isinya.
- Kalau wallet terdelegasi di beberapa chain, sponsor harus punya koin gas
  di **tiap chain** itu. Chain yang sponsornya kosong bakal diskip.

## Update Tool

Ke depannya tidak usah download ZIP lagi. Cukup jalanin ini di folder
tool-nya:

```
bash update.sh
```

File `privatekey.txt`, `chain.txt`, dan `sponsor.txt` kamu tidak akan
berubah.
