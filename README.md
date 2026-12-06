# Revoke ALL — Semua Chain EVM (Termux, Python stdlib)

Cabut delegasi EIP-7702 + revoke semua allowance ERC-20 aktif + revoke
approval NFT (setApprovalForAll) + revoke allowance internal Permit2, untuk
satu wallet, di chain EVM mana pun. Mode `--all-chains`: scan semua preset
dulu, satu konfirmasi REVOKE, eksekusi per chain. Mode AUTO (bawaan,
`CHAIN=auto`): deteksi sendiri chain yang terdelegasi, hanya itu yang
diproses. Tanpa pip install:
keccak-256, ECDSA, RLP, dan signing transaksi tipe-4 ditulis sendiri di
`revoke_all.py`.

Preset: Base, Base Sepolia, Ethereum, Sepolia, BSC, BSC Testnet, Optimism,
Arbitrum One, Polygon, Avalanche C-Chain. Chain lain via mode custom
(`RPC_URL` + `CHAIN_ID` di `chain.txt`).

## Pakai

1. `bash install.sh` (sekali)
2. Edit `chain.txt` (pilih chain), isi `privatekey.txt`
3. `bash run.sh`, ketik `REVOKE` buat eksekusi

Mode sponsor: isi `sponsor.txt` dengan key wallet rescue, dia yang bayar
gas cabut delegasi (allowance tetap dari wallet sendiri).

Tutorial lengkap berbahasa Indonesia: `TUTORIAL.md`.
Tes internal: `python revoke_all.py --selftest`.
