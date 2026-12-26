# rustudio-relay

Relay MCP milik sendiri untuk [Rustudio](https://github.com/rustudio-org/rustudio) di Android, supaya Claude bisa mengedit place tanpa Termux atau VPS.

## 1. Pasang relay (Cloudflare, gratis)

1. Buka <https://dash.cloudflare.com>, pilih **Workers & Pages** > **Create** > **Import a repository**.
2. Pilih repo ini. Nama Worker harus `r`. Tekan **Deploy**.
3. Catat alamatnya, contoh `r.namakamu.workers.dev`. Maksimal **24 karakter**, jadi nama subdomain kamu maksimal 10 karakter.
4. Cek `https://<alamat>/__mcp_health`, harus muncul `{"ok":true}`.

## 2. Buat APK

1. Tab **Actions** > **Patch APK** > **Run workflow**, isi alamat Worker.
2. Setelah selesai, unduh APK dari tab **Releases**.
3. APK ini tidak bisa menimpa APK resmi. **Ekspor dulu place lokal**, hapus aplikasi lama, baru pasang.

Jangan tekan update di dalam aplikasi. Untuk versi baru, jalankan workflow lagi.

## 3. Sambungkan

1. Rustudio > **MCP Server** > nyalakan, tunggu **Connected**.
2. Salin URL endpoint, tambahkan di <https://claude.ai/customize/connectors>.
3. Tekan **Allow** di Rustudio.

Rustudio harus tetap di depan selama Claude bekerja di dalamnya.

## Opsional

- **Kunci relay untuk dirimu:** di pengaturan Worker tambahkan secret `ALLOWED_SESSIONS` berisi session ID (bagian terakhir URL endpoint).
- **Kunci tanda tangan tetap** (update tanpa uninstall): tambahkan secret repo `KEYSTORE_B64` (keystore dengan alias `key`, di-base64) dan `KEYSTORE_PASS`. Jangan pernah commit file keystore.

## Tes

`npx wrangler dev --port 8787`, lalu `node test/e2e.mjs`.

Lisensi: GPL-3.0, mengikuti protokol Rustudio.
