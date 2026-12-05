# cloudre — Reverse Engineering app backup Android (pCloud dump)

Hasil RE lengkap data dir app Android `com.fazconapps.backup.restore.data` v21.0.1
(app backup/restore cloud berbasis AWS Amplify + Firebase), diambil dari dump
cloudstorage.zip via publink pCloud, lalu dijadikan **client tool Rust**.

> Semua kredensial/token/identitas akun di repo ini sudah di-REDACT.
> Nilai asli hanya ada di lingkungan operator.

## Isi

| Path | Deskripsi |
|---|---|
| `src/main.rs` | Tool Rust `cloudre` (ureq + rustls, std-only untuk serve mode) |
| `REPORT.md` | Laporan RE lengkap: auth, endpoint, model data, hasil dump |
| `dump/` | Respons live dalam 2 format: `*_data.bin` (mentah) + `*_hex.txt` (xxd-style) |

## Fitur tool

- `cloudre` (tanpa arg) — health server JSON di `127.0.0.1:8000`
- `cloudre all <ID_TOKEN>` — decode JWT + dump semua endpoint (data + hex)
- `cloudre jwt <ID_TOKEN>` — decode header+claims JWT
- `cloudre refresh` — tukar refresh token via securetoken (butuh key identitytoolkit)
- `cloudre hexdump <file>` — hex dump file lokal gaya xxd
- Konstanta default di source: `DEFAULT_UA`, `FIREBASE_API_KEY`, `BASE_*`, `EP_*`

## Build & run

```
cargo build --release
cargo run -- all '<ID_TOKEN>'
cargo run -- hexdump dump/bucket_count_data.bin
```

## Temuan utama (ringkas — detail di REPORT.md)

- Stack: Firebase Auth + AWS AppSync (GraphQL) + API Gateway (REST) us-east-1
- Auth client: ID token JWT (1 jam) sebagai Bearer; refresh token long-lived di
  `shared_prefs/com.google.firebase.auth.api.Store.*.xml`; Amplify credentialStore
  dienkripsi Android Keystore
- Endpoint REST yang hidup: `GET /api/v2/cloud-backup/bucketCount?user_folder=<uid>`
  → 200 dengan folder_stats
- AppSync GraphQL menolak ID token (401 UnauthorizedException) — auth-nya bukan
  Cognito user pool token biasa, API key hanya ada di APK
- Web API key yang ditemukan hanya dipakai Firebase Performance (securetoken /
  identitytoolkit balik 403 PERMISSION_DENIED untuk key itu)

## Verifikasi

```
hermes verify --json   # build + test + boot readiness -> ok: true
```

Rust 1.99.1, tidak pakai native-tls/openssl (rustls via ureq) — aman untuk
container rootless tanpa make/pkg-config.
