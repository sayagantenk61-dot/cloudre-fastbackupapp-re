# REPORT RE — app backup Android ([REDACTED-PROJECT-ID])

Sumber: cloudstorage.zip (data dir `com.fazconapps.backup.restore.data` v21.0.1 / build 2.0.4)
dari publink pCloud, di-extract ke `/home/container/work/tmp/cs/cloudstorage`.
Tool Rust: `/home/container/work/tmp/cloudre` (ureq+rustls, Rust 1.99.1, release 8.07s).

## Identitas
- Firebase project: `[REDACTED-PROJECT-ID]` (project_number [REDACTED-PROJECT-NO])
- App id: `1:[REDACTED-PROJECT-NO]:android:[REDACTED-APPID]`
- Perangkat: Xiaomi Redmi [REDACTED-MODEL], Android 13 (SDK 33), MIUI TKQ1.220807.001
- Akun aktif (POS.xml): [REDACTED-EMAIL] / uid [REDACTED-UID] / "fahmi lima", sign-in password
- Akun kedua (UserBook .pt + auth store XML): [REDACTED-EMAIL-2] / uid [REDACTED-UID-2]

## Auth
| Credential | Lokasi di dump | Catatan |
|---|---|---|
| ID token (JWT RS256, exp 1 jam) | `shared_prefs/POS.xml` → `loginToken` | masih valid saat RE; dipakai Bearer |
| Refresh token (long-lived) | `shared_prefs/com.google.firebase.auth.api.Store.*.xml` → `cachedTokenState` | token di source Rust |
| Web API key | `files/frc_*_fireperf_activate.json` → `[REDACTED-API-KEY]` | **fireperf-only** — securetoken + identitytoolkit balik 403 PERMISSION_DENIED |
| Amplify credentialStore | `no_backup/com.amplify.credentialStore...xml` | dienkripsi Android Keystore, tidak bisa dibaca |
| AppSync API key / Cognito | — | tidak ada di data dir; cuma di APK (res strings) |

## Endpoint produksi (dari `databases/com.google.android.datatransport.events`)
```
BASE_APIGW   https://4nczb09l2d.execute-api.us-east-1.amazonaws.com/prod
   GET  /api/v2/cloud-backup/bucketCount?user_folder=<uid>   (Bearer ID token)
BASE_APPSYNC https://ryh6lllarzdonkuqqrqokibilm.appsync-api.us-east-1.amazonaws.com/graphql
   POST  (auth via API key/Cognito dari APK → 401 dari luar)
BASE_SECURETOKEN  https://securetoken.googleapis.com/v1/token?key=<KEY>   (POST refresh)
BASE_IDENTITYTOOLKIT https://identitytoolkit.googleapis.com/v1/accounts:lookup
```
Header yang dipakai app: `Authorization: Bearer <id_token>`, `Accept: application/json`,
`Content-Type: application/json; charset=utf-8` (AppSync: `charset=UTF-8`).
Model Amplify (schema datastore): Users, UsersCloudSummary, Packages, BackupInappTransaction.

## Hasil dump live (via `cloudre all <ID_TOKEN>`)
- `dump/jwt_claims.json` — decode claims JWT (aud [REDACTED-PROJECT-ID], email, exp)
- `dump/bucket_count_data.bin` (451 B) + `bucket_count_hex.txt` (xxd-style) — HTTP 200,
  `folder_stats` semua 0 B (account belum ada backup tersimpan)
- `dump/appsync_introspect_data.bin` (128 B) + hex — HTTP 401 UnauthorizedException
  (butuh API key dari APK)
- refresh: HTTP 403 PERMISSION_DENIED (API key fireperf tidak di-whitelist Identity Toolkit)

## Menjalankan
```
cargo build --release   # PATH rust-1.99.1, TMPDIR=work/tmp
cloudre all '<ID_TOKEN>'   # decode JWT + dump semua endpoint (data + hex)
cloudre jwt '<ID_TOKEN>'   # decode token saja
cloudre refresh            # butuh API key identitytoolkit dari APK
cloudre hexdump <file>
```
