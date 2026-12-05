//! cloudre — reverse-engineered client untuk app backup Android
//! (com.fazconapps.backup.restore.data, Firebase project [REDACTED-PROJECT-ID]).
//!
//! Temuan RE (dump cloudstorage.zip dari publink pCloud):
//!   - shared_prefs/POS.xml                               -> loginToken (ID token JWT)
//!   - shared_prefs/com.google.firebase.auth.api.Store.*  -> refresh token (long-lived)
//!   - files/frc_*_fireperf_activate.json                 -> Web API key (fireperf,
//!     securetoken/identitytoolkit DIBLOKIR utk key ini: 403 PERMISSION_DENIED)
//!   - databases/com.google.android.datatransport.events  -> endpoint produksi
//!
//! Setiap respons di-dump dua format: data mentah + hex dump (gaya xxd).

use serde_json::json;
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

// ---------------------------------------------------------------- konfigurasi

/// UA default — WebView generik Android.
pub const DEFAULT_UA: &str = "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/130.0.0.0 Mobile Safari/537.36";

pub const FIREBASE_API_KEY: &str = "[REDACTED]"; // fireperf-only
pub const FIREBASE_PROJECT_ID: &str = "[REDACTED]";
pub const USER_ID: &str = "[REDACTED]"; // email akun aktif (lihat REPORT lokal operator)

pub const BASE_SECURETOKEN: &str = "https://securetoken.googleapis.com/v1/token";
pub const BASE_IDENTITYTOOLKIT: &str = "https://identitytoolkit.googleapis.com/v1/accounts";
pub const BASE_APIGW: &str = "https://4nczb09l2d.execute-api.us-east-1.amazonaws.com/prod";
pub const BASE_APPSYNC: &str =
    "https://ryh6lllarzdonkuqqrqokibilm.appsync-api.us-east-1.amazonaws.com/graphql";

pub const EP_BUCKET_COUNT: &str = "/api/v2/cloud-backup/bucketCount";

/// Refresh token akun aktif (dari firebase auth store XML; nilai asli di lokal operator).
pub const REFRESH_TOKEN_FAHMI5: &str = "[REDACTED]";

pub const OUT_DIR: &str = "dump";

// ---------------------------------------------------------------- util

fn now_epoch() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn out_path(name: &str) -> std::path::PathBuf {
    let dir = Path::new(OUT_DIR);
    fs::create_dir_all(dir).expect("buat dir dump");
    dir.join(name)
}

/// Hex dump gaya xxd: offset, 16 byte hex berkelompok, ascii.
pub fn hexdump(data: &[u8]) -> String {
    let mut out = String::new();
    for (i, chunk) in data.chunks(16).enumerate() {
        out.push_str(&format!("{:08x}:", i * 16));
        for b in chunk.iter() {
            out.push_str(&format!(" {:02x}", b));
        }
        for _ in chunk.len()..16 {
            out.push_str("   ");
        }
        out.push_str("  ");
        for &b in chunk {
            let c = if (0x20..0x7f).contains(&b) { b as char } else { '.' };
            out.push(c);
        }
        out.push('\n');
    }
    out
}

fn dump_response(label: &str, status: u16, body: &[u8]) {
    let data_file = out_path(&format!("{}_data.bin", label));
    let hex_file = out_path(&format!("{}_hex.txt", label));
    fs::write(&data_file, body).expect("tulis data");
    fs::write(&hex_file, hexdump(body)).expect("tulis hex");
    println!("=== {} -> HTTP {} ({} B)", label, status, body.len());
    println!("    data : {}", data_file.display());
    println!("    hex  : {}", hex_file.display());
    let text = String::from_utf8_lossy(body);
    let n = text.chars().count();
    let preview: String = text.chars().take(1000).collect();
    println!("--- preview ---\n{}", preview);
    if n > 1000 { println!("... (sisa di dump penuh)"); }
    println!();
}

fn agent() -> ureq::Agent {
    ureq::AgentBuilder::new().user_agent(DEFAULT_UA).build()
}

// ---------------------------------------------------------------- jwt

/// Decode bagian JWT (base64url tanpa padding).
fn b64url(s: &str) -> Option<Vec<u8>> {
    const TBL: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut out = Vec::new();
    for c in s.bytes() {
        let v = TBL.iter().position(|&t| t == c)? as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

fn jwt_claims(id_token: &str) -> Option<serde_json::Value> {
    let p = id_token.split('.').nth(1)?;
    let b = b64url(p)?;
    serde_json::from_slice(&b).ok()
}

// ---------------------------------------------------------------- API

/// Tukar refresh token -> ID token (securetoken). 403 kalau API key tidak
/// punya akses Identity Toolkit (kasus key fireperf di dump ini).
pub fn refresh_id_token(rt: &str) -> Result<serde_json::Value, String> {
    let url = format!("{}?key={}", BASE_SECURETOKEN, FIREBASE_API_KEY);
    let resp = agent()
        .post(&url)
        .set("Content-Type", "application/json")
        .send_json(json!({"grant_type": "refresh_token", "refresh_token": rt}))
        .map_err(|e| format!("refresh gagal ({}): service blocked utk key fireperf", e))?;
    let body = resp.into_string().map_err(|e| e.to_string())?;
    serde_json::from_str(&body).map_err(|e| e.to_string())
}

/// GET endpoint API Gateway dengan Bearer ID token; dump data + hex.
pub fn api_get(path: &str, id_token: &str, label: &str) -> Result<(), String> {
    let url = format!("{}{}", BASE_APIGW, path);
    match agent().get(&url)
        .set("Authorization", &format!("Bearer {}", id_token))
        .set("Accept", "application/json")
        .call()
    {
        Ok(r) => {
            let s = r.status();
            let b = r.into_string().map_err(|e| e.to_string())?;
            dump_response(label, s, b.as_bytes());
            Ok(())
        }
        Err(ureq::Error::Status(code, r)) => {
            let b = r.into_string().unwrap_or_default();
            dump_response(label, code, b.as_bytes());
            Ok(())
        }
        Err(e) => Err(format!("request gagal: {e}")),
    }
}

/// POST GraphQL ke AppSync (API key/Cognito auth ada di APK, bukan di data dir).
pub fn appsync_query(query: &str, id_token: &str, label: &str) -> Result<(), String> {
    match agent().post(BASE_APPSYNC)
        .set("Authorization", id_token)
        .set("Content-Type", "application/json; charset=UTF-8")
        .send_json(json!({"query": query}))
    {
        Ok(r) => {
            let s = r.status();
            let b = r.into_string().map_err(|e| e.to_string())?;
            dump_response(label, s, b.as_bytes());
            Ok(())
        }
        Err(ureq::Error::Status(code, r)) => {
            let b = r.into_string().unwrap_or_default();
            dump_response(label, code, b.as_bytes());
            Ok(())
        }
        Err(e) => Err(format!("request gagal: {e}")),
    }
}

// ---------------------------------------------------------------- cli

fn usage() -> ! {
    eprintln!(
        "cloudre — dump API app backup ([REDACTED-PROJECT-ID])\n\n\
         PAKAI:\n  cloudre all '<ID_TOKEN>'   decode JWT + semua endpoint live (rekomendasi)\n\
         \x20 cloudre jwt '<ID_TOKEN>'   decode header+payload token saja\n\
         \x20 cloudre refresh            tukar refresh token (butuh key identitytoolkit)\n\
         \x20 cloudre hexdump <file>     hex dump file lokal\n\n\
         ENV: CLOUDRE_OUT=dir dump (default ./dump)\n\n\
         Konstanta: DEFAULT_UA, FIREBASE_API_KEY, BASE_*, EP_*, USER_ID, REFRESH_TOKEN_FAHMI5."
    );
    std::process::exit(2)
}

// ---------------------------------------------------------------- serve

/// Mode tanpa arg: HTTP server kecil di 127.0.0.1:8000 (health/status endpoint).
fn serve() -> ! {
    use std::net::TcpListener;
    let listener = TcpListener::bind("127.0.0.1:8000").expect("bind 8000");
    println!("cloudre serve di http://127.0.0.1:8000");
    for stream in listener.incoming() {
        let mut s = match stream { Ok(s) => s, Err(_) => continue };
        std::thread::spawn(move || {
            use std::io::{Read, Write};
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf);
            let body = serde_json::to_string(&json!({
                "service": "cloudre",
                "status": "ok",
                "uptime_epoch": now_epoch(),
            }))
            .unwrap();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = s.write_all(resp.as_bytes());
        });
    }
    unreachable!()
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() { serve(); }
    if let Ok(dir) = std::env::var("CLOUDRE_OUT") {
        std::env::set_current_dir(&dir).ok();
    } else {
        fs::create_dir_all(OUT_DIR).ok();
    }
    match args[0].as_str() {
        "refresh" => {
            let rt = &REFRESH_TOKEN_FAHMI5;
            match refresh_id_token(rt) {
                Ok(v) => println!("{}", serde_json::to_string_pretty(&v).unwrap()),
                Err(e) => { eprintln!("galat: {e}"); std::process::exit(1); }
            }
        }
        "jwt" => {
            let t = args.get(1).cloned().unwrap_or_default();
            let hdr = b64url(t.split('.').next().unwrap_or("")).map(|b| String::from_utf8_lossy(&b).into_owned());
            let pl = jwt_claims(&t);
            println!("header: {}", hdr.unwrap_or_default());
            println!("claims: {}", pl.as_ref().map(|v| v.to_string()).unwrap_or_default());
            if let Some(c) = pl.as_ref() {
                let now = now_epoch();
                println!("\nexp={} now={} sisa={}s ({})", c["exp"], now, c["exp"].as_i64().unwrap_or(0) - now as i64,
                    if c["exp"].as_i64().unwrap_or(0) > now as i64 {"VALID"} else {"EXPIRED"});
            }
        }
        "all" => {
            let t = args.get(1).cloned().unwrap_or_default();
            if t.is_empty() { usage(); }
            if let Some(c) = jwt_claims(&t) {
                println!("--- JWT claims ---\n{}\n", serde_json::to_string_pretty(&c).unwrap());
                fs::write(out_path("jwt_claims.json"), serde_json::to_string_pretty(&c).unwrap()).ok();
            }
            let uid = USER_ID;
            api_get(&format!("{}?user_folder={}", EP_BUCKET_COUNT, uid), &t, "bucket_count").ok();
            appsync_query("query { __schema { queryType { name } mutationType { name } } }", &t, "appsync_introspect").ok();
        }
        "hexdump" => {
            let p = args.get(1).cloned().unwrap_or_default();
            let b = fs::read(&p).unwrap_or_else(|e| { eprintln!("galat baca {p}: {e}"); std::process::exit(1); });
            print!("{}", hexdump(&b));
        }
        _ => usage(),
    }
}
