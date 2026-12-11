//! The host side: a small server that speaks restic's REST protocol, so a buddy's restic can
//! store its (already encrypted) backup here.
//!
//! Rules, as in the csEddy design:
//! - **Private:** each buddy has a name and a password, and can reach only their own folder.
//! - **Append-only:** nothing stored can be changed or deleted by the buddy. Only lock files
//!   (restic's "I'm working" notes) can be removed. Old backups are pruned on the host.
//! - **Space limit:** each buddy has an agreed quota; uploads that would pass it are refused.
//! - **Checked on arrival:** restic names every file after the SHA-256 of its contents, so the
//!   host checks each upload against its name and refuses anything damaged in transit.

use anyhow::{bail, Context, Result};
use base64::Engine;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    path::{Path, PathBuf},
};
use tiny_http::{Header, Method, Request, Response, Server, StatusCode};

const TYPES: [&str; 5] = ["data", "keys", "locks", "snapshots", "index"];

#[derive(Serialize, Deserialize, Default)]
pub struct Buddies {
    #[serde(default)]
    pub buddy: BTreeMap<String, BuddyEntry>,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct BuddyEntry {
    /// BLAKE3 of the password; the password itself is never stored here.
    pub password_hash: String,
    /// Agreed space limit in bytes.
    pub quota: u64,
}

fn buddies_path(dir: &Path) -> PathBuf {
    dir.join("buddies.toml")
}

pub fn load_buddies(dir: &Path) -> Result<Buddies> {
    let p = buddies_path(dir);
    if !p.exists() {
        return Ok(Buddies::default());
    }
    Ok(toml::from_str(&fs::read_to_string(&p)?)?)
}

fn save_buddies(dir: &Path, b: &Buddies) -> Result<()> {
    fs::create_dir_all(dir)?;
    let p = buddies_path(dir);
    fs::write(&p, toml::to_string_pretty(b)?)?;
    restrict(&p);
    Ok(())
}

pub fn restrict(p: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o600));
    }
}

fn valid_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 32 && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// Make room for a buddy: a private folder, a password and a space limit. Returns the password.
pub fn add_buddy(dir: &Path, name: &str, quota: u64) -> Result<String> {
    if !valid_name(name) {
        bail!("a buddy name uses letters, digits, - and _ only (up to 32)");
    }
    let mut b = load_buddies(dir)?;
    if b.buddy.contains_key(name) {
        bail!("{name} already has room here; remove them first to start again");
    }
    let password = crate::random_words(5);
    b.buddy.insert(name.into(), BuddyEntry { password_hash: blake3::hash(password.as_bytes()).to_hex().to_string(), quota });
    save_buddies(dir, &b)?;
    fs::create_dir_all(dir.join(name))?;
    Ok(password)
}

pub fn usage(dir: &Path, name: &str) -> u64 {
    walkdir::WalkDir::new(dir.join(name)).into_iter().filter_map(|e| e.ok()).filter(|e| e.file_type().is_file()).filter_map(|e| e.metadata().ok()).map(|m| m.len()).sum()
}

pub fn serve(dir: &Path, listen: &str) -> Result<()> {
    let dir = dir.to_path_buf();
    if load_buddies(&dir)?.buddy.is_empty() {
        bail!("no buddies yet: add one with `eddy-test host add-buddy <name> --dir {}`", dir.display());
    }
    let server = Server::http(listen).map_err(|e| anyhow::anyhow!("can't listen on {listen}: {e}"))?;
    println!("Hosting buddy backups from {} on {listen}. Append-only; each buddy sees only their own space.", dir.display());
    for req in server.incoming_requests() {
        let line = format!("{} {}", req.method(), req.url());
        match handle(&dir, req) {
            Ok(code) => {
                if code >= 400 {
                    println!("  {code}  {line}");
                }
            }
            Err(e) => eprintln!("  error {line}: {e:#}"),
        }
    }
    Ok(())
}

fn respond(req: Request, code: u16, body: Vec<u8>, content_type: Option<&str>) -> Result<u16> {
    let mut r = Response::from_data(body).with_status_code(StatusCode(code));
    if let Some(ct) = content_type {
        r = r.with_header(Header::from_bytes("Content-Type", ct).unwrap());
    }
    if code == 401 {
        r = r.with_header(Header::from_bytes("WWW-Authenticate", "Basic realm=\"csEddy\"").unwrap());
    }
    req.respond(r)?;
    Ok(code)
}

fn header<'a>(req: &'a Request, name: &'static str) -> Option<&'a str> {
    req.headers().iter().find(|h| h.field.equiv(name)).map(|h| h.value.as_str())
}

/// Who is asking? Returns the buddy name if the password matches.
fn authenticate(dir: &Path, req: &Request) -> Option<String> {
    let v = header(req, "Authorization")?;
    let enc = v.strip_prefix("Basic ")?;
    let raw = base64::engine::general_purpose::STANDARD.decode(enc).ok()?;
    let s = String::from_utf8(raw).ok()?;
    let (user, pass) = s.split_once(':')?;
    let b = load_buddies(dir).ok()?;
    let e = b.buddy.get(user)?;
    // Compare hashes in constant time (blake3's Hash equality is constant-time).
    let want = blake3::Hash::from_hex(&e.password_hash).ok()?;
    if blake3::hash(pass.as_bytes()) == want {
        Some(user.to_string())
    } else {
        None
    }
}

fn handle(dir: &Path, mut req: Request) -> Result<u16> {
    let Some(user) = authenticate(dir, &req) else {
        return respond(req, 401, b"who are you?".to_vec(), None);
    };
    let url = req.url().to_string();
    let (path, query) = url.split_once('?').unwrap_or((&url, ""));
    let parts: Vec<&str> = path.trim_matches('/').split('/').filter(|s| !s.is_empty()).collect();
    // Private repositories: the first part of the path must be the buddy's own name.
    if parts.first() != Some(&user.as_str()) {
        return respond(req, 403, b"that space isn't yours".to_vec(), None);
    }
    let repo = dir.join(&user);
    let method = req.method().clone();
    match (&method, &parts[1..]) {
        (Method::Post, []) if query.contains("create=true") => {
            for t in TYPES {
                fs::create_dir_all(repo.join(t))?;
            }
            respond(req, 200, vec![], None)
        }
        (Method::Delete, []) => respond(req, 403, b"append-only: the repository can't be deleted by a buddy".to_vec(), None),
        (Method::Get, [t]) if TYPES.contains(t) => {
            let v2 = header(&req, "Accept").map(|a| a.contains("rest.v2")).unwrap_or(false);
            let mut items = vec![];
            if let Ok(rd) = fs::read_dir(repo.join(t)) {
                for e in rd.flatten() {
                    let name = e.file_name().to_string_lossy().to_string();
                    if name.starts_with('.') {
                        continue;
                    }
                    let size = e.metadata().map(|m| m.len()).unwrap_or(0);
                    items.push((name, size));
                }
            }
            items.sort();
            if v2 {
                let j: Vec<serde_json::Value> = items.iter().map(|(n, s)| serde_json::json!({"name": n, "size": s})).collect();
                respond(req, 200, serde_json::to_vec(&j)?, Some("application/vnd.x.restic.rest.v2"))
            } else {
                let j: Vec<&String> = items.iter().map(|(n, _)| n).collect();
                respond(req, 200, serde_json::to_vec(&j)?, Some("application/vnd.x.restic.rest.v1"))
            }
        }
        (_, ["config"]) => file_op(req, &method, &repo.join("config"), "config", dir, &user, false),
        (_, [t, name]) if TYPES.contains(t) => {
            if !(name.len() == 64 && name.chars().all(|c| c.is_ascii_hexdigit())) {
                return respond(req, 400, b"bad name".to_vec(), None);
            }
            let deletable = *t == "locks";
            file_op(req, &method, &repo.join(t).join(name), name, dir, &user, deletable)
        }
        _ => {
            let _ = req.as_reader().read_to_end(&mut vec![]);
            respond(req, 404, vec![], None)
        }
    }
}

fn file_op(mut req: Request, method: &Method, p: &Path, name: &str, dir: &Path, user: &str, deletable: bool) -> Result<u16> {
    match method {
        Method::Head => match fs::metadata(p) {
            Ok(m) => {
                let r = Response::empty(200).with_header(Header::from_bytes("Content-Length", m.len().to_string()).unwrap());
                req.respond(r)?;
                Ok(200)
            }
            Err(_) => respond(req, 404, vec![], None),
        },
        Method::Get => {
            let Ok(data) = fs::read(p) else { return respond(req, 404, vec![], None) };
            if let Some(range) = header(&req, "Range").and_then(|r| r.strip_prefix("bytes=")).map(str::to_string) {
                let (a, b) = range.split_once('-').context("bad range")?;
                let len = data.len() as u64;
                let (start, end) = if a.is_empty() {
                    let n: u64 = b.parse()?;
                    (len.saturating_sub(n), len.saturating_sub(1))
                } else {
                    let s: u64 = a.parse()?;
                    let e: u64 = if b.is_empty() { len.saturating_sub(1) } else { b.parse::<u64>()?.min(len.saturating_sub(1)) };
                    (s, e)
                };
                if start >= len || start > end {
                    return respond(req, 416, vec![], None);
                }
                let part = data[start as usize..=end as usize].to_vec();
                let r = Response::from_data(part)
                    .with_status_code(StatusCode(206))
                    .with_header(Header::from_bytes("Content-Range", format!("bytes {start}-{end}/{len}")).unwrap());
                req.respond(r)?;
                return Ok(206);
            }
            respond(req, 200, data, Some("binary/octet-stream"))
        }
        Method::Post => {
            if p.exists() {
                let _ = req.as_reader().read_to_end(&mut vec![]);
                return respond(req, 403, b"append-only: already stored, can't be replaced".to_vec(), None);
            }
            // Space limit, agreed with the buddy.
            let quota = load_buddies(dir)?.buddy.get(user).map(|e| e.quota).unwrap_or(0);
            let incoming = req.body_length().unwrap_or(0) as u64;
            if usage(dir, user) + incoming > quota {
                let _ = req.as_reader().read_to_end(&mut vec![]);
                return respond(req, 413, b"over the agreed space limit".to_vec(), None);
            }
            let mut body = vec![];
            req.as_reader().read_to_end(&mut body)?;
            if name != "config" {
                let got = hex(&Sha256::digest(&body));
                if got != name {
                    return respond(req, 400, b"damaged in transit: contents don't match the name".to_vec(), None);
                }
            }
            let tmp = p.with_extension("part");
            {
                let mut f = fs::File::create(&tmp)?;
                f.write_all(&body)?;
                f.sync_all()?;
            }
            fs::rename(&tmp, p)?;
            respond(req, 200, vec![], None)
        }
        Method::Delete => {
            if !deletable {
                return respond(req, 403, b"append-only: stored backups can't be deleted by a buddy".to_vec(), None);
            }
            match fs::remove_file(p) {
                Ok(()) => respond(req, 200, vec![], None),
                Err(_) => respond(req, 404, vec![], None),
            }
        }
        _ => respond(req, 405, vec![], None),
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// What the host can see of a buddy's backup, and a search for some plain text in it, to show
/// that names and contents are unreadable here.
pub fn snoop(dir: &Path, name: &str, look_for: &[String]) -> Result<()> {
    let root = dir.join(name);
    let mut files = 0u64;
    let mut bytes = 0u64;
    let mut found: Vec<(String, String)> = vec![];
    for e in walkdir::WalkDir::new(&root).into_iter().filter_map(|e| e.ok()).filter(|e| e.file_type().is_file()) {
        files += 1;
        let data = fs::read(e.path())?;
        bytes += data.len() as u64;
        for t in look_for {
            if !t.is_empty() && data.windows(t.len()).any(|w| w == t.as_bytes()) {
                found.push((t.clone(), e.path().strip_prefix(&root).unwrap_or(e.path()).display().to_string()));
            }
        }
    }
    println!("What this computer holds for {name}: {files} file(s), {} bytes.", bytes);
    println!("File names here are random-looking codes; nothing names your buddy's files or folders.");
    for t in look_for {
        match found.iter().find(|(x, _)| x == t) {
            Some((_, f)) => println!("  FOUND \"{t}\" in {f}  <- readable!"),
            None => println!("  \"{t}\": not found anywhere (unreadable here)"),
        }
    }
    Ok(())
}
