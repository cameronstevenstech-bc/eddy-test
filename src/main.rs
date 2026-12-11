//! eddy-test: a csEddy test bench. Run it on two computers to send encrypted backups to each
//! other and bring them back, in both directions.
//!
//! Each computer can be a **host** (keeps a buddy's encrypted backup, append-only, within an
//! agreed space limit) and a **client** (encrypts its own files with restic and sends them to a
//! buddy's host). Encryption happens on the client, before anything leaves; the host only ever
//! sees unreadable data.

mod host;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    process::Command,
};

#[derive(Parser)]
#[command(name = "eddy-test", version, about = "csEddy test bench: encrypted backups to a buddy's computer, and back")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Keep backups for your buddies on this computer
    Host {
        #[command(subcommand)]
        action: HostCmd,
    },
    /// Connect to a buddy's computer: creates an encrypted repository there
    Connect {
        /// A name for this buddy, e.g. dana
        buddy: String,
        /// The connection line the buddy's host printed (rest:http://...)
        url: String,
    },
    /// Encrypt a folder and send it to a buddy (only changes after the first time)
    Send {
        buddy: String,
        folder: PathBuf,
        /// Slow-Flow: upload speed limit in KiB/s
        #[arg(long)]
        limit_upload: Option<u32>,
    },
    /// List the backups stored at a buddy's
    List { buddy: String },
    /// Bring a backup back from a buddy, decrypting it here
    Fetch {
        buddy: String,
        /// Where to put the restored files
        #[arg(long)]
        to: PathBuf,
        /// Which backup (default: the latest)
        #[arg(long, default_value = "latest")]
        snapshot: String,
    },
    /// Bring the latest backup back to a temporary folder and compare every file's fingerprint
    /// with the originals
    Verify { buddy: String, folder: PathBuf },
    /// Ask restic to check the stored data (reads a sample of it)
    Check {
        buddy: String,
        /// How much of the data to read back, e.g. 10%
        #[arg(long, default_value = "10%")]
        sample: String,
    },
    /// Write a recovery kit (connection, passphrase, how to restore) to a folder, e.g. a USB key
    RecoveryKit {
        buddy: String,
        #[arg(long)]
        to: PathBuf,
    },
}

#[derive(Subcommand)]
enum HostCmd {
    /// Make room for a buddy: a private space, a password and a space limit
    AddBuddy {
        name: String,
        /// Where buddies' backups are kept on this computer
        #[arg(long)]
        dir: PathBuf,
        /// Agreed space limit, e.g. 50G
        #[arg(long, default_value = "10G")]
        quota: String,
        /// This computer's address as the buddy will reach it (e.g. its Tailscale name or IP)
        #[arg(long, default_value = "THIS-COMPUTER")]
        address: String,
        #[arg(long, default_value_t = 8800)]
        port: u16,
    },
    /// Start keeping backups (leave it running)
    Serve {
        #[arg(long)]
        dir: PathBuf,
        /// Address and port to listen on. Use the Tailscale address to accept only tunnel traffic.
        #[arg(long, default_value = "0.0.0.0:8800")]
        listen: String,
    },
    /// How much each buddy is using
    Status {
        #[arg(long)]
        dir: PathBuf,
    },
    /// Look at a buddy's stored backup as this host sees it, and search it for plain text
    Snoop {
        name: String,
        #[arg(long)]
        dir: PathBuf,
        /// Text to look for (file names, words from documents)
        #[arg(long = "look-for")]
        look_for: Vec<String>,
    },
}

/// This computer's buddies (as a client): where each one is, and where its passphrase is kept.
#[derive(Serialize, Deserialize, Default)]
struct Clients {
    #[serde(default)]
    buddy: BTreeMap<String, ClientEntry>,
}

#[derive(Serialize, Deserialize, Clone)]
struct ClientEntry {
    url: String,
    passphrase_file: PathBuf,
}

fn home() -> Result<PathBuf> {
    // EDDY_TEST_HOME lets one computer pretend to be two, for testing.
    if let Ok(h) = std::env::var("EDDY_TEST_HOME") {
        return Ok(PathBuf::from(h));
    }
    Ok(dirs::config_dir().context("no config directory")?.join("eddy-test"))
}

fn load_clients() -> Result<Clients> {
    let p = home()?.join("buddies.toml");
    if !p.exists() {
        return Ok(Clients::default());
    }
    Ok(toml::from_str(&fs::read_to_string(p)?)?)
}

fn save_clients(c: &Clients) -> Result<()> {
    let h = home()?;
    fs::create_dir_all(&h)?;
    let p = h.join("buddies.toml");
    fs::write(&p, toml::to_string_pretty(c)?)?;
    host::restrict(&p);
    Ok(())
}

fn entry(buddy: &str) -> Result<ClientEntry> {
    load_clients()?.buddy.get(buddy).cloned().with_context(|| format!("no buddy called {buddy}: connect first with `eddy-test connect {buddy} <url>`"))
}

/// Random, pronounceable words for passwords and passphrases (about 20 bits each).
pub fn random_words(n: usize) -> String {
    const C: &[u8] = b"bcdfghjklmnprstvwz";
    const V: &[u8] = b"aeiou";
    let mut buf = vec![0u8; n * 6];
    // The operating system's secure random source (getrandom on Linux, BCryptGenRandom on
    // Windows, getentropy on macOS).
    getrandom::getrandom(&mut buf).expect("no random source");
    let mut words = vec![];
    for w in 0..n {
        let mut s = String::new();
        for i in 0..6 {
            let b = buf[w * 6 + i] as usize;
            s.push(if i % 2 == 0 { C[b % C.len()] } else { V[b % V.len()] } as char);
        }
        words.push(s);
    }
    words.join("-")
}

fn restic(e: &ClientEntry) -> Command {
    let mut c = Command::new("restic");
    c.env("RESTIC_REPOSITORY", &e.url).env("RESTIC_PASSWORD_FILE", &e.passphrase_file);
    c
}

fn run(mut c: Command, what: &str) -> Result<()> {
    let st = c.status().with_context(|| format!("couldn't start restic for {what} (is restic installed?)"))?;
    if !st.success() {
        bail!("{what} failed (restic exit {})", st.code().unwrap_or(-1));
    }
    Ok(())
}

fn parse_size(s: &str) -> Result<u64> {
    let s = s.trim().to_uppercase();
    let (n, m) = match s.chars().last() {
        Some('K') => (&s[..s.len() - 1], 1u64 << 10),
        Some('M') => (&s[..s.len() - 1], 1 << 20),
        Some('G') => (&s[..s.len() - 1], 1 << 30),
        Some('T') => (&s[..s.len() - 1], 1 << 40),
        _ => (&s[..], 1),
    };
    Ok((n.parse::<f64>().with_context(|| format!("can't read size {s}"))? * m as f64) as u64)
}

fn fingerprints(root: &Path) -> Result<BTreeMap<PathBuf, blake3::Hash>> {
    let mut m = BTreeMap::new();
    for e in walkdir::WalkDir::new(root).into_iter().filter_map(|e| e.ok()).filter(|e| e.file_type().is_file()) {
        let mut h = blake3::Hasher::new();
        h.update_reader(fs::File::open(e.path())?)?;
        m.insert(e.path().strip_prefix(root)?.to_path_buf(), h.finalize());
    }
    Ok(m)
}

/// The folder's full path, without Windows' `\\?\` prefix (which `canonicalize` adds and
/// restic doesn't expect).
fn full_path(p: &Path) -> Result<PathBuf> {
    if !p.exists() {
        bail!("can't find {}", p.display());
    }
    Ok(std::path::absolute(p)?)
}

/// Where restic puts a folder when restoring into `target`: the folder's full path below it.
/// On Linux and macOS /home/me/Docs lands at target/home/me/Docs; on Windows C:\Users\me\Docs
/// lands at target\C\Users\me\Docs (the drive letter becomes a folder).
fn restored_location(target: &Path, folder: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = target.to_path_buf();
    for c in folder.components() {
        match c {
            Component::Prefix(p) => {
                let s = p.as_os_str().to_string_lossy();
                out.push(s.trim_end_matches(':'));
            }
            Component::RootDir | Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn main() {
    if let Err(e) = real_main() {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}

fn real_main() -> Result<()> {
    match Cli::parse().cmd {
        Cmd::Host { action } => match action {
            HostCmd::AddBuddy { name, dir, quota, address, port } => {
                let pw = host::add_buddy(&dir, &name, parse_size(&quota)?)?;
                println!("Room made for {name} ({quota}). Give {name} this line, privately (it includes their password):\n");
                println!("  eddy-test connect <a name for you> rest:http://{name}:{pw}@{address}:{port}/{name}/\n");
                println!("Then start hosting: eddy-test host serve --dir {}", dir.display());
            }
            HostCmd::Serve { dir, listen } => host::serve(&dir, &listen)?,
            HostCmd::Status { dir } => {
                let b = host::load_buddies(&dir)?;
                for (name, e) in &b.buddy {
                    let used = host::usage(&dir, name);
                    println!("{name:<12} {:>8.1} M of {:>8.1} M ({:.0}%)", used as f64 / 1048576.0, e.quota as f64 / 1048576.0, used as f64 * 100.0 / e.quota.max(1) as f64);
                }
            }
            HostCmd::Snoop { name, dir, look_for } => host::snoop(&dir, &name, &look_for)?,
        },
        Cmd::Connect { buddy, url } => {
            let mut c = load_clients()?;
            if c.buddy.contains_key(&buddy) {
                bail!("already connected to {buddy}");
            }
            let h = home()?;
            fs::create_dir_all(&h)?;
            let pf = h.join(format!("{buddy}.passphrase"));
            let pass = random_words(6);
            fs::write(&pf, &pass)?;
            host::restrict(&pf);
            let e = ClientEntry { url, passphrase_file: pf.clone() };
            let mut cmd = restic(&e);
            cmd.arg("init");
            run(cmd, "creating the encrypted repository")?;
            c.buddy.insert(buddy.clone(), e);
            save_clients(&c)?;
            println!("\nConnected to {buddy}. Your passphrase is in {} and nowhere else yet.", pf.display());
            println!("Make a recovery kit now: eddy-test recovery-kit {buddy} --to /media/<your USB key>");
        }
        Cmd::Send { buddy, folder, limit_upload } => {
            let e = entry(&buddy)?;
            let folder = full_path(&folder)?;
            let mut cmd = restic(&e);
            cmd.args(["backup", "--tag", "eddy-test"]).arg(&folder);
            if let Some(k) = limit_upload {
                cmd.args(["--limit-upload", &k.to_string()]);
            }
            run(cmd, "sending")?;
        }
        Cmd::List { buddy } => {
            let mut cmd = restic(&entry(&buddy)?);
            cmd.arg("snapshots");
            run(cmd, "listing")?;
        }
        Cmd::Fetch { buddy, to, snapshot } => {
            let mut cmd = restic(&entry(&buddy)?);
            cmd.args(["restore", &snapshot, "--target"]).arg(&to);
            run(cmd, "bringing it back")?;
            println!("Restored into {} (files keep their full original path inside it).", to.display());
        }
        Cmd::Verify { buddy, folder } => {
            let e = entry(&buddy)?;
            let folder = full_path(&folder)?;
            let tmp = std::env::temp_dir().join(format!("eddy-test-verify-{}", std::process::id()));
            let mut cmd = restic(&e);
            // The latest backup of this folder (restic matches the folder as it was sent).
            cmd.args(["restore", "latest", "--path"]).arg(&folder).arg("--target").arg(&tmp);
            run(cmd, "restoring to compare")?;
            let restored_root = restored_location(&tmp, &folder);
            let a = fingerprints(&folder)?;
            let b = fingerprints(&restored_root).unwrap_or_default();
            let mut ok = 0;
            let mut bad = vec![];
            for (p, h) in &a {
                match b.get(p) {
                    Some(h2) if h2 == h => ok += 1,
                    Some(_) => bad.push(format!("different: {}", p.display())),
                    None => bad.push(format!("missing:   {}", p.display())),
                }
            }
            // Clean up our own temporary restore.
            let _ = fs::remove_dir_all(&tmp);
            if bad.is_empty() {
                println!("Verified: all {ok} file(s) came back from {buddy} identical (BLAKE3 fingerprints match).");
            } else {
                println!("{ok} file(s) identical, {} not:", bad.len());
                for b in &bad {
                    println!("  {b}");
                }
                println!("(Files changed since the last send show up here too: send again, then verify.)");
                std::process::exit(2);
            }
        }
        Cmd::Check { buddy, sample } => {
            let mut cmd = restic(&entry(&buddy)?);
            cmd.args(["check", &format!("--read-data-subset={sample}")]);
            run(cmd, "checking")?;
        }
        Cmd::RecoveryKit { buddy, to } => {
            let e = entry(&buddy)?;
            fs::create_dir_all(&to)?;
            let kit = to.join(format!("csEddy-recovery-{buddy}.txt"));
            let pass = fs::read_to_string(&e.passphrase_file)?;
            fs::write(
                &kit,
                format!(
                    "csEddy recovery kit (test) for the backup at {buddy}'s\n\n\
                     KEEP THIS SAFE AND AWAY FROM YOUR COMPUTER. Anyone with this file can read the backup.\n\n\
                     Repository: {}\nPassphrase: {}\n\n\
                     HOW TO RESTORE, on any computer:\n\
                     1. Install restic (https://restic.net), and reconnect to {buddy}'s computer (e.g. Tailscale).\n\
                     2. Save the passphrase above in a file, e.g. pass.txt.\n\
                     3. restic -r '<repository>' --password-file pass.txt snapshots\n\
                     4. restic -r '<repository>' --password-file pass.txt restore latest --target ~/restored\n",
                    e.url,
                    pass.trim()
                ),
            )?;
            host::restrict(&kit);
            println!("Recovery kit written to {}. Test it once, then keep it somewhere safe, away from this computer.", kit.display());
        }
    }
    Ok(())
}
