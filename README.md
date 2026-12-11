# eddy-test: the csEddy test bench

Try csEddy's buddy backup between **two real computers** before csEddy exists: each computer
keeps the other's backup, encrypted so the host can't read it, and each brings its own
files back.

- **Encryption:** restic (AES-256, with every piece authenticated), done on *your* computer
  before anything is sent.
- **The host** is built in: a small server that speaks restic's REST protocol. It is:
  - **private**: each buddy reaches only their own space, with their own password;
  - **append-only**: a buddy can add backups but never change or delete stored ones;
  - **limited**: each buddy gets an agreed space quota;
  - **checked**: every upload is checked against its SHA-256 name, so damage in transit is
    refused.
- **Proof:** `verify` brings the backup back to a temporary folder and compares every file's
  BLAKE3 fingerprint with the original. `host snoop` shows what the host can see, and
  searches the stored data for words from your files.

This is a test bench, not csEddy. The plain-text password in the connection line and the plain
HTTP connection are only safe **inside a WireGuard tunnel** such as Tailscale (see below).

## Build

You need Rust and restic (`sudo apt install restic` on Kubuntu).

```bash
cd eddy-test
cargo build --release
cp target/release/eddy-test ~/.local/bin/
```

## Windows (and macOS)

eddy-test is written to run on Windows and macOS as well as Linux. It hasn't yet been run on a
real Windows or Mac computer.

**Get restic:** download it from restic.net (GitHub releases), or use a package manager
(`winget search restic`, `scoop install restic`, or `brew install restic` on a Mac). Check
with `restic version`.

**Get eddy-test,** either way:
- **Build it there:** install Rust from rustup.rs (on Windows it offers to install the Visual
  Studio build tools it needs), then run `cargo build --release` in the `eddy-test` folder. The
  program is `target\release\eddy-test.exe`.
- **Let GitHub build it:** push this folder to a GitHub repository. The included workflow
  (`.github/workflows/build.yml`) builds Linux, Windows and macOS versions on every push, and
  they appear under the run's **Artifacts**.

**Differences on Windows:**
- Settings and passphrases are kept in `%APPDATA%\eddy-test` (only your Windows account can
  read that folder).
- Windows Firewall asks the first time `host serve` listens. Allow it for **Private** networks
  only, and listen on the Tailscale address (100.x.y.z), not `0.0.0.0`.
- Folder paths work as usual: `eddy-test send buddy "C:\Users\Cameron\Documents"`.
- `test-two-computers.sh` is a bash script. Use it on Linux or macOS. On Windows, follow the
  two-computer steps below in PowerShell.

## Try it on one computer first

```bash
./test-two-computers.sh
```

This plays two computers ("cameron" and "dana") on one machine. Both send and fetch, then it
tries to break every rule:

- snooping;
- deleting and overwriting stored backups;
- reaching another buddy's space;
- a wrong password;
- damaged uploads;
- going over the space limit;
- restoring with nothing but the recovery kit.

Each check prints PASS or FAIL.

## Two real computers

The examples below use Cameron's OptiPlex (`optiplex`) and a buddy's computer (`buddy-pc`).
Each runs both a host and a client.

### 1. Let the two computers find each other: Tailscale

Install Tailscale on both computers (`curl -fsSL https://tailscale.com/install.sh | sh`, then
`sudo tailscale up`).

- **Same account** (your own two computers): they see each other straight away.
- **Two people** (a real buddy): each of you shares just your backup computer with the other.
  In the admin console, open **Machines**, then the machine's **⋯** menu, then **Share**. The
  other person accepts the link. Only that one machine is shared, not your whole network.

Check: `tailscale status` lists the other computer. Note its name (MagicDNS) or its
100.x.y.z address.

### 2. Each host makes room for the other

On **buddy-pc**:

```bash
eddy-test host add-buddy cameron --dir ~/eddy-host --quota 50G --address buddy-pc
eddy-test host serve --dir ~/eddy-host --listen <buddy-pc's Tailscale IP>:8800
```

`add-buddy` prints a connection line. Send it to Cameron privately, because it contains his
password. Listening on the Tailscale address means only tunnel traffic can reach the host.

Do the same on **optiplex** for the buddy.

### 3. Connect, send, check, bring back

On **optiplex**:

```bash
eddy-test connect buddy 'rest:http://cameron:<password>@buddy-pc:8800/cameron/'
eddy-test recovery-kit buddy --to /media/camerons/<USB key>   # do this now, then test it
eddy-test send buddy ~/Documents --limit-upload 1024         # Slow-Flow: 1 MiB/s
eddy-test list buddy
eddy-test verify buddy ~/Documents                           # every fingerprint compared
eddy-test check buddy --sample 10%                           # restic reads back a sample
eddy-test fetch buddy --to ~/restored                        # bring it all back
```

On **buddy-pc**, `eddy-test host snoop cameron --dir ~/eddy-host --look-for "Documents"`
shows what that computer can see of Cameron's backup: nothing readable.

## Commands

| Command | What it does |
|---|---|
| `host add-buddy <name> --dir D [--quota 10G] [--address A] [--port 8800]` | Make room for a buddy, and print their connection line. |
| `host serve --dir D [--listen ADDR:PORT]` | Keep buddies' backups (leave it running). |
| `host status --dir D` | Space used by each buddy, against their limit. |
| `host snoop <name> --dir D --look-for TEXT…` | What the host can see, and a search for plain text. |
| `connect <buddy> <url>` | Create your encrypted repository at a buddy's. A new passphrase is generated and kept in `~/.config/eddy-test/`. |
| `send <buddy> <folder> [--limit-upload KiB/s]` | Encrypt and send. Only changes travel after the first time. |
| `list <buddy>` | Your backups at that buddy's. |
| `verify <buddy> <folder>` | Restore to a temporary folder, compare fingerprints, then clean up. |
| `check <buddy> [--sample 10%]` | restic re-reads part of the stored data and checks it. |
| `fetch <buddy> --to <dir>` | Bring the latest backup back (or `--snapshot <id>`). |
| `recovery-kit <buddy> --to <dir>` | Write the connection, passphrase and restore steps (e.g. to a USB key). |

## Known limits (it's a test bench)

- The host keeps each upload in memory while checking it. restic's pieces are small (16 MiB by
  default), so this is fine, but it isn't tuned for many buddies at once.
- Old backups aren't pruned. On an append-only host that's the host's job, and it's left for
  csEddy.
- No Shallows yet: everything is encrypted.
- Tested on Linux. Windows and macOS builds are untested so far.
