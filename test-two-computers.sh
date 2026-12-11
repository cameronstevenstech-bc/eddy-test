#!/usr/bin/env bash
# Plays two computers on one machine: "cameron" and "dana" each host the other's encrypted
# backup, send their own, and bring it back. Then it tries to break the rules.
# Needs: restic, curl, and eddy-test built (cargo build --release).
set -euo pipefail
BIN="${BIN:-$(dirname "$0")/target/release/eddy-test}"
SIM="$(mktemp -d /tmp/eddy-sim.XXXXXX)"
A="$SIM/cameron-pc"; B="$SIM/dana-pc"
mkdir -p "$A/files/Recipes" "$A/files/Photos" "$B/files/Letters"
pass=0; fail=0
ok()   { echo "  PASS  $*"; pass=$((pass+1)); }
bad()  { echo "  FAIL  $*"; fail=$((fail+1)); }
step() { echo; echo "== $*"; }

# Some files with words we can search for later.
echo "Grandma Stevens shortbread: butter, sugar, flour. Bake at 300F." > "$A/files/Recipes/Grandma shortbread.txt"
head -c 3000000 /dev/urandom > "$A/files/Photos/Three Sisters sunrise.jpg"
echo "Dear Cameron, the ski hill opens Saturday." > "$B/files/Letters/Note to Cameron.txt"
head -c 1500000 /dev/urandom > "$B/files/Letters/scan.pdf"

step "1. Each computer makes room for the other (private space, password, space limit)"
LINE_FOR_CAMERON=$(EDDY_TEST_HOME="$B/cfg" "$BIN" host add-buddy cameron --dir "$B/host" --quota 50M --address 127.0.0.1 --port 8802 | grep -o 'rest:http[^ ]*')
LINE_FOR_DANA=$(EDDY_TEST_HOME="$A/cfg" "$BIN" host add-buddy dana --dir "$A/host" --quota 50M --address 127.0.0.1 --port 8801 | grep -o 'rest:http[^ ]*')
[[ -n "$LINE_FOR_CAMERON" && -n "$LINE_FOR_DANA" ]] && ok "connection lines issued" || bad "no connection lines"

"$BIN" host serve --dir "$A/host" --listen 127.0.0.1:8801 > "$SIM/host-a.log" 2>&1 & HA=$!
"$BIN" host serve --dir "$B/host" --listen 127.0.0.1:8802 > "$SIM/host-b.log" 2>&1 & HB=$!
trap 'kill $HA $HB 2>/dev/null || true' EXIT
sleep 0.5

step "2. Each connects to the other (an encrypted repository is created at the buddy's)"
EDDY_TEST_HOME="$A/cfg" "$BIN" connect dana "$LINE_FOR_CAMERON" > "$SIM/connect-a.log" 2>&1 && ok "cameron -> dana's computer" || bad "cameron connect"
EDDY_TEST_HOME="$B/cfg" "$BIN" connect cameron "$LINE_FOR_DANA" > "$SIM/connect-b.log" 2>&1 && ok "dana -> cameron's computer" || bad "dana connect"

step "3. Both send their files (encrypted before they leave)"
EDDY_TEST_HOME="$A/cfg" "$BIN" send dana "$A/files" > "$SIM/send-a.log" 2>&1 && ok "cameron's files stored at dana's" || bad "cameron send"
EDDY_TEST_HOME="$B/cfg" "$BIN" send cameron "$B/files" --limit-upload 2048 > "$SIM/send-b.log" 2>&1 && ok "dana's files stored at cameron's (Slow-Flow: 2 MiB/s limit)" || bad "dana send"

step "4. No snooping: can the host read anything?"
SNOOP=$("$BIN" host snoop cameron --dir "$B/host" --look-for "Grandma" --look-for "shortbread" --look-for "Three Sisters" --look-for "Recipes")
echo "$SNOOP" | sed 's/^/        /'
echo "$SNOOP" | grep -q FOUND && bad "dana's computer can read cameron's names or words" || ok "dana's computer sees none of cameron's names or words"
SNOOP=$("$BIN" host snoop dana --dir "$A/host" --look-for "ski hill" --look-for "Note to Cameron" --look-for "Letters")
echo "$SNOOP" | grep -q FOUND && bad "cameron's computer can read dana's files" || ok "cameron's computer sees none of dana's names or words"

step "5. Bring it back, both ways, and compare fingerprints"
EDDY_TEST_HOME="$A/cfg" "$BIN" verify dana "$A/files" && ok "cameron's files came back identical" || bad "cameron verify"
EDDY_TEST_HOME="$B/cfg" "$BIN" verify cameron "$B/files" && ok "dana's files came back identical" || bad "dana verify"
EDDY_TEST_HOME="$A/cfg" "$BIN" fetch dana --to "$SIM/restored-a" > /dev/null 2>&1
diff -r "$A/files" "$SIM/restored-a/${A#/}/files" > /dev/null && ok "full restore of cameron's folder matches byte for byte" || bad "restore differs"

step "6. Change a file and send again: only the change travels"
echo "Add a pinch of salt." >> "$A/files/Recipes/Grandma shortbread.txt"
BEFORE=$(du -sb "$B/host/cameron" | cut -f1)
EDDY_TEST_HOME="$A/cfg" "$BIN" send dana "$A/files" > "$SIM/send-a2.log" 2>&1
AFTER=$(du -sb "$B/host/cameron" | cut -f1)
GROWN=$((AFTER-BEFORE))
echo "        stored at dana's grew by $GROWN bytes (the 3 MB photo wasn't sent again)"
[[ $GROWN -lt 200000 ]] && ok "second send carried only the change" || bad "second send grew by $GROWN"
N=$(EDDY_TEST_HOME="$A/cfg" "$BIN" list dana 2>/dev/null | grep -c eddy-test || true)
[[ $N -eq 2 ]] && ok "two dated backups at dana's" || bad "expected 2 backups, found $N"
EDDY_TEST_HOME="$A/cfg" "$BIN" check dana --sample 100% > "$SIM/check.log" 2>&1 && ok "restic check: every stored byte reads back and verifies" || bad "check failed"

step "7. Append-only: the client can't delete or change what's stored"
REPO=$(grep -o 'rest:http[^"]*' "$A/cfg/buddies.toml")
if RESTIC_REPOSITORY="$REPO" RESTIC_PASSWORD_FILE="$A/cfg/dana.passphrase" restic forget latest --prune > "$SIM/forget.log" 2>&1; then
  bad "a backup was deleted"
else
  N=$(EDDY_TEST_HOME="$A/cfg" "$BIN" list dana 2>/dev/null | grep -c eddy-test || true)
  [[ $N -eq 2 ]] && ok "deleting a backup was refused; both backups still there" || bad "backups changed ($N)"
fi
U=$(echo "$LINE_FOR_CAMERON" | sed -E 's#rest:http://([^:]+):([^@]+)@.*#\1:\2#')
SOME=$(ls "$B/host/cameron/snapshots" | head -1)
CODE=$(curl -s -o /dev/null -w '%{http_code}' -u "$U" -X POST --data-binary "tampered" "http://127.0.0.1:8802/cameron/snapshots/$SOME")
[[ $CODE == 403 ]] && ok "overwriting a stored file refused ($CODE)" || bad "overwrite gave $CODE"

step "8. Private: each buddy reaches only their own space"
CODE=$(curl -s -o /dev/null -w '%{http_code}' -u "$U" "http://127.0.0.1:8801/dana/config")
[[ $CODE == 401 ]] && ok "cameron's password doesn't open anything on cameron's own host for dana ($CODE)" || bad "got $CODE"
EDDY_TEST_HOME="$B/cfg" "$BIN" host add-buddy someone --dir "$B/host" --quota 1M > /dev/null
CODE=$(curl -s -o /dev/null -w '%{http_code}' -u "$U" "http://127.0.0.1:8802/someone/config")
[[ $CODE == 403 ]] && ok "cameron can't reach another buddy's space on dana's computer ($CODE)" || bad "got $CODE"
CODE=$(curl -s -o /dev/null -w '%{http_code}' -u "cameron:wrong-password" "http://127.0.0.1:8802/cameron/config")
[[ $CODE == 401 ]] && ok "wrong password refused ($CODE)" || bad "got $CODE"

step "9. Damaged in transit: the host checks every upload against its name"
NAME=$(printf 'original' | sha256sum | cut -d' ' -f1)
CODE=$(curl -s -o /dev/null -w '%{http_code}' -u "$U" -X POST --data-binary "changed on the way" "http://127.0.0.1:8802/cameron/data/$NAME")
[[ $CODE == 400 ]] && ok "damaged upload refused ($CODE)" || bad "got $CODE"

step "10. Space limit: a 1 MB buddy can't store 3 MB"
LINE_TINY=$(EDDY_TEST_HOME="$B/cfg" "$BIN" host add-buddy tiny --dir "$B/host" --quota 1M --address 127.0.0.1 --port 8802 | grep -o 'rest:http[^ ]*')
EDDY_TEST_HOME="$SIM/tiny-cfg" "$BIN" connect dana "$LINE_TINY" > /dev/null 2>&1
if EDDY_TEST_HOME="$SIM/tiny-cfg" timeout 120 "$BIN" send dana "$A/files/Photos" > "$SIM/send-tiny.log" 2>&1; then
  bad "went over the space limit"
else
  USED=$(du -sb "$B/host/tiny" | cut -f1)
  [[ $USED -le 1048576 ]] && ok "upload stopped at the agreed limit ($USED bytes used of 1 MiB)" || bad "used $USED"
fi

step "11. The computer is gone: restore with nothing but the recovery kit"
EDDY_TEST_HOME="$A/cfg" "$BIN" recovery-kit dana --to "$SIM/usb-key" > /dev/null
KIT="$SIM/usb-key/csEddy-recovery-dana.txt"
R=$(grep '^Repository:' "$KIT" | cut -d' ' -f2-); P=$(grep '^Passphrase:' "$KIT" | cut -d' ' -f2-)
printf '%s' "$P" > "$SIM/kit-pass.txt"
RESTIC_PASSWORD_FILE="$SIM/kit-pass.txt" restic -r "$R" restore latest --target "$SIM/new-computer" > /dev/null 2>&1
diff -r "$A/files" "$SIM/new-computer/${A#/}/files" > /dev/null && ok "everything back on a 'new computer' from the kit alone" || bad "kit restore differs"

echo
echo "Result: $pass passed, $fail failed.   (Workspace: $SIM)"
[[ $fail -eq 0 ]]
