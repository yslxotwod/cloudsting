#!/usr/bin/env bash
# 20_console_hijack.sh — cloudsting module 20: the console session the API key never was
# Verbs: --scan | --cookies <store> | --logins <store> | --tokens | --grab <store> | --durations | --classify | --providers | --browsers | --status-tsv | --menu | --selftest
set -u
umask 077

unset CS_MOD_DIR

MODULE_ID="20_console_hijack"
MOD_NAME="Console Hijack"
MOD_VERSION="0.1.0"
# shellcheck source=../data/lib/core.sh
source "$(dirname "${BASH_SOURCE[0]}")/../data/lib/core.sh"

MOD_DIR="$CS_MOD_DIR"
export MOD_DIR

RUN_ID="$CS_RUN_ID"
export RUN_ID

OUT_DIR="$CS_LOOT/console_hijack"
mkdir -p "$OUT_DIR" 2>/dev/null || true

# ── helpers ──────────────────────────────────────────────────────
ch_log() { printf '[%s] %s\n' "$MODULE_ID" "$*" >&2; }

ch_have_sqlite() { python3 -c 'import sqlite3' >/dev/null 2>&1; }

# Every store is read from a copy: a live browser holds the file open, and WAL
# frames would otherwise be missed. Copying is also what makes the proof
# reproducible after the browser closes.
ch_copy_store() {
    local src="${1:?src}" dst="${2:?dst}"
    mkdir -p "$(dirname "$dst")" 2>/dev/null || true
    cp -pR "$src" "$dst" 2>/dev/null || return 1
    # the WAL carries recent writes; a store without one reads fine without it
    [[ -f "$src-wal" ]] && cp -p "$src-wal" "$dst-wal" 2>/dev/null
    [[ -f "$src-shm" ]] && cp -p "$src-shm" "$dst-shm" 2>/dev/null
    return 0
}

ch_file_sha() { sha1sum "$1" 2>/dev/null | awk '{print substr($1,1,12)}'; }

ch_mode() { stat -c '%a' "$1" 2>/dev/null || printf 'unknown'; }

# Whether an account other than the owner can read this. The digits are an
# octal permission mask, not a range: 600 and 700 are private and reading them
# as "starts with 6 or 7" is how a checker ends up flagging every store on the
# host. Bit 004 is other-read, 040 is group-read.
ch_other_can_read() {
    local m="${1:-}" perm
    [[ "$m" =~ ^[0-7]{3,4}$ ]] || return 1
    perm=$((8#$m))
    (( perm & 8#004 )) && return 0
    return 1
}

ch_group_can_read() {
    local m="${1:-}" perm
    [[ "$m" =~ ^[0-7]{3,4}$ ]] || return 1
    perm=$((8#$m))
    (( perm & 8#040 )) && return 0
    return 1
}

# ── browsers ─────────────────────────────────────────────────────
# id, home-relative root, family. The two families keep their cookies in
# entirely different shapes, so the family decides which reader is used.
ch_browsers() {
    cat <<'BROWSERS'
google-chrome	.config/google-chrome	chromium
chromium	.config/chromium	chromium
brave	.config/BraveSoftware/Brave-Browser	chromium
edge	.config/microsoft-edge	chromium
vivaldi	.config/vivaldi	chromium
opera	.config/opera	chromium
yandex	.config/yandex-browser	chromium
chromium-flatpak	.var/app/org.chromium.Chromium/config/chromium	chromium
chrome-snap	snap/chromium/common/chromium	chromium
firefox	.mozilla/firefox	firefox
librewolf	.librewolf	firefox
waterfox	.waterfox	firefox
BROWSERS
}

# profile directories under a browser root, one per line
ch_profiles() {
    local root="${1:?root}" family="${2:?family}" d
    case "$family" in
        chromium)
            # Default and Profile N; also the odd named profile
            for d in "$root"/Default "$root"/Profile\ *; do
                [[ -d "$d" ]] && printf '%s\n' "$d"
            done ;;
        firefox)
            # the profile directory is named randomly, and profiles.ini names
            # the default one; every directory with a pref store is fine
            for d in "$root"/*/; do
                d="${d%/}"
                [[ -f "$d/prefs.js" || -f "$d/cookies.sqlite" ]] && printf '%s\n' "$d"
            done ;;
    esac
}

# The store paths that matter, per family: cookies, saved logins, and the
# local-storage area where the console keeps its session object.
ch_stores() {
    local prof="${1:?profile}" family="${2:?family}"
    case "$family" in
        chromium)
            printf '%s\t%s\n' cookies      "$prof/Cookies"
            printf '%s\t%s\n' logins       "$prof/Login Data"
            printf '%s\t%s\n' localstorage "$prof/Local Storage/leveldb"
            printf '%s\t%s\n' session      "$prof/Sessions" ;;
        firefox)
            printf '%s\t%s\n' cookies      "$prof/cookies.sqlite"
            printf '%s\t%s\n' logins       "$prof/logins.json"
            printf '%s\t%s\n' session      "$prof/sessionstore-backups" ;;
    esac
}

# ── consoles ─────────────────────────────────────────────────────
# id, label, host patterns (comma separated), documented session lifetime, and
# whether the provider rebinds the session to an address. The last two are what
# make a stolen console session worth more than a stolen API key.
ch_providers() {
    cat <<'PROVIDERS'
aws-console	AWS Management Console	*.aws.amazon.com,signin.aws.amazon.com	12h	no
aws-sso	AWS IAM Identity Center	*.awsapps.com	8h	no
azure-portal	Azure Portal	portal.azure.com,*.microsoftonline.com,login.microsoftonline.com	90d-refresh	no
gcp-console	Google Cloud Console	console.cloud.google.com	shared-session	no
gcp-account	Google Account (not console)	*.google.com,accounts.google.com	shared-session	no
oci-console	Oracle Cloud Console	*.oraclecloud.com	shared-session	no
do-console	DigitalOcean Control Panel	cloud.digitalocean.com	30d	no
alibaba-console	Alibaba Cloud Console	*.aliyuncs.com,account.alibabacloud.com	shared-session	no
tencent-console	Tencent Cloud Console	console.cloud.tencent.com	shared-session	no
ibm-console	IBM Cloud	console.ibm.com	shared-session	no
cloudflare-dash	Cloudflare Dashboard	dash.cloudflare.com	30d	no
hetzner-console	Hetzner Cloud	console.hetzner.cloud	shared-session	no
vultr-console	Vultr Control Panel	console.vultr.com	shared-session	no
linode-console	Akamai / Linode Cloud Manager	cloud.linode.com	shared-session	no
scaleway-console	Scaleway Console	console.scaleway.com	shared-session	no
PROVIDERS
}

# The longest suffix match wins, so console.cloud.google.com is judged as the
# console and not as the account that shares its cookies.
ch_host_provider() {
    local host="${1:?host}" id label pats life ip
    host="$(printf '%s' "$host" | tr 'A-Z' 'a-z' | sed 's/^\.//')"
    # a saved login records a full origin, not a host, so the scheme, the path
    # and any port come off before the suffix match
    case "$host" in *://*) host="${host#*://}" ;; esac
    host="${host%%/*}"
    host="${host%%:*}"
    local best="" bestlen=-1 pat p
    while IFS=$'\t' read -r id label pats life ip; do
        [[ -z "$id" ]] && continue
        IFS=',' read -ra _pats <<< "$pats"
        for pat in "${_pats[@]}"; do
            p="${pat#\*.}"; p="${p#.}"
            case "$host" in
                *"$p") if (( ${#p} > bestlen )); then best="$id"; bestlen=${#p}; fi ;;
            esac
        done
    done < <(ch_providers)
    printf '%s' "${best:-none}"
}

# ── expiry ───────────────────────────────────────────────────────
# Chromium stores microseconds since 1601-01-01 in UTC. The offset between that
# epoch and the unix epoch is fixed, so the conversion is arithmetic rather than
# a date library.
CH_EPOCH_DELTA=11644473600

ch_chrome_to_epoch() {
    local us="${1:-0}"
    [[ -z "$us" || "$us" == "0" ]] && { printf '0'; return 0; }
    python3 - "$us" "$CH_EPOCH_DELTA" <<'PY'
import sys
us, delta = int(sys.argv[1]), int(sys.argv[2])
print(max(0, us // 1000000 - delta))
PY
}

ch_now() { date -u +%s; }

# live, expired, session-only, unknown
ch_state_for() {
    local epoch="${1:-0}"
    if [[ "$epoch" == "0" ]]; then printf 'session-only'; return 0; fi
    if (( epoch > $(ch_now) )); then printf 'live'; else printf 'expired'; fi
}

ch_iso() {
    local epoch="${1:-0}"
    [[ "$epoch" == "0" ]] && { printf '-'; return 0; }
    date -u -d "@$epoch" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || printf '%s' "$epoch"
}

# ── cookie reader ────────────────────────────────────────────────
# One row per cookie: host, name, state, expiry-epoch, encrypted-or-plain.
# The value is never selected: an encrypted blob is not readable and a plain
# one is a secret, so neither belongs in a report.
ch_read_cookies() {
    local store="${1:?store}" family="${2:?family}"
    local copy="$CS_SCRATCH/console-cookies.db"
    rm -f "$copy" "$copy-wal" "$copy-shm"
    ch_copy_store "$store" "$copy" || return 1
    case "$family" in
        chromium) python3 - "$copy" <<'PY'
import sqlite3, sys
try:
    c = sqlite3.connect("file:%s?mode=ro" % sys.argv[1], uri=True)
except Exception as e:
    print("ERROR\t%s" % e); raise SystemExit(0)
try:
    rows = c.execute(
        "SELECT host_key, name, expires_utc, has_expires, "
        "       CASE WHEN length(encrypted_value) > 0 THEN 'enc' "
        "            WHEN length(coalesce(value,'')) > 0 THEN 'plain' ELSE 'empty' END "
        "FROM cookies").fetchall()
except Exception as e:
    print("ERROR\t%s" % e); raise SystemExit(0)
for host, name, exp, has, kind in rows:
    print("%s\t%s\t%s\t%s\t%s" % (host, name, exp or 0, has if has is not None else 1, kind))
PY
        ;;
        firefox) python3 - "$copy" <<'PY'
import sqlite3, sys
try:
    c = sqlite3.connect("file:%s?mode=ro" % sys.argv[1], uri=True)
    rows = c.execute("SELECT host, name, expiry FROM moz_cookies").fetchall()
except Exception as e:
    print("ERROR\t%s" % e); raise SystemExit(0)
# moz_cookies.expiry is already a unix timestamp
for host, name, exp in rows:
    print("%s\t%s\t%s\t%d\t%s" % (host, name, int((exp or 0) * 1000000),
                                 1 if exp else 0, "enc"))
PY
        ;;
    esac
}

# ── scan ─────────────────────────────────────────────────────────
ch_cmd_scan() {
    local base="${1:-$HOME}"
    printf 'SCAN\t%s\n' "$base"
    local id root family prof kind path
    local found_stores=0 console_cookies=0 live=0

    while IFS=$'\t' read -r id root family; do
        [[ -z "$id" ]] && continue
        local full="$base/$root"
        if [[ ! -d "$full" ]]; then
            printf 'BROWSER\t%s\tabsent\n' "$id"
            continue
        fi
        local nprof=0
        while read -r prof; do
            [[ -z "$prof" ]] && continue
            nprof=$((nprof + 1))
            while IFS=$'\t' read -r kind path; do
                [[ -z "$kind" ]] && continue
                if [[ ! -e "$path" ]]; then continue; fi
                found_stores=$((found_stores + 1))
                local size mode sha
                size="$(du -sb "$path" 2>/dev/null | awk '{print $1}')"
                mode="$(ch_mode "$path")"
                sha="$( [[ -f "$path" ]] && ch_file_sha "$path" || printf '-' )"
                printf 'STORE\t%s\t%s\t%s\t%s\t%s\t%s\n' "$id" "$kind" "$path" "${size:-0}" "$mode" "$sha"
                # a store another account can read is its own finding; a store
                # only the owner can read is the normal case and is not one
                if ch_other_can_read "$mode"; then
                    cs_findings_row "$MODULE_ID" "CREDS" "$path" "medium-console-store-readable" \
                        "the browser store holding console sessions is readable by other accounts (mode $mode)" > /dev/null
                elif ch_group_can_read "$mode"; then
                    cs_findings_row "$MODULE_ID" "CREDS" "$path" "low-console-store-group-readable" \
                        "the browser store holding console sessions is readable by the owner's group (mode $mode)" > /dev/null
                fi
                if [[ "$kind" == "logins" ]]; then
                    ch_cmd_logins "$path" > "$OUT_DIR/logins-$(basename "$path" | tr ' ' '-').tsv" 2>/dev/null || true
                    continue
                fi
                [[ "$kind" == "cookies" ]] || continue
                local rows verdict
                rows="$(ch_read_cookies "$path" "$family")"
                if [[ "$(printf '%s' "$rows" | head -1 | cut -f1)" == "ERROR" ]]; then
                    printf 'COOKIES\t%s\t%s\t%s\n' "$id" "$path" "unreadable"
                    continue
                fi
                local ntotal; ntotal="$(printf '%s\n' "$rows" | grep -c . )"
                printf 'COOKIES\t%s\t%s\ttotal=%s\n' "$id" "$path" "$ntotal"
                # only the console-provider cookies are interesting here
                local host name exp has kind2 prov epoch state
                local -A per_prov=()
                while IFS=$'\t' read -r host name exp has kind2; do
                    [[ -z "$host" ]] && continue
                    prov="$(ch_host_provider "$host")"
                    [[ "$prov" == "none" || "$prov" == "gcp-account" ]] && continue
                    epoch="$(ch_chrome_to_epoch "$exp")"
                    state="$(ch_state_for "$epoch")"
                    console_cookies=$((console_cookies + 1))
                    [[ "$state" == "live" ]] && live=$((live + 1))
                    printf 'CONSOLE\t%s\t%s\t%s\t%s\t%s\n' "$prov" "$host" "$name" "$state" "$(ch_iso "$epoch")"
                    # keep the furthest expiry per provider for the verdict. A
                    # session-only cookie has expiry 0, which is still a
                    # sighting, so the key is created before the comparison.
                    local cur="${per_prov[$prov]:-0}"
                    (( epoch > cur )) && cur="$epoch"
                    per_prov[$prov]="$cur"
                done <<< "$rows"

                local p
                for p in "${!per_prov[@]}"; do
                    local pe="${per_prov[$p]}"
                    local pstate; pstate="$(ch_state_for "$pe")"
                    printf 'PROVIDER\t%s\t%s\t%s\n' "$p" "$pstate" "$(ch_iso "$pe")"
                    if [[ "$pstate" == "live" ]]; then
                        cs_findings_row "$MODULE_ID" "CREDS" "$id:$p" "high-console-session-live" \
                            "a live $p console session is present in this browser profile, valid until $(ch_iso "$pe")" > /dev/null
                    fi
                done
                unset per_prov
            done < <(ch_stores "$prof" "$family")
        done < <(ch_profiles "$full" "$family")
        if (( nprof == 0 )); then
            printf 'BROWSER\t%s\tno-profiles\n' "$id"
        else
            printf 'BROWSER\t%s\tprofiles=%s\n' "$id" "$nprof"
        fi
    done < <(ch_browsers)

    printf 'SUMMARY\tstores=%s\tconsole-cookies=%s\tlive=%s\n' "$found_stores" "$console_cookies" "$live"
    if (( found_stores == 0 )); then
        # absence is a result, and it is not the same as "nothing found"
        printf 'VERDICT\tno-browser-stores\tno chromium or firefox profile on this host under %s\n' "$base"
    elif (( console_cookies == 0 )); then
        printf 'VERDICT\tno-console-session\t%s stores read, none held a console cookie\n' "$found_stores"
    else
        printf 'VERDICT\tconsole-session-present\t%s console cookies across %s stores, %s live\n' \
            "$console_cookies" "$found_stores" "$live"
    fi
}

# ── one store, read directly ─────────────────────────────────────
ch_cmd_cookies_verb() {
    local store="${1:-}"
    if [[ -z "$store" ]]; then printf 'usage: --cookies <cookie-store>\n' >&2; return 2; fi
    if [[ ! -e "$store" ]]; then printf 'MISSING\t%s\n' "$store" >&2; return 2; fi
    local family=chromium
    case "$store" in *.sqlite) family=firefox ;; esac
    printf 'STORE\t%s\t%s\t%s\t%s\n' "$store" "$family" "$(ch_mode "$store")" "$(ch_file_sha "$store")"
    local rows; rows="$(ch_read_cookies "$store" "$family")"
    if [[ "$(printf '%s' "$rows" | head -1 | cut -f1)" == "ERROR" ]]; then
        printf 'ERROR\t%s\n' "$(printf '%s' "$rows" | head -1 | cut -f2)"
        return 1
    fi
    local host name exp has kind prov epoch state live=0 total=0 console=0 account=0
    printf 'CONSOLE\tprovider\thost\tname\tstate\texpires\n'
    while IFS=$'\t' read -r host name exp has kind; do
        [[ -z "$host" ]] && continue
        total=$((total + 1))
        prov="$(ch_host_provider "$host")"
        [[ "$prov" == "none" ]] && continue
        epoch="$(ch_chrome_to_epoch "$exp")"
        state="$(ch_state_for "$epoch")"
        if [[ "$state" == "live" ]]; then live=$((live + 1)); fi
        if [[ "$prov" == "gcp-account" ]]; then
            # the same cookies serve gmail and the cloud console, so this is an
            # account session and never counted as a console one
            account=$((account + 1))
        else
            console=$((console + 1))
        fi
        printf 'CONSOLE\t%s\t%s\t%s\t%s\t%s\n' "$prov" "$host" "$name" "$state" "$(ch_iso "$epoch")"
    done <<< "$rows"
    printf 'SUMMARY\tcookies=%s\tconsole=%s\taccount=%s\tlive=%s\n' "$total" "$console" "$account" "$live"
    if (( account > 0 )); then
        printf 'NOTE\t%s\n' "$account google account cookie(s) are present; they are shared with every other google service, so they prove an account session and not console access"
    fi
    if (( console > 0 )); then
        printf 'VERDICT\tconsole-session\t%s console cookie(s), %s live\n' "$console" "$live"
    elif (( total > 0 )); then
        printf 'VERDICT\tno-console-session\t%s cookies read, none for a console host\n' "$total"
    else
        printf 'VERDICT\tempty-store\tthe store parsed and held no cookies\n'
    fi
    # the store itself is a finding when it holds a live console session
    if (( console > 0 && live > 0 )); then
        cs_findings_row "$MODULE_ID" "CREDS" "$store" "high-console-session-live" \
            "$live live console cookie(s) in this store, readable to any process running as this user" > /dev/null
    fi
}

# ── saved logins ─────────────────────────────────────────────────
# A saved console password is the other half of a hijack: it survives the
# session expiring, and a browser that autofills it will sign the console in
# again without the operator typing anything.
ch_read_logins() {
    local store="${1:?store}" family="${2:?family}"
    case "$family" in
        chromium)
            local copy="$CS_SCRATCH/console-logins.db"
            rm -f "$copy" "$copy-wal" "$copy-shm"
            ch_copy_store "$store" "$copy" || return 1
            python3 - "$copy" <<'PY'
import sqlite3, sys
try:
    c = sqlite3.connect("file:%s?mode=ro" % sys.argv[1], uri=True)
    rows = c.execute("SELECT origin_url, username_value, length(coalesce(password_value,'')) "
                     "FROM logins").fetchall()
except Exception as e:
    print("ERROR\t%s" % e); raise SystemExit(0)
for origin, user, plen in rows:
    print("%s\t%s\t%s" % (origin, user or "", plen or 0))
PY
            ;;
        firefox)
            python3 - "$store" <<'PY'
import json, sys
try:
    d = json.load(open(sys.argv[1]))
except Exception as e:
    print("ERROR\t%s" % e); raise SystemExit(0)
for l in d.get("logins", []):
    print("%s\t%s\t%s" % (l.get("hostname", ""), l.get("usernameField", ""),
                          len(l.get("encryptedPassword", ""))))
PY
            ;;
    esac
}

ch_cmd_logins() {
    local store="${1:-}"
    if [[ -z "$store" ]]; then printf 'usage: --logins <login-store>\n' >&2; return 2; fi
    [[ -e "$store" ]] || { printf 'MISSING\t%s\n' "$store" >&2; return 2; }
    # the family is inferred from the file name, which is the only difference
    local family=chromium
    case "$store" in *.json) family=firefox ;; esac
    local rows; rows="$(ch_read_logins "$store" "$family")"
    if [[ "$(printf '%s' "$rows" | head -1 | cut -f1)" == "ERROR" ]]; then
        printf 'ERROR\t%s\n' "$(printf '%s' "$rows" | head -1 | cut -f2)"
        return 1
    fi
    local n=0 consolen=0 origin user plen prov
    printf 'LOGIN\t%s\t%s\n' "$store" "origin-username-provider-passwordlen"
    while IFS=$'\t' read -r origin user plen; do
        [[ -z "$origin" ]] && continue
        n=$((n + 1))
        prov="$(ch_host_provider "$origin")"
        printf 'ENTRY\t%s\t%s\t%s\t%s\n' "$origin" "${user:--}" "$prov" "${plen:-0}"
        # an empty username with no password is not a login
        if [[ -n "$user" && "${plen:-0}" != "0" ]]; then consolen=$((consolen + 1)); fi
    done <<< "$rows"
    printf 'SUMMARY\tlogins=%s\twith-password=%s\n' "$n" "$consolen"
    if (( consolen > 0 )); then
        cs_findings_row "$MODULE_ID" "CREDS" "$store" "high-console-password-saved" \
            "$consolen saved login(s) in the browser carry a stored password, so the console can be signed in again without the operator" > /dev/null
    fi
}

# ── non-browser console tokens ───────────────────────────────────
# id, label, path (home-relative unless absolute), kind, expiry-expression.
# The expiry expression is python evaluated against the parsed object so one
# reader covers json, jsonl and sqlite caches.
# Every field is present: IFS=$'\t' read collapses consecutive tabs, so an empty
# column silently shifts the rest of the row by one.
ch_token_caches() {
    cat <<'TOKENS'
aws-sso	AWS SSO cache	.aws/sso/cache	json-dir	obj.get("expiresAt") or obj.get("expires_at")
aws-cli-cache	AWS CLI credential cache	.aws/cli/cache	json-dir	obj.get("Credentials",{}).get("Expiration")
gcloud	gcloud credentials database	.config/gcloud/credentials.db	sqlite	none
gcloud-adc	gcloud application default credentials	.config/gcloud/application_default_credentials.json	json	obj.get("type")
azure-msal	Azure MSAL token cache	.azure/msal_token_cache.json	json	(len(obj.get("AccessToken",{})) + len(obj.get("RefreshToken",{})))
azure-profile	Azure profile and subscriptions	.azure/azureProfile.json	json	len(obj.get("subscriptions",[]))
kubeconfig	kubeconfig, including oidc tokens	.kube/config	yaml-ish	len(obj.get("users",[]))
oci	OCI config	.oci/config	ini	none
doctl	doctl config	.config/doctl/config.yaml	yaml-ish	none
TOKENS
}

# One line per cache: id, state, detail. Three states, because a cache
# directory that does not exist is not the same as one that exists and is
# empty.
ch_cmd_tokens() {
    local base="${1:-$HOME}"
    local id label rel kind expr path
    while IFS=$'\t' read -r id label rel kind expr; do
        [[ -z "$id" ]] && continue
        path="$rel"
        [[ "$rel" == /* ]] || path="$base/$rel"
        if [[ ! -e "$path" ]]; then
            printf 'TOKEN\t%s\t%s\tabsent\t%s\n' "$id" "$label" "$path"
            continue
        fi
        local n=0 state="present" detail=""
        case "$kind" in
            json-dir)
                local f newest=0 nexp=""
                for f in "$path"/*.json; do
                    [[ -f "$f" ]] || continue
                    n=$((n + 1))
                    local exp
                    exp="$(python3 - "$f" "$expr" <<'PY' 2>/dev/null
import json, sys, datetime
try:
    obj = json.load(open(sys.argv[1]))
except Exception:
    sys.exit(0)
try:
    v = eval(sys.argv[2], {"obj": obj, "len": len, "datetime": datetime})
except Exception:
    v = None
if v:
    if isinstance(v, (int, float)):
        print(int(v)); sys.exit(0)
    s = str(v).replace("Z", "+00:00")
    try:
        print(int(datetime.datetime.fromisoformat(s).timestamp()))
    except Exception:
        print(0)
PY
)"
                    [[ -z "$exp" ]] && exp=0
                    (( exp > newest )) && { newest="$exp"; nexp="$f"; }
                done
                if (( n == 0 )); then
                    state="empty"; detail="directory present, no cache files"
                else
                    state="$(ch_state_for "$newest")"
                    detail="$n file(s), latest $(ch_iso "$newest")"
                fi ;;
            sqlite)
                local cnt
                cnt="$(python3 - "$path" <<'PY' 2>/dev/null
import sqlite3, sys
try:
    c = sqlite3.connect("file:%s?mode=ro" % sys.argv[1], uri=True)
    print(c.execute("select count(*) from credentials").fetchone()[0])
except Exception:
    print(0)
PY
)"
                n="${cnt:-0}"
                if (( n == 0 )); then state="empty"; detail="database present, no rows"
                else state="present"; detail="$n credential row(s)"; fi ;;
            json)
                n="$(python3 -c 'import json,sys; json.load(open(sys.argv[1]))' "$path" >/dev/null 2>&1 && echo 1 || echo 0)"
                if (( n == 0 )); then state="unreadable"; detail="present but not valid json"
                else state="present"; detail="parsed"; fi ;;
            yaml-ish)
                n="$(grep -c . "$path" 2>/dev/null | tr -d ' ')"
                if (( ${n:-0} == 0 )); then state="empty"; detail="present and empty"
                else state="present"; detail="${n} non-blank line(s)"; fi ;;
            ini)
                n="$(grep -c '^\[' "$path" 2>/dev/null | tr -d ' ')"
                if (( ${n:-0} == 0 )); then state="empty"; detail="present, no sections"
                else state="present"; detail="${n} section(s)"; fi ;;
        esac
        local mode; mode="$(ch_mode "$path")"
        printf 'TOKEN\t%s\t%s\t%s\t%s\tmode=%s\n' "$id" "$label" "$state" "$detail" "$mode"
        if [[ "$state" == "live" ]]; then
            cs_findings_row "$MODULE_ID" "CREDS" "$path" "high-console-token-live" \
                "a live $id token cache is readable here: $detail" > /dev/null
        fi
        if ch_other_can_read "$mode"; then
            cs_findings_row "$MODULE_ID" "CREDS" "$path" "medium-console-store-readable" \
                "the $id token cache is readable by other accounts (mode $mode)" > /dev/null
        fi
    done < <(ch_token_caches)
}

# ── the console lifetime argument ────────────────────────────────
ch_cmd_durations() {
    printf 'PROVIDER\tLABEL\tSESSION\tADDRESS-BOUND\tCONSOLE-HOSTS\n'
    local id label pats life ip
    while IFS=$'\t' read -r id label pats life ip; do
        [[ -z "$id" ]] && continue
        printf '%s\t%s\t%s\t%s\t%s\n' "$id" "$label" "$life" "$ip" "$pats"
    done < <(ch_providers)
    printf 'NOTE\t%s\n' "a console session is a bearer credential: whoever holds the cookie is the user, from any address, until it expires"
    printf 'NOTE\t%s\n' "the API credential can be scoped, rotated and revoked; the browser session usually cannot, and it is not in any key inventory"
}

# ── classification ───────────────────────────────────────────────
# Name the artifact, never echo it. Shapes are what a reviewer recognises.
ch_cmd_classify() {
    local input="${1:-}"
    local text
    if [[ -z "$input" || "$input" == "-" ]]; then
        text="$(cat)"
    else
        [[ -r "$input" ]] || { printf 'ERROR\tnot readable: %s\n' "$input" >&2; return 2; }
        text="$(cat "$input")"
    fi
    local n=0
    while IFS= read -r line; do
        line="${line%$'\r'}"
        [[ -z "$line" ]] && continue
        n=$((n + 1))
        printf '%s\t%s\t%s\n' "$n" "$(ch_classify_one "$line")" "$(cs_redact "$line" | cut -c1-60)"
    done <<< "$text"
    [[ "$n" == "0" ]] && printf 'INFO\tempty-input\n'
    return 0
}

ch_classify_one() {
    local v="${1:-}"
    local len=${#v}
    if [[ "$v" =~ ^ey[A-Za-z0-9_-]+\.ey[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$ ]]; then printf 'jwt'; return 0; fi
    if [[ "$v" == *SAMLResponse* ]]; then printf 'saml-response'; return 0; fi
    if [[ "$v" == v1[01]* ]]; then printf 'chrome-encrypted-cookie'; return 0; fi
    if [[ "$v" == *aws-userInfo* ]]; then printf 'aws-console-cookie'; return 0; fi
    if [[ "$v" == *portal.azure.com* ]]; then printf 'azure-portal-cookie'; return 0; fi
    if [[ "$v" == *console.cloud.google.com* ]]; then printf 'gcp-console-cookie'; return 0; fi
    if [[ "$v" == AWSALB* || "$v" == AWSALBCORS* ]]; then printf 'alb-cookie'; return 0; fi
    # a hex digest is a subset of the base64 charset, so it is named first
    if [[ "$v" =~ ^[0-9a-f]{40}$ ]]; then printf 'sha1-or-hex-token'; return 0; fi
    if [[ "$v" =~ ^[A-Za-z0-9+/]+=*$ ]] && (( len % 4 == 0 )) && (( len >= 24 )); then printf 'base64-blob'; return 0; fi
    if [[ "$v" =~ ^[A-Za-z0-9._~+/=-]{40,}$ ]]; then printf 'bearer-token'; return 0; fi
    printf 'opaque-value'
}

# ── grab ─────────────────────────────────────────────────────────
# Taking the store is the whole point of the technique: the session travels in
# a file, so the finding is that the file can be read at all.
ch_cmd_grab() {
    local store="${1:-}"
    if [[ -z "$store" ]]; then printf 'usage: --grab <store>\n' >&2; return 2; fi
    [[ -r "$store" ]] || { printf 'ERROR\tnot readable: %s\n' "$store" >&2; return 2; }
    local out="$OUT_DIR/grab-$(printf '%s' "$store" | sha1sum | cut -c1-8)-$(basename "$store")"
    if ch_copy_store "$store" "$out"; then
        :
    else
        printf 'ERROR\tcopy failed\n' >&2
        return 1
    fi
    local size sha
    size="$(du -sb "$out" 2>/dev/null | awk '{print $1}')"
    sha="$(ch_file_sha "$out")"
    printf 'GRAB\t%s\t%s\t%s\t%s\t%s\n' "$store" "$out" "${size:-0}" "$sha" "$(ch_mode "$store")"
    printf 'NOTE\t%s\n' "the copy is the session as it was on disk; it is only usable while the cookies in it are live"
    cs_findings_row "$MODULE_ID" "CREDS" "$store" "medium-console-store-copied" \
        "the browser store was copied out ($size bytes, sha1 $sha); whoever holds it holds every session inside it" > /dev/null
}

ch_cmd_providers() {
    printf 'PROVIDER\tLABEL\tSESSION\tADDRESS-BOUND\tHOSTS\n'
    local id label pats life ip
    while IFS=$'\t' read -r id label pats life ip; do
        printf '%s\t%s\t%s\t%s\t%s\n' "$id" "$label" "$life" "$ip" "$pats"
    done < <(ch_providers)
}

ch_cmd_browsers() {
    printf 'BROWSER\tROOT\tFAMILY\n'
    local id root family
    while IFS=$'\t' read -r id root family; do
        printf '%s\t%s\t%s\n' "$id" "$root" "$family"
    done < <(ch_browsers)
}

ch_cmd_status_tsv() {
    printf '%s\t%s\tsqlite-%s\tbrowsers-%s\tproviders-%s\n' \
        "$MODULE_ID" "$MOD_NAME" \
        "$(ch_have_sqlite && echo ok || echo missing)" \
        "$(ch_browsers | wc -l | tr -d ' ')" \
        "$(ch_providers | wc -l | tr -d ' ')"
}

ch_cmd_menu() { printf 'menu\t%s\t[%s] %s\n' "$MODULE_ID" "$MOD_VERSION" "$MOD_NAME"; }

ch_cmd_help() {
    cat <<'HELP'
cloudsting module 20 — Console Hijack v0.1.0
  --scan [base]        find browser stores and console sessions under base
                       (default $HOME): stores, cookie counts, live sessions
  --cookies <store>    read one store: provider, host, cookie name, expiry
  --logins <store>     saved logins: origin, username, whether a password is
                       stored — never the password
  --tokens [base]      the non-browser console caches: aws sso, aws cli cache,
                       gcloud, msal, kubeconfig oidc, oci, doctl
  --grab <store>       copy a store to loot with size and fingerprint
  --durations          session lifetimes, and whether the provider binds them
  --classify [file|-]  name session artifacts, one per line
  --providers          the console host table
  --browsers           the browser and profile table
  --status-tsv         module status
  --menu               menu entry
  --selftest           run selftests
  --help               this message

The technique: an API key is scoped, rotatable, revocable and inventoried; a
console session is none of those. It is a bearer cookie, usually valid for
twelve hours, bound to no address, and it lives in a browser profile the key
inventory has never heard of. It is also the credential with the widest reach in
the account, because the console is where every other credential is created.

Nothing here prints a cookie value or a password. A value that is encrypted
cannot be read and a value that is not encrypted is a secret, so the report is
the host, the cookie name, whether it is still live, and when it expires. That
is enough to prove the session exists and to decide whether it is worth taking.

The GCP console rides on the same google account cookies as every other google
service, so a cookie under .google.com proves an account session and not console
access; it is reported separately for that reason, and never as a session.

Chromium stores expiry as microseconds since 1601-01-01, firefox as unix
seconds, and a session cookie has no expiry at all. The three are distinguished,
because "expires at 03:00" and "expires when the browser closes" are different
problems.

Requires python3 for the sqlite and json readers. No sqlite3 binary needed.

Environment: HOME (base directory for --scan and --tokens)
HELP
}

# ── fixtures for the selftest ────────────────────────────────────
# A chromium-shaped store and a firefox-shaped one, built from scratch so the
# readers are tested against the real schemas rather than a stub.
ch_make_chromium_profile() {
    local prof="${1:?profile}"
    mkdir -p "$prof/Local Storage/leveldb"
    python3 - "$prof" <<'PY'
import sqlite3, sys, time
prof = sys.argv[1]
# microseconds since 1601: delta to unix, then to microseconds
DELTA = 11644473600
def us(unix_seconds):
    return (unix_seconds + DELTA) * 1000000
now = int(time.time())
c = sqlite3.connect(prof + "/Cookies")
c.execute("""CREATE TABLE cookies (creation_utc INTEGER, host_key TEXT,
             top_frame_site_key TEXT, name TEXT, value TEXT, encrypted_value BLOB,
             path TEXT, expires_utc INTEGER, is_secure INTEGER, is_httponly INTEGER,
             last_access_utc INTEGER, has_expires INTEGER, is_persistent INTEGER,
             priority INTEGER, samesite INTEGER, source_scheme INTEGER,
             source_port INTEGER, last_update_utc INTEGER, source_type INTEGER,
             has_cross_site_ancestor INTEGER)""")
rows = [
    # a live console session, encrypted blob so no value is ever readable
    (".console.aws.amazon.com", "aws-userInfo", us(now + 3600), b"v10secretconsolecookie"),
    # an expired console session
    (".console.aws.amazon.com", "aws-creds", us(now - 3600), b"v10old"),
    # a google account cookie: shared with gmail, not console proof
    (".google.com", "SID", us(now + 3600), b"v10googlesid"),
    # a console cookie that is session-only
    ("portal.azure.com", "ESTSAUTH", 0, b"v10azure"),
    # an unrelated site, must not be counted
    ("example.net", "tracking", us(now + 3600), b"v10x"),
]
for host, name, exp, enc in rows:
    c.execute("INSERT INTO cookies (host_key, name, expires_utc, has_expires, encrypted_value, value) "
              "VALUES (?,?,?,?,?,?)",
              (host, name, exp, 1 if exp else 0, enc, ""))
c.commit(); c.close()

d = sqlite3.connect(prof + "/Login Data")
d.execute("""CREATE TABLE logins (origin_url TEXT, username_value TEXT,
             password_value BLOB)""")
d.execute("INSERT INTO logins VALUES ('https://console.aws.amazon.com/', 'ops@example.test', 'enc1')")
d.execute("INSERT INTO logins VALUES ('https://portal.azure.com/', 'ops@example.test', 'enc2')")
d.execute("INSERT INTO logins VALUES ('https://example.net/', 'someone', '')")
d.commit(); d.close()
PY
}

ch_make_firefox_profile() {
    local prof="${1:?profile}"
    mkdir -p "$prof/sessionstore-backups"
    : > "$prof/prefs.js"
    python3 - "$prof" <<'PY'
import json, sqlite3, sys, time
prof = sys.argv[1]
now = int(time.time())
c = sqlite3.connect(prof + "/cookies.sqlite")
c.execute("CREATE TABLE moz_cookies (host TEXT, name TEXT, value TEXT, expiry INTEGER)")
c.execute("INSERT INTO moz_cookies VALUES ('.console.aws.amazon.com','aws-userInfo','v','%d')" % (now + 600))
c.execute("INSERT INTO moz_cookies VALUES ('console.cloud.google.com','SID','v','%d')" % (now + 600))
c.execute("INSERT INTO moz_cookies VALUES ('example.net','x','v','%d')" % (now - 600))
c.commit(); c.close()
json.dump({"logins": [
    {"hostname": "https://console.aws.amazon.com", "usernameField": "ops",
     "encryptedPassword": "abc"},
    {"hostname": "https://example.net", "usernameField": "nobody"},
]}, open(prof + "/logins.json", "w"))
PY
}

# ── Selftest ─────────────────────────────────────────────────────
ch_selftest() {
    cs_selftest_reset
    local real_loot="$CS_LOOT"
    CS_LOOT="$CS_SCRATCH"
    mkdir -p "$CS_LOOT"

    ch_have_sqlite && chk sqlite-present "yes" "yes" || chk sqlite-present "yes" "no"

    # ── the epoch conversion, which is the arithmetic most likely to be wrong ──
    chk epoch-1970 "$(ch_chrome_to_epoch $((11644473600 * 1000000)))" "0"
    chk epoch-plus1 "$(ch_chrome_to_epoch $(((11644473600 + 3600) * 1000000)))" "3600"
    chk epoch-zero   "$(ch_chrome_to_epoch 0)" "0"
    chk epoch-text   "$(ch_chrome_to_epoch '')" "0"

    # ── permissions: an octal mask, not a digit range ──
    # 600 and 700 are the normal private modes and must not be flagged
    chk perm-600 "$(ch_other_can_read 600 && echo yes || echo no)" "no"
    chk perm-700 "$(ch_other_can_read 700 && echo yes || echo no)" "no"
    chk perm-640 "$(ch_other_can_read 640 && echo yes || echo no)" "no"
    chk perm-644 "$(ch_other_can_read 644 && echo yes || echo no)" "yes"
    chk perm-604 "$(ch_other_can_read 604 && echo yes || echo no)" "yes"
    chk perm-664 "$(ch_other_can_read 664 && echo yes || echo no)" "yes"
    chk perm-755 "$(ch_other_can_read 755 && echo yes || echo no)" "yes"
    chk perm-660 "$(ch_other_can_read 660 && echo yes || echo no)" "no"
    chk perm-g660 "$(ch_group_can_read 660 && echo yes || echo no)" "yes"
    chk perm-g600 "$(ch_group_can_read 600 && echo yes || echo no)" "no"
    chk perm-text "$(ch_other_can_read unknown && echo yes || echo no)" "no"

    # ── state, with a fixed now so the assertion cannot race the clock ──
    local past=$(( $(ch_now) - 3600 )) future=$(( $(ch_now) + 3600 ))
    chk state-live   "$(ch_state_for "$future")" "live"
    chk state-exp    "$(ch_state_for "$past")" "expired"
    chk state-sess   "$(ch_state_for 0)" "session-only"
    chk iso-epoch    "$(ch_iso 0)" "-"
    chk iso-shape    "$(ch_iso "$future" | grep -cE '^[0-9]{4}-[0-9]{2}-[0-9]{2}T')" "1"

    # ── the provider matcher: longest suffix wins ──
    chk prov-aws   "$(ch_host_provider '.console.aws.amazon.com')" "aws-console"
    chk prov-aws2  "$(ch_host_provider 'signin.aws.amazon.com')" "aws-console"
    chk prov-sso   "$(ch_host_provider '.x.awsapps.com')" "aws-sso"
    chk prov-azure "$(ch_host_provider 'portal.azure.com')" "azure-portal"
    chk prov-ms    "$(ch_host_provider 'login.microsoftonline.com')" "azure-portal"
    # the console host is a longer match than the account host
    chk prov-gcpc  "$(ch_host_provider 'console.cloud.google.com')" "gcp-console"
    chk prov-gcpa  "$(ch_host_provider 'accounts.google.com')" "gcp-account"
    chk prov-none  "$(ch_host_provider 'example.net')" "none"
    # case and a leading dot are normalised
    chk prov-case  "$(ch_host_provider '.CONSOLE.AWS.AMAZON.COM')" "aws-console"
    chk prov-dl    "$(ch_host_provider 'dash.cloudflare.com')" "cloudflare-dash"
    # a saved login origin carries a scheme, a path and sometimes a port
    chk prov-url   "$(ch_host_provider 'https://console.aws.amazon.com/ec2/')" "aws-console"
    chk prov-url2  "$(ch_host_provider 'https://portal.azure.com:443/x')" "azure-portal"
    chk prov-hetz  "$(ch_host_provider 'console.hetzner.cloud')" "hetzner-console"

    # ── the chrome store reader ──
    local base="$CS_SCRATCH/home"
    rm -rf "$base"; mkdir -p "$base"
    ch_make_chromium_profile "$base/.config/chromium/Default"
    local store="$base/.config/chromium/Default/Cookies"
    local rows; rows="$(ch_read_cookies "$store" chromium)"
    chk cookie-rows  "$(printf '%s\n' "$rows" | grep -c .)" "5"
    chk cookie-aws   "$(printf '%s\n' "$rows" | awk -F'\t' '$1==".console.aws.amazon.com"&&$2=="aws-userInfo"' | wc -l | tr -d '')" "1"
    chk cookie-enc   "$(printf '%s\n' "$rows" | awk -F'\t' '$2=="aws-userInfo"{print $5}')" "enc"
    chk cookie-has   "$(printf '%s\n' "$rows" | awk -F'\t' '$2=="ESTSAUTH"{print $4}')" "0"
    # the reader never selects the value, so no fixture secret can appear
    chk cookie-nosec "$(printf '%s' "$rows" | grep -c 'v10secretconsolecookie')" "0"

    # ── scan: counts, live sessions and the findings ledger ──
    local out; out="$(ch_cmd_scan "$base" 2>/dev/null)"
    chk scan-store    "$(printf '%s\n' "$out" | grep -c '^STORE' | awk '{print ($1>=3)?"many":"few"}')" "many"
    chk scan-browser  "$(printf '%s\n' "$out" | awk -F'\t' '$1=="BROWSER"&&$2=="chromium"{print $3}')" "profiles=1"
    chk scan-absent   "$(printf '%s\n' "$out" | awk -F'\t' '$1=="BROWSER"&&$2=="firefox"{print $3}')" "absent"
    chk scan-live     "$(printf '%s\n' "$out" | awk -F'\t' '$1=="PROVIDER"&&$2=="aws-console"{print $3}')" "live"
    chk scan-session  "$(printf '%s\n' "$out" | awk -F'\t' '$1=="PROVIDER"&&$2=="azure-portal"{print $3}')" "session-only"
    chk scan-verdict  "$(printf '%s\n' "$out" | awk -F'\t' '$1=="VERDICT"{print $2}')" "console-session-present"
    chk scan-summary  "$(printf '%s\n' "$out" | grep -c '^SUMMARY')" "1"
    # gcp-account is reported as a cookie but never as a provider session
    chk scan-no-gacct "$(printf '%s\n' "$out" | awk -F'\t' '$1=="PROVIDER"&&$2=="gcp-account"' | wc -l | tr -d '')" "0"
    # an unrelated host is never printed as a console cookie
    chk scan-no-noise "$(printf '%s\n' "$out" | grep -c 'example.net' | awk '{print ($1==0)?"clean":"noisy"}')" "clean"
    # the live session and the saved password are both in the ledger
    chk finding-live  "$(grep -c 'high-console-session-live' "$CS_LOOT/findings.tsv" 2>/dev/null | awk '{print ($1>=1)?"yes":"no"}')" "yes"
    chk finding-pw    "$(grep -c 'high-console-password-saved' "$CS_LOOT/findings.tsv" 2>/dev/null | awk '{print ($1>=1)?"yes":"no"}')" "yes"
    # nothing written to the ledger may contain a fixture secret
    chk finding-nosec "$(grep -c 'v10secretconsolecookie' "$CS_LOOT/findings.tsv" 2>/dev/null | awk '{print ($1==0)?"clean":"noisy"}')" "clean"
    # the fixture stores are created mode 600, so no permission finding at all
    chk finding-noperm "$(grep -c 'console-store-readable\|console-store-group-readable' "$CS_LOOT/findings.tsv" 2>/dev/null | awk '{print ($1==0)?"clean":"noisy"}')" "clean"

    # ── the empty and absent cases are results, not silence ──
    local empty="$CS_SCRATCH/empty-home"; rm -rf "$empty"; mkdir -p "$empty"
    local eout; eout="$(ch_cmd_scan "$empty" 2>/dev/null)"
    chk scan-none     "$(printf '%s\n' "$eout" | awk -F'\t' '$1=="VERDICT"{print $2}')" "no-browser-stores"
    chk scan-none-n   "$(printf '%s\n' "$eout" | grep -c '^BROWSER' | awk '{print ($1>=10)?"many":"few"}')" "many"

    # ── firefox: same questions, different schema ──
    ch_make_firefox_profile "$base/.mozilla/firefox/abc.default"
    local frows; frows="$(ch_read_cookies "$base/.mozilla/firefox/abc.default/cookies.sqlite" firefox)"
    chk ff-rows   "$(printf '%s\n' "$frows" | grep -c .)" "3"
    chk ff-aws    "$(printf '%s\n' "$frows" | awk -F'\t' '$1==".console.aws.amazon.com"{print $2}')" "aws-userInfo"
    local fout; fout="$(ch_cmd_scan "$base" 2>/dev/null)"
    chk ff-found  "$(printf '%s\n' "$fout" | awk -F'\t' '$1=="BROWSER"&&$2=="firefox"{print $3}')" "profiles=1"
    chk ff-live   "$(printf '%s\n' "$fout" | awk -F'\t' '$1=="PROVIDER"&&$2=="aws-console"{print $3}' | head -1)" "live"
    # the firefox expiry is unix seconds and must land in the same state
    chk ff-noexp  "$(printf '%s\n' "$frows" | awk -F'\t' '$2=="x"{print $4}')" "1"

    # ── saved logins ──
    # the login store is a different file from the cookie store, and pointing
    # the verb at the cookie store is a real mistake worth asserting on
    local lstore="$base/.config/chromium/Default/Login Data"
    local wrong; wrong="$(ch_cmd_logins "$store" 2>/dev/null)"
    chk login-wrong-store "$(printf '%s\n' "$wrong" | head -1 | cut -f1)" "ERROR"
    local lout; lout="$(ch_cmd_logins "$lstore" 2>/dev/null)"
    chk login-n     "$(printf '%s\n' "$lout" | awk -F'\t' '$1=="SUMMARY"{print $2}')" "logins=3"
    chk login-pw    "$(printf '%s\n' "$lout" | awk -F'\t' '$1=="SUMMARY"{print $3}')" "with-password=2"
    chk login-prov  "$(printf '%s\n' "$lout" | awk -F'\t' '$1=="ENTRY"&&$2 ~ /console.aws.amazon.com/{print $4}')" "aws-console"
    chk login-nosec "$(printf '%s\n' "$lout" | grep -c 'enc1')" "0"
    # the password length is reported, the password is not
    chk login-plen  "$(printf '%s\n' "$lout" | awk -F'\t' '$1=="ENTRY"&&$2 ~ /console.aws.amazon/{print $5}')" "4"
    local flout; flout="$(ch_cmd_logins "$base/.mozilla/firefox/abc.default/logins.json" 2>/dev/null)"
    chk flogin-rows "$(printf '%s\n' "$flout" | awk -F'\t' '$1=="SUMMARY"{print $2}')" "logins=2"
    # an entry without a password is not a saved credential
    chk flogin-pw   "$(printf '%s\n' "$flout" | awk -F'\t' '$1=="SUMMARY"{print $3}')" "with-password=1"

    # ── token caches, three-state ──
    local tb="$CS_SCRATCH/tokhome"; rm -rf "$tb"; mkdir -p "$tb"
    local tout; tout="$(ch_cmd_tokens "$tb" 2>/dev/null)"
    chk tok-absent  "$(printf '%s\n' "$tout" | awk -F'\t' '$1=="TOKEN"&&$2=="aws-sso"{print $4}')" "absent"
    chk tok-count   "$(printf '%s\n' "$tout" | grep -c '^TOKEN' | awk '{print ($1>=8)?"many":"few"}')" "many"
    mkdir -p "$tb/.aws/sso/cache"
    tout="$(ch_cmd_tokens "$tb" 2>/dev/null)"
    chk tok-empty   "$(printf '%s\n' "$tout" | awk -F'\t' '$1=="TOKEN"&&$2=="aws-sso"{print $4}')" "empty"
    # a cache whose token expired an hour ago is not a live session
    local future_iso past_iso
    future_iso="$(date -u -d "@$(( $(ch_now) + 3600 ))" +%Y-%m-%dT%H:%M:%SZ)"
    past_iso="$(date -u -d "@$(( $(ch_now) - 3600 ))" +%Y-%m-%dT%H:%M:%SZ)"
    printf '{"accessToken":"x","expiresAt":"%s"}\n' "$future_iso" > "$tb/.aws/sso/cache/a.json"
    tout="$(ch_cmd_tokens "$tb" 2>/dev/null)"
    chk tok-live    "$(printf '%s\n' "$tout" | awk -F'\t' '$1=="TOKEN"&&$2=="aws-sso"{print $4}')" "live"
    rm -f "$tb/.aws/sso/cache/a.json"
    printf '{"accessToken":"x","expiresAt":"%s"}\n' "$past_iso" > "$tb/.aws/sso/cache/a.json"
    tout="$(ch_cmd_tokens "$tb" 2>/dev/null)"
    chk tok-expired "$(printf '%s\n' "$tout" | awk -F'\t' '$1=="TOKEN"&&$2=="aws-sso"{print $4}')" "expired"

    # ── classification names artifacts and never echoes them ──
    chk cls-jwt   "$(ch_classify_one 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcdefgh')" "jwt"
    chk cls-v10   "$(ch_classify_one 'v10abcdefghijklmnop')" "chrome-encrypted-cookie"
    chk cls-hex   "$(ch_classify_one '0123456789abcdef0123456789abcdef01234567')" "sha1-or-hex-token"
    chk cls-saml  "$(ch_classify_one 'SAMLResponse=abc')" "saml-response"
    chk cls-opq   "$(ch_classify_one 'short')" "opaque-value"
    local cout; cout="$(printf 'v10secretconsolecookie\n' | ch_cmd_classify - 2>/dev/null)"
    chk cls-nosec "$(printf '%s' "$cout" | grep -c 'v10secretconsolecookie')" "0"
    chk cls-n     "$(printf '%s' "$cout" | grep -c '^1')" "1"

    # ── grab: the copy is the artifact, and its hash is the proof ──
    local gout; gout="$(ch_cmd_grab "$store" 2>/dev/null)"
    chk grab-row  "$(printf '%s\n' "$gout" | awk -F'\t' '$1=="GRAB"{print $6}')" "$(ch_mode "$store")"
    chk grab-exit "$(printf '%s\n' "$gout" | awk -F'\t' '$1=="GRAB"{print ($5 ~ /^[0-9a-f]{12}$/)?"hash":"bad"}')" "hash"

    # ── argument handling ──
    local rc
    ch_cmd_logins 2>/dev/null; rc=$?
    chk logins-usage "$rc" "2"
    ch_cmd_grab 2>/dev/null; rc=$?
    chk grab-usage "$rc" "2"
    ch_cmd_grab /nonexistent/store 2>/dev/null; rc=$?
    chk grab-missing "$rc" "2"

    # ── shape contracts ──
    chk status-fields  "$(ch_cmd_status_tsv | awk -F'\t' '{print NF}')" "5"
    chk status-module  "$(ch_cmd_status_tsv | awk -F'\t' '{print $1}')" "$MODULE_ID"
    chk menu-fields    "$(ch_cmd_menu | awk -F'\t' '{print NF}')" "3"
    chk help-first     "$(ch_cmd_help | head -1 | grep -ci 'Console Hijack')" "1"
    chk help-cookie    "$(ch_cmd_help | grep -c 'Nothing here prints a cookie value')" "1"
    chk prov-many      "$(ch_cmd_providers | tail -n +2 | wc -l | tr -d ' ' | awk '{print ($1>=12)?"many":"few"}')" "many"
    chk browsers-many  "$(ch_cmd_browsers | tail -n +2 | wc -l | tr -d ' ' | awk '{print ($1>=10)?"many":"few"}')" "many"
    chk durations-note "$(ch_cmd_durations | grep -c '^NOTE' )" "2"
    chk prov-fields    "$(ch_cmd_providers | head -1 | awk -F'\t' '{print NF}')" "5"

    CS_LOOT="$real_loot"
    cs_selftest_done
}

# ── Dispatch ─────────────────────────────────────────────────────
[ "${BASH_SOURCE[0]}" = "$0" ] || return 0
case "${1:-}" in
    --scan)      shift; ch_cmd_scan "$@";;
    --cookies)   shift; ch_cmd_cookies_verb "$@";;
    --logins)    shift; ch_cmd_logins "$@";;
    --tokens)    shift; ch_cmd_tokens "$@";;
    --grab)      shift; ch_cmd_grab "$@";;
    --durations) ch_cmd_durations;;
    --classify)  shift; ch_cmd_classify "$@";;
    --providers) ch_cmd_providers;;
    --browsers)  ch_cmd_browsers;;
    --status-tsv|--status) ch_cmd_status_tsv;;
    --menu)      ch_cmd_menu;;
    --selftest)  ch_selftest;;
    *)           ch_cmd_help;;
esac
