#!/bin/bash
#
# setup-manager-healthcheck.sh
#
# Author:   Ellie Romero (https://github.com/SudoSunshine)
# Version:  8.6.1
# Updated:  2026-12-21
#
# Checks a Mac after Jamf Setup Manager enrollment: how long it took, what failed,
# and the FileVault, login window, token and MDM state now. It reads the Mac and
# writes one zip to the logged-in user's Desktop. Section 1 holds the Jamf Pro
# parameters. Everything else is fixed.
#
# Run:      Jamf Pro policy (script payload). Ongoing, Recurring Check-in, scoped to
#           the "Setup Manager Done" smart group.
# Requires: macOS with Jamf Setup Manager. Run as root for complete data.
#
# Parameters (all optional):
#   $4  LAPS account names, comma-separated, e.g. localadmin,lapsadmin
#   $5  Getting Ready target in seconds (default 180)
#   $6  Include logs in the zip: true or false (default true)
#   $7  Show the completion dialog: true or false (default true)
#
# Output:   Open "Enrollment Summary.txt" first. "Enrollment Details.txt" has every
#           check. sm_runs.csv has every run. Logs are in folders.
#
# Privacy:  The zip holds admin logs with host and account names. Use it on test
#           Macs, or set OUTPUT_DIR to an admin-only folder. Webhook URLs and leftover
#           script contents are never copied. Only the keys in JC_LOGIN_KEYS are copied
#           from the Jamf Connect profile.
#
# Network:  Contacts nothing. It only reads what is already on the Mac.
#
# Exit codes:
#   0    Bundle written (missing data is a warning)
#   2    Could not create the staging or results folder
#   130  Interrupted
################################################################################

set -uo pipefail
export PATH="/usr/bin:/bin:/usr/sbin:/sbin"
umask 077

# ============================================================================
# 1. Settings
# ============================================================================
SCRIPT_VERSION="8.6.1"

#
#    The only values set per policy, in the Scripts payload's Options tab.
#    All are optional; each falls back to the default shown.

# Parameter 4: LAPS account names, comma-separated, e.g. localadmin,lapsadmin.
#     These should not hold a secure token; the report says if one does.
#     Default: empty, which skips the LAPS token check.
LAPS_ACCOUNTS="${4:-}"

# Parameter 5: Getting Ready target, in seconds. The vendor FAQ expects
#     1 to 3 minutes. Anything but a whole number means 180.
GETTING_READY_TARGET="${5:-180}"
case "$GETTING_READY_TARGET" in '' | *[!0-9]*) GETTING_READY_TARGET=180 ;; esac

# Parameter 6: include this run's logs inside the zip bundle, true or
#     false. Any other value means true.
ARCHIVE_LOGS="${6:-true}"
[ "$ARCHIVE_LOGS" = "false" ] || ARCHIVE_LOGS="true"

# Parameter 7: show the completion dialog to the logged-in user, true or
#     false. Set it to false for a fleet-wide policy, where a dialog on every
#     Mac is noise. The bundle is written either way. Any other value means
#     true.
SHOW_DIALOG="${7:-true}"
[ "$SHOW_DIALOG" = "false" ] || SHOW_DIALOG="true"

#
#    Paths, log predicates and thresholds the checks are built on. Nothing
#    here is a per-policy choice: a value that needs to change is a change
#    to the script, released as a new version. Parameters are in section 1.

# ============================================================================
# 2. Fixed settings
# ============================================================================
# Where bundles go. Empty OUTPUT_DIR means the logged-in user's Desktop,
#     or FALLBACK_DIR when nobody is logged in.
OUTPUT_DIR=""
FALLBACK_DIR="/Users/Shared"

# Bundle and ledger names.
ZIP_PREFIX="setup-manager-metrics"
CSV_NAME="sm_runs.csv"

# Print the comparison of all runs at the end.
SHOW_COMPARISON="true"

# Seconds before the completion dialog dismisses itself.
NOTIFY_TIMEOUT="90"

# Source paths.
SM_LOG="/Library/Logs/Setup Manager.log"
SM_CFG="/Library/Managed Preferences/com.jamf.setupmanager.plist"
SM_FINISHED_LOG="/private/var/log/setupManagerFinished.log"
SM_DOMAIN="com.jamf.setupmanager"
JAMF_TMP_DIR="/Library/Application Support/JAMF/tmp"
TCC_DIR="/Library/Application Support/com.apple.TCC"
SM_USERDATA="/private/var/db/SetupManagerUserData.txt"
INSTALL_LOG="/var/log/install.log"
JAMF_LOG="/var/log/jamf.log"
INSTALLOMATOR_LOG="/private/var/log/Installomator.log"
FLAG_STARTED="/private/var/db/.JamfSetupStarted"
FLAG_DONE="/private/var/db/.JamfSetupEnrollmentDone"

# Also save a slice of the unified log for mdmclient covering the run,
#     so the arrival time of each MDM install command is in the bundle.
MDM_LOG_SLICE="true"

# Thresholds, in seconds unless noted. The Getting Ready target is
#     parameter 5, in section 1.
RECON_SLOW_ALERT="60"        # a single recon longer than this is flagged
EA_COUNT_NOTICE="50"         # extension attribute runs above this get a note
SILENT_GAP_ALERT="300"       # log silence this long may be a stalled action
HTTP_SILENCE_ALERT="90"      # no HTTP exchange with Jamf Pro this long is checked
ENROLL_BLOCKED_ALERT="30"    # enrollment paused this long by other jamf processes
FW_IDLE_PCT_ALERT="60"       # percent of the framework wait that is idle
RUN_SKEW_TOLERANCE="120"     # log vs user data start gap that means two runs
RECON_LEFTOVER_MIN_AGE="120" # recon leftovers younger than this are ignored

# Unified-log slices saved into the bundle, as filename | log show
#      predicate | what it is for.
LOG_SLICES=(
    "setupmanager.log|subsystem == \"com.jamf.setupmanager\"|Setup Manager's own unified log, including fatal errors"
    "mdmclient.log|subsystem == \"com.apple.ManagedClient\" AND (category == \"MDMDaemon\" OR category == \"HTTPUtil\" OR category == \"ManagedApps\")|MDM requests, acknowledgements, pushes"
    "wifi.log|(process == \"airportd\" AND (eventMessage CONTAINS[c] \"assoc\" OR eventMessage CONTAINS[c] \"roam\" OR eventMessage CONTAINS[c] \"link up\" OR eventMessage CONTAINS[c] \"link down\" OR eventMessage CONTAINS[c] \"join\" OR eventMessage CONTAINS[c] \"disconnect\")) OR (subsystem == \"com.apple.symptomsd\" AND eventMessage CONTAINS[c] \"LQM\") OR process == \"captiveagent\" OR process == \"CaptiveNetworkAssistant\"|association, captive portal, link quality"
    "link.log|subsystem == \"com.apple.IPConfiguration\" OR (process == \"configd\" AND (eventMessage CONTAINS \"link\" OR eventMessage CONTAINS \"DHCP\" OR eventMessage CONTAINS \"Router\")) OR (process == \"kernel\" AND eventMessage CONTAINS[c] \"link\")|interface state, DHCP, routes"
    "necp.log|subsystem == \"com.apple.networkextension\" OR process == \"nesessionmanager\" OR process == \"neagent\" OR eventMessage CONTAINS \"NECP\"|network extension and policy decisions"
    "downloads.log|process == \"appstored\" AND (eventMessage CONTAINS[c] \"download\" OR eventMessage CONTAINS[c] \"install\")|MDM-managed package downloads"
)
NET_SNAPSHOT_NAME="network-at-collection.txt"

# Log-window "Export Logs" folders. Setup Manager 1.4.2 added the button;
#      it copies the relevant logs to a new folder under /Users/Shared. An
#      export from an earlier run can hold the only surviving copy of that
#      run's Setup Manager.log, which is overwritten on every launch.
SM_EXPORT_GLOB="/Users/Shared/SetupManagerLogs*"
SM_EXPORT_MAX_MB="50" # a single export larger than this is named, not copied

# Substring identifying a recon step in the log, lowercase.
RECON_MATCH="inventory"

# Paths used by the version and profile audit.
SM_APP="/Applications/Utilities/Setup Manager.app"
SM_INSTALLOMATOR="${SM_APP}/Contents/Resources/Installomator.sh"
JAMF_BINARY="/usr/local/jamf/bin/jamf"
# Jamf Connect 2.x installs Jamf Connect.app; 3.x puts it inside Self Service+.
JAMF_CONNECT_APP="/Applications/Jamf Connect.app"
[ -d "$JAMF_CONNECT_APP" ] || JAMF_CONNECT_APP="/Applications/Self Service+.app/Contents/MacOS/Jamf Connect.app"

# Login window and identity paths.
JC_LOGIN_BUNDLE="/Library/Security/SecurityAgentPlugins/JamfConnectLogin.bundle"
AUTHCHANGER_BIN="/usr/local/bin/authchanger"
JC_LOGIN_DOMAIN="/Library/Managed Preferences/com.jamf.connect.login.plist"
LOGINWINDOW_DOMAIN="/Library/Managed Preferences/com.apple.loginwindow.plist"

# Jamf Connect login keys copied into config/. Every other key is
#      removed from the copy, so the license and identity provider IDs stay out.
JC_LOGIN_KEYS="DenyLocal DenyLocalExcluded LocalFallback OIDCDefaultLocal OIDCProvider OIDCNewPassword OIDCAdminAttribute OIDCAdmin OIDCIgnoreAdmin OIDCUsePassthroughAuth OfflineMFA CreateJamfConnectPassword CreateAdminUser Migrate MigrateUsersHide BackgroundImage LoginLogo EnableFDE EnableFDERecoveryKey EnableFDERecoveryKeyPath LAPSUser"

# Notification tooling.
JAMFHELPER_BIN="/Library/Application Support/JAMF/bin/jamfHelper.app/Contents/MacOS/jamfHelper"
NOTIFY_ICON="/System/Library/CoreServices/CoreTypes.bundle/Contents/Resources/ToolbarInfo.icns"
NOTIFY_TITLE="Setup Manager Metrics"


#

# ============================================================================
# 3. STATE
# ============================================================================
DEGRADED=0
HAVE_SM_LOG="no"
RESULTS_DIR="" # derived in resolve_results_dir
STAGE_DIR=""   # temp staging area for the zip contents
ZIP_PATH=""    # final zip bundle path
LOOSE_CSV=""   # fallback ledger path, used only when the zip fails
CONSOLE_USER=""
RUN_LABEL=""
TOTAL_SECS=""
FW_WAIT=""
ENROLL_WAIT=""
MDM_WAIT=""
RECON_TOTAL=0
RECON_COUNT=0
QUICKADD_COUNT=0
ACTIONS_FAILED="n/a"
FLAG_DONE_STATE="absent"
JC_STATE="no"
BOOTSTRAP_TOKEN="unknown"
BOOTSTRAP_SUPPORTED="unknown"
FILEVAULT="unknown"
FV_EXTENDED=""
PRK_STATE="unknown"
DEFERRAL_INFO=""
FV_USERS=""
FV_USER_COUNT=0
FV_LIST_EXTENDED=""
IRK_STATE="unknown"
VOLUME_OWNER_NAMES=""
APFS_USERS=""
PROFILES_XML=""
DEFER_USERS=""
AUTHCHANGER_STATE="unknown"
AUTHCHANGER_RAW=""
JC_LOGIN_PLUGIN="no"
FDE_AUTOLOGIN_DISABLED="unknown"
DENY_LOCAL="unknown"
FV_BYPASS_BLOCKED="unknown"
UNACCOUNTED_CRYPTO_USERS=0
RUN_MISMATCH="no"
DEBUG_RUN="no"
TRIGGERS_FIRED=0
TRIGGER_DETAIL=""
POLICIES_RUN=0
POLICY_DETAIL=""
EA_RUNS=0
LONGEST_GAP=0
LONGEST_GAP_AFTER=""
LONGEST_GAP_NOTE=""
INSTALLS_BEFORE_ACTIONS=0
INSTALL_BEFORE_DETAIL=""
INSTALLS_BEFORE_OTHER=0
ENROLL_BLOCKED=0
HTTP_SILENCE=0
QUICKADD_RESEND=""
NECP_DENIALS=0
NET_IFACE=""
ENROLL_RC=""
sig_errs=0
NET_EXTENSIONS=""
NET_PAYLOAD_PROFILES=""
FAILED_ACTION_DETAIL=""
FW_ATTEMPTS=0
FW_FAILED=0
FW_RESEND_WAIT=0
FW_RETRIES=0
FW_RETRY_SET="no"
INSTALLS_DURING_ENROLL=""
EC_POLICIES=""
GR_TRIGGERS=""
GR_SECS=""
NET_EVENTS=0
NETWORK_CHANGES=0
PROFILES_INSTALLED=0
PROFILES_REMOVED=0
DL_MBPS=""
UL_MBPS=""
UD_DURATION=""
UD_ASSETTAG=""
UD_COMPUTERNAME=""
NAME_APPLIED="unknown"
ACTIONS_FINISHED=0
ACTIONS_FAILED_NAMES=""
FW_FIRST_INSTALL=0
FW_DEAD_GAP=0
FW_SECOND_INSTALL=0
FW_START_S=""
FW_END_S=""
FW_GAP_VERDICT="n/a"
ud_start=""
s_epoch=""
e_epoch=""
timings=""
timings_sorted=""
TOKEN_DETAIL=""
TOKEN_USER_COUNT=0
CONSOLE_TOKEN="unknown"
VOLUME_OWNERS=0
SM_VERSION="unknown"
INSTALLOMATOR_VERSION="unknown"
JC_VERSION="unknown"
JC_LOGIN_VERSION="unknown"
JAMF_VERSION="unknown"
FV_PAYLOAD="unknown"
FV_PROFILE_COUNT=0
LOW_DATA_HITS=0
RECON_LEFTOVERS=""
CRASH_REPORTS=0
MDM_HOST=""
MDM_PROFILE="unknown"
APNS_TOPIC=""
MDM_IDENTITY_ERRORS=0
MDM_HEALTH_NOTE=""
INSTALLOMATOR_RESULTS=""
SM_CFG_SUMMARY=""
SM_RUNAT_LINE=""
SM_FINISHED_ERRORS=0
SM_FDA="unknown"
BATTERY_WARNINGS=0
SM_EXPORTS=""
SM_EXPORT_COUNT=0
SM_EXPORT_EARLIER=0
ACCOUNT_ROWS=""
LAPS_WITH_TOKEN=""
LAPS_MISSING=""
FV_PROMPT=""
SM_RUNAT_MISMATCH=""
ACTION_TYPES=""
CFG_ACTION_OUTPUT_LOGGING=""
CHECKS=""
PROBS=""
N_FAIL=0
N_WARN=0
TGT=""
TGT_SRC=""


# ============================================================================
# 4. Helpers
# ============================================================================
# 4.1 logI: print an info line to stdout. Args: text.
logI() { printf 'INFO: %s\n' "$*"; }
# 4.2 logW: print a warning line to stdout. Args: text.
logW() { printf 'WARNING: %s\n' "$*"; }
# 4.3 logE: print an error line to stderr. Args: text.
logE() { printf 'ERROR: %s\n' "$*" >&2; }
# 4.4 hdr: Section header for the console output.
hdr() { printf '\n===== %s =====\n' "$*"; }
# Rule under a report section heading.
RULE_LINE='---------------------------------------------------------------'
# 4.5 sect: Report section heading: sect NUMBER TITLE, printed over RULE_LINE.
sect() { printf '\n%s. %s\n%s\n' "$1" "$2" "$RULE_LINE"; }

# The ellipsis character as its UTF-8 bytes. printf counts bytes, so
#       labels swap it for "..." before padding.
ELLIPSIS="$(printf '\342\200\246')"

# Red flags for the completion dialog, one per line.
NOTIFY_FLAGS=""
# 4.6 flag: Append one red flag line.
flag() { NOTIFY_FLAGS="${NOTIFY_FLAGS}- $1"$'\n'; }
# 4.7 add_check: Record one check: add_check PHASE STATUS ITEM WHY FIX [CHECK].
# PHASE is GR (Getting Ready checklist) or OTHER. CHECK is the file to
# open. GR rows get theirs from check_hint when the report is built.
add_check() { CHECKS="${CHECKS}$1|$2|$3|$4|${5:-}|${6:-}"$'\n'; }

# This script's own filename, as Jamf Pro wrote it into its tmp folder, so
#     the recon leftover check skips it.
SELF_NAME="$(basename "${BASH_SOURCE[0]:-$0}")"

# Root check. IS_ROOT is set once above.
IS_ROOT=0
[ "$(id -u)" -eq 0 ] && IS_ROOT=1
# 4.8 is_root: Root check, from IS_ROOT set above.
is_root() { [ "$IS_ROOT" -eq 1 ]; }

# 4.9 count_in: Count matching lines in a file, always printing a number.
count_in() {
    local n
    n="$(grep -c "$@" 2>/dev/null)"
    printf '%s' "${n:-0}"
}

# 4.10 sm_ts: Zulu timestamp of the first Setup Manager log line matching a fixed
# string. Mode "last" takes the last line. Mode "nonretry" skips "again"
# retry lines, so a retry cannot stand in for a missing first marker.
sm_ts() {
    local pat="$1" which="${2:-first}"
    case "$which" in
        last) grep -F "$pat" "$SM_LOG" 2>/dev/null | tail -n 1 ;;
        nonretry) grep -F "$pat" "$SM_LOG" 2>/dev/null | grep -vF 'again' | head -n 1 ;;
        *) grep -F "$pat" "$SM_LOG" 2>/dev/null | head -n 1 ;;
    esac | cut -c1-20
}

# 4.11 jamf_stamp: The "Mon DD HH:MM:SS" stamp from the first, or last, matching line of
# a block of jamf.log text on stdin.
jamf_stamp() {
    local pat="$1" which="${2:-first}"
    if [ "$which" = "last" ]; then
        grep -F "$pat" | tail -n 1 | awk '{ print $2, $3, $4 }'
    else
        grep -F "$pat" | head -n 1 | awk '{ print $2, $3, $4 }'
    fi
}

# 4.12 csv_safe: Strip the characters that would break a CSV row.
csv_safe() { printf '%s' "${1:-}" | tr -d ',\n\r'; }

# 4.13 pct_of_total: Share of the total run, as an integer percent.
pct_of_total() {
    local part="${1:-}"
    [ "$part" -ge 0 ] 2>/dev/null || return 0
    [ "${TOTAL_SECS:-0}" -gt 0 ] 2>/dev/null || return 0
    awk -v p="$part" -v t="$TOTAL_SECS" 'BEGIN { printf "(%d%% of total)", (p / t) * 100 + 0.5 }'
}

# Shared awk function body: ISO Zulu timestamp to seconds, including the
#     day-of-month term so a run that crosses midnight UTC does not go
#     negative.
AWK_SECS='function secs(ts,   t, f) {
    t = ts; gsub(/[-T:Z]/, " ", t); split(t, f, " ")
    return f[3] * 86400 + f[4] * 3600 + f[5] * 60 + f[6]
}'

# 4.14 bundle_version: CFBundleShortVersionString of an app or plugin bundle, or "unknown".
bundle_version() {
    local v
    v="$(/usr/bin/defaults read "$1/Contents/Info" CFBundleShortVersionString 2>/dev/null)"
    printf '%s' "${v:-unknown}"
}

# 4.15 norm_bool: Normalize a defaults(1) boolean to true, false or unset.
norm_bool() {
    case "${1:-}" in
        1 | true | TRUE | yes) printf 'true' ;;
        0 | false | FALSE | no) printf 'false' ;;
        *) printf 'unset' ;;
    esac
}
# 4.16 pref_bool: Read one boolean key from a preference domain, normalized by norm_bool.
pref_bool() { norm_bool "$(/usr/bin/defaults read "$1" "$2" 2>/dev/null)"; }

# jamf.log clock alignment.
JAMF_OFF=""
# shellcheck disable=SC2016
AWK_JKEY='function key(mo, d, h, mi, se) { return (((mo * 31 + d) * 24 + h) * 60 + mi) * 60 + se }
function lkey(   t) { split($4, t, ":"); return key(idx[$2], $3, t[1], t[2], t[3]) }
function ukey(z,   x) { split(z, x, " "); return key(x[1], x[2], x[3], x[4], x[5]) }
BEGIN { split("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec", m, " "); for (i = 1; i <= 12; i++) idx[m[i]] = i }'

# 4.17 z_to_key: Zulu ISO timestamp to the key form "MM DD HH MM SS".
z_to_key() { date -j -u -r "$(iso_to_epoch "$1")" '+%m %d %H %M %S' 2>/dev/null; }

# 4.18 jamf_measure_offset: Measure the offset from the two anchor lines.
jamf_measure_offset() {
    local sm_anchor jl_pat
    # The quickadd install is the first choice: both logs record it. An
    # enrollment without one (a re-run, or a Mac already holding the binary)
    # still logs enrollment completing on both sides.
    sm_anchor="$(sm_ts 'Installation of quickadd.pkg completed' last)"
    jl_pat="Enrolling computer"
    if [ -z "$sm_anchor" ]; then
        sm_anchor="$(sm_ts "completed 'Wait for Enrollment Complete'" last)"
        jl_pat="Enrollment Complete"
    fi
    { [ -n "$sm_anchor" ] && [ -r "$JAMF_LOG" ]; } || return
    JAMF_OFF="$(awk -v a="$(z_to_key "$sm_anchor")" -v p="$jl_pat" "$AWK_JKEY"'
        ($2 in idx) && index($0, p) { jl = lkey() }
        END {
            if (jl == "") exit
            off = jl - ukey(a)
            printf "%d", int((off + (off < 0 ? -450 : 450)) / 900) * 900
        }' "$JAMF_LOG" 2>/dev/null)"
}

# 4.19 jamf_log_between: jamf.log lines between two Setup Manager (Zulu) timestamps.
jamf_log_between() {
    # Without an offset the two clocks cannot be compared. Reading the whole
    # log instead would attribute other windows' triggers and policies to
    # this run, so nothing is returned.
    [ -n "$JAMF_OFF" ] || return 0
    awk -v s="$(z_to_key "$1")" -v e="$(z_to_key "$2")" -v off="$JAMF_OFF" "$AWK_JKEY"'
        ($2 in idx) { v = lkey() - off; if (v >= ukey(s) && v <= ukey(e)) print }
    ' "$JAMF_LOG" 2>/dev/null
}

# 4.20 jamf_ts_to_z: A jamf.log stamp ("Oct 08 09:35:14") rendered as Zulu ISO, using the
# measured offset and the run's year.
jamf_ts_to_z() {
    local naive
    if [ -n "$JAMF_OFF" ] && [ -n "$start_ts" ]; then
        naive="$(epoch_from_local '%Y %b %d %H:%M:%S' "${start_ts%%-*} $1")"
        [ -n "$naive" ] && zulu_from_epoch $((naive - JAMF_OFF)) && return
    fi
    # Nothing, rather than a local stamp that would sort and read as Zulu.
    return 1
}

# 4.21 installlog_ts_to_z: install.log stamps carry their own offset ("2026-10-08 09:30:07-07"),
# so they convert exactly.
installlog_ts_to_z() {
    local d="${1%% *}" r="${1#* }" t off sign hh mm naive
    t="${r:0:8}"
    off="${r:8}"
    naive="$(epoch_from_local '%Y-%m-%d %H:%M:%S' "$d $t")" || return
    sign="${off:0:1}"
    hh="${off:1:2}"
    mm="${off:3:2}"
    { [ -n "$naive" ] && [ -n "$hh" ]; } || return
    off=$((10#$hh * 3600 + 10#${mm:-0} * 60))
    if [ "$sign" = "-" ]; then naive=$((naive + off)); else naive=$((naive - off)); fi
    zulu_from_epoch "$naive"
}

# 4.22 curl_code_name: curl exit codes the quickadd postinstall is known to surface.
curl_code_name() {
    case "${1:-}" in
        6) printf 'could not resolve host' ;;
        7) printf 'could not connect' ;;
        28) printf 'timed out' ;;
        35) printf 'TLS handshake failed' ;;
        56) printf 'connection reset' ;;
        60) printf 'certificate not trusted' ;;
        *) printf 'curl error %s' "${1:-?}" ;;
    esac
}

# Remove the staging directory on any exit.
trap '[ -n "$STAGE_DIR" ] && [ -d "$STAGE_DIR" ] && rm -rf "$STAGE_DIR"' EXIT
trap 'exit 130' INT TERM

# 4.23 normalize_userdata: Normalize the Setup Manager user data file for reading.
normalize_userdata() {
    sed -e 's/\(downloadThroughput:\)/\n\1/g' \
        -e 's/\(uploadThroughput:\)/\n\1/g' \
        -e 's/\(enrollmentActions:\)/\n\1/g' "$1" \
        | sed '/^[[:space:]]*$/d'
}

# 4.24 epoch_from_local: Read a local-clock stamp as epoch seconds, using a date(1) format.
epoch_from_local() { date -j -u -f "$1" "$2" '+%s' 2>/dev/null; }
# 4.25 zulu_from_epoch: Epoch seconds as a Zulu ISO timestamp.
zulu_from_epoch() { date -j -u -r "$1" '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null; }
# 4.26 iso_to_epoch: ISO8601 Zulu to epoch seconds.
iso_to_epoch() {
    epoch_from_local "%Y-%m-%dT%H:%M:%SZ" "$1"
}

# 4.27 secs_between: Seconds from one Zulu timestamp to another.
secs_between() {
    local a b
    a="$(iso_to_epoch "$1")"
    b="$(iso_to_epoch "$2")"
    [ -n "$a" ] && [ -n "$b" ] || {
        echo 0; return 1
    }
    echo $((b - a))
}

# 4.28 count_lines: Count lines in a variable that match a pattern.
count_lines() { printf '%s\n' "$1" | grep -c -- "$2"; }

# 4.29 cfg: One raw value from the Setup Manager profile.
cfg() { /usr/bin/plutil -extract "$1" raw "$SM_CFG" 2>/dev/null; }

# 4.30 copy_jc_login: Copy the Jamf Connect login profile, keeping only JC_LOGIN_KEYS.
copy_jc_login() {
    local src="$1" out="$2" keys k
    /usr/bin/plutil -convert xml1 -o "$out" "$src" 2>/dev/null || return 1
    keys="$(/usr/bin/plutil -p "$out" 2>/dev/null | sed -n 's/^  "\([^"]*\)" =>.*/\1/p')"
    # Fail closed: if the keys cannot be read or a removal fails, drop the copy.
    [ -n "$keys" ] || {
        rm -f "$out"; return 1
    }
    while IFS= read -r k; do
        [ -z "$k" ] && continue
        case " $JC_LOGIN_KEYS " in
            *" $k "*) ;;
            *) /usr/bin/plutil -remove "$k" "$out" >/dev/null 2>&1 || {
                rm -f "$out"; return 1
            } ;;
        esac
    done <<EOF
$keys
EOF
}

# 4.31 fde_bool: An fdesetup yes/no query as true or false.
fde_bool() {
    if [ "$(/usr/bin/fdesetup "$1" 2>/dev/null)" = "true" ]; then echo true; else echo false; fi
}

# 4.32 wrap: Wrap text for the report.
wrap() {
    local ind="${1:-2}" hang="${2:-0}" w="${3:-76}"
    awk -v ind="$ind" -v hang="$hang" -v w="$w" '
        function pad(n,   s) { s = ""; while (n-- > 0) s = s " "; return s }
        {
            if ($0 == "") { print ""; next }
            first = pad(ind); cont = pad(ind + hang)
            avail = w - ind; line = ""; out = 0
            n = split($0, word, " ")
            for (i = 1; i <= n; i++) {
                if (word[i] == "") continue
                cand = (line == "") ? word[i] : line " " word[i]
                if (length(cand) > avail && line != "") {
                    print (out++ ? cont : first) line
                    line = word[i]; avail = w - ind - hang
                } else {
                    line = cand
                }
            }
            if (line != "") print (out ? cont : first) line
        }'
}

# 4.33 kv: One "label value" line in Enrollment Details.txt.
kv() { printf '  %-24s %s\n' "$1" "$2"; }

# 4.34 fmt_secs: Seconds to "Xm YYs", or n/a when unavailable.
fmt_secs() {
    local t="${1:-}"
    if ! [ "$t" -ge 0 ] 2>/dev/null; then
        printf 'n/a'
        return
    fi
    printf '%dm %02ds' $((t / 60)) $((t % 60))
}

# 4.35 get_console_user: Logged-in GUI user, or empty if nobody real is logged in.
get_console_user() {
    local u
    u="$(/usr/bin/stat -f%Su /dev/console 2>/dev/null)"
    case "$u" in
        "" | loginwindow | root | _mbsetupuser) printf '' ;;
        *) printf '%s' "$u" ;;
    esac
}

# 4.36 user_home: Resolve the logged-in user's home directory.
user_home() {
    local u="$1" h
    h="$(/usr/bin/dscl . -read "/Users/$u" NFSHomeDirectory 2>/dev/null \
        | awk '{ for (i = 1; i <= NF; i++) if ($i ~ /^\//) { print $i; exit } }')"
    if [ -n "$h" ] && [ -d "$h" ]; then
        printf '%s' "$h"
        return 0
    fi
    # Fallback: the conventional location, correct on almost every Mac.
    if [ -d "/Users/$u" ]; then
        printf '/Users/%s' "$u"
        return 0
    fi
    printf ''
}

# 4.37 resolve_results_dir: Destination is the logged-in user's Desktop, or FALLBACK_DIR when nobody
#     is logged in.
resolve_results_dir() {
    local loc home raw_console

    if [ -n "$OUTPUT_DIR" ]; then
        loc="$OUTPUT_DIR"
        logI "Saving to OUTPUT_DIR: $loc"
    elif [ -z "$CONSOLE_USER" ]; then
        raw_console="$(/usr/bin/stat -f%Su /dev/console 2>/dev/null)"
        loc="$FALLBACK_DIR"
        logE "No logged-in user, so there is no Desktop to write to."
        logE "  /dev/console owner reports: ${raw_console:-empty}"
        logE "  Falling back to $loc. Re-run while logged in to get it on the Desktop."
    else
        home="$(user_home "$CONSOLE_USER")"
        if [ -n "$home" ] && [ -d "$home/Desktop" ]; then
            loc="$home/Desktop"
            logI "Saving to the Desktop of $CONSOLE_USER"
        else
            loc="$FALLBACK_DIR"
            logE "Could not resolve a Desktop for $CONSOLE_USER."
            logE "  Home resolved to: ${home:-not found}"
            logE "  Falling back to $loc."
        fi
    fi

    RESULTS_DIR="$loc"
}

# 4.38 build_notify_message: Body of the completion dialog.
build_notify_message() {
    local where="$RESULTS_DIR"
    [ -n "$ZIP_PATH" ] && where="$ZIP_PATH"
    printf 'Run: %s\n\nTotal: %s\nGetting Ready: %s\nRecon: %s across %s steps\n' \
        "$RUN_LABEL" "$(fmt_secs "$TOTAL_SECS")" "$(fmt_secs "${GR_SECS:-}")" \
        "$(fmt_secs "$RECON_TOTAL")" "$RECON_COUNT"
    if [ -n "$NOTIFY_FLAGS" ]; then
        printf '\nFLAGS:\n%s' "$NOTIFY_FLAGS"
    else
        printf '\nNo red flags.\n'
    fi
    printf '\nSaved to:\n%s' "$where"
}

# 4.39 place_file: Move a finished file into the results folder.
place_file() {
    local src="$1" dest="$2"
    if [ -e "$dest" ] || [ -L "$dest" ]; then
        logE "Not overwriting existing $dest"
        return 1
    fi
    if is_root && [ -n "$CONSOLE_USER" ] && [ -z "$OUTPUT_DIR" ]; then
        chown "$CONSOLE_USER" "$src" 2>/dev/null
    fi
    mv -n "$src" "$dest" 2>/dev/null && [ -f "$dest" ] && [ ! -L "$dest" ]
}

# ============================================================================
# 5. PREFLIGHT
# ============================================================================
# 5.1 section_05: run section 5 (preflight).
# Sets: CONSOLE_USER, HAVE_SM_LOG, STAGE_DIR, STAGE_INNER, CSV_PATH, CSV_COLS, CSV_HEADER, LOOSE_CSV
section_05() {

    hdr "PREFLIGHT"

    # The Setup Manager log is optional.
    if [ -r "$SM_LOG" ]; then
        HAVE_SM_LOG="yes"
        logI "Found Setup Manager log"
    else
        HAVE_SM_LOG="no"
        logW "Setup Manager log not readable: $SM_LOG"
        logW "  Enrollment timings and the Getting Ready diagnosis will be skipped."
        logW "  Live posture (FileVault, tokens, versions, login window) still runs."
        SM_LOG="/dev/null"
        DEGRADED=1
    fi

    if is_root; then
        logI "Running as root, full collection enabled"
    else
        logI "Not root. Per-action results and log archiving will be skipped."
        DEGRADED=1
    fi

    CONSOLE_USER="$(get_console_user)"
    resolve_results_dir
    # Stage the bundle contents in a temp directory, removed by the trap.
    STAGE_DIR="$(mktemp -d /tmp/smmetrics.XXXXXX 2>/dev/null)"
    if [ -z "$STAGE_DIR" ] || [ ! -d "$STAGE_DIR" ]; then
        logE "Could not create a staging directory under /tmp."
        exit 2
    fi

    if ! mkdir -p "$RESULTS_DIR" 2>/dev/null; then
        logE "Cannot create results directory: $RESULTS_DIR"
        logE "Edit FALLBACK_DIR in the FIXED SETTINGS section if this path is wrong."
        exit 2
    fi
    logI "Results directory: $RESULTS_DIR"

    # The ledger lives inside the zip, so carry it forward from the most
    #     recent prior bundle.
    STAGE_INNER="${STAGE_DIR}/pending"
    mkdir -p "$STAGE_INNER"
    CSV_PATH="${STAGE_INNER}/${CSV_NAME}"
    CSV_RAW="${STAGE_DIR}/ledger-candidate.csv"
    LOOSE_CSV="${RESULTS_DIR}/${CSV_NAME}"
    CSV_COLS=(label total_secs framework_wait_secs recon_total_secs recon_count
        quickadd_installs action_failures done_flag jamf_connect
        bootstrap_token filevault prk_set irk_set token_users volume_owners
        sm_version installomator jc_version jc_login_version fv_payload login_window
        fv_bypass_blocked unaccounted_crypto run_mismatch debug_run trigger_checks
        policies_run ea_runs longest_gap_secs installs_before_actions network_drops
        profiles_installed download_mbps upload_mbps name_applied
        actions_finished fw_first_install fw_dead_gap fw_second_install mdm_wait_secs
        getting_ready_secs fw_download_attempts fw_download_failures fw_resend_wait_secs
        installs_during_enroll enrollmentcomplete_policies triggers_during_getting_ready
        enroll_blocked_secs http_silence_secs quickadd_resend_secs necp_denials
        enroll_return_code device_signature_errors low_data_hits
        mdm_profile mdm_identity_errors_24h recon_leftovers crash_reports
        fw_curl_retries enroll_end)
    CSV_HEADER="$(
        IFS=,
        printf '%s' "${CSV_COLS[*]}"
    )"

    # 5.2 remap_ledger:
    # Copy a ledger into this version's column set. Columns are matched by
    #       name: columns this version no longer has are dropped, and new columns
    #       start blank. Same header means a plain copy.
    remap_ledger() {
        local src="$1" dest="$2" old
        old="$(head -n 1 "$src")"
        if [ "$old" = "$CSV_HEADER" ]; then
            cp "$src" "$dest"
            return
        fi
        awk -F, -v old="$old" -v new="$CSV_HEADER" '
        BEGIN {
            n = split(old, oc, ",")
            for (i = 1; i <= n; i++) col[oc[i]] = i
            m = split(new, nc, ",")
            print new
        }
        NR == 1 { next }
        NF == 0 { next }
        {
            out = ""
            for (i = 1; i <= m; i++) {
                v = ""
                if (nc[i] in col) v = $(col[nc[i]])
                out = (i == 1) ? v : out "," v
            }
            print out
        }' "$src" >"$dest" || return 1
        logI "Ledger uses an older column set. Matched columns by name; new ones start blank."
    }

    # Carry the ledger forward from the most recent prior bundle.
    ledger_source=""
    while IFS= read -r candidate; do
        [ -n "$candidate" ] || continue
        if ! /usr/bin/unzip -p "$candidate" "*/${CSV_NAME}" >"$CSV_RAW" 2>/dev/null \
            || [ ! -s "$CSV_RAW" ]; then
            logI "No ledger in $(basename "$candidate"), trying older bundles"
            continue
        fi
        if ! remap_ledger "$CSV_RAW" "$CSV_PATH"; then
            logW "Could not read the ledger in $(basename "$candidate"), trying older bundles"
            continue
        fi
        ledger_source="$candidate"
        break
    done <<EOF
$(find "$RESULTS_DIR" -maxdepth 1 -type f -name "${ZIP_PREFIX}-*.zip" 2>/dev/null \
        | awk -F'-' 'NF >= 2 { print $(NF-1) $NF "\t" $0 }' \
        | sort -r \
        | cut -f2-)
EOF

    # A loose ledger exists only if a previous run could not write its zip
    #     (see 19.5). It is used when it is newer than the zipped one.
    if [ -f "$LOOSE_CSV" ] && [ ! -L "$LOOSE_CSV" ] && head -n 1 "$LOOSE_CSV" 2>/dev/null | grep -q '^label,'; then
        if [ -z "$ledger_source" ] || [ "$LOOSE_CSV" -nt "$ledger_source" ]; then
            if remap_ledger "$LOOSE_CSV" "$CSV_RAW"; then
                mv "$CSV_RAW" "$CSV_PATH"
                ledger_source="$LOOSE_CSV"
            fi
        fi
    fi

    if [ -n "$ledger_source" ]; then
        logI "Carried the ledger forward from $(basename "$ledger_source")"
    else
        printf '%s\n' "$CSV_HEADER" >"$CSV_PATH"
        logI "Starting a new ledger"
    fi
}

# ============================================================================
# 6. RUN WINDOW AND TOTAL DURATION
# ============================================================================
# 6.1 section_06: run section 6 (run window and total duration).
# Sets: TOTAL_SECS, DEBUG_RUN
section_06() {

    hdr "RUN WINDOW"

    # Refuse to present a DEBUG run as comparable.
    if grep -qiE '^[^ ]+ +[a-z]+ +\[general\] Debug Mode enabled' "$SM_LOG" 2>/dev/null \
        || grep -qiF 'debug mode enabled, replacing' "$SM_LOG" 2>/dev/null; then
        DEBUG_RUN="yes"
        logE "DEBUG MODE RUN: Setup Manager was running with DEBUG enabled."
        logE "  Policy, recon, and root shell actions were replaced with a fixed delay,"
        logE "  so every timing below is synthetic and nothing was really installed."
        logE "  Webhooks are also suppressed in debug mode."
        logE "  Treat this run as NOT COMPARABLE. Set DEBUG to false for timing data."
        printf '\n'
    fi

    start_ts="$(grep -oE '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z' "$SM_LOG" | head -n 1)"
    end_ts="$(grep -F 'Setup Manager finished!' "$SM_LOG" \
        | grep -oE '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z' | tail -n 1)"

    if [ -n "$start_ts" ] && [ -n "$end_ts" ]; then
        s_epoch="$(iso_to_epoch "$start_ts")"
        e_epoch="$(iso_to_epoch "$end_ts")"
        if [ -n "$s_epoch" ] && [ -n "$e_epoch" ]; then
            TOTAL_SECS=$((e_epoch - s_epoch))
            logI "Start: $start_ts"
            logI "End:   $end_ts"
            logI "Total: $(fmt_secs "$TOTAL_SECS") (${TOTAL_SECS}s)"
        else
            logE "Timestamp conversion failed. This script expects macOS BSD date."
            DEGRADED=1
        fi
    elif [ -n "$start_ts" ]; then
        logI "Start: $start_ts"
        logE "No 'Setup Manager finished!' line. Run incomplete or still in progress."
        DEGRADED=1
    elif [ "$HAVE_SM_LOG" = "no" ]; then
        logI "No enrollment timings: the Setup Manager log is not present."
    else
        logE "No timestamp found in log."
        DEGRADED=1
    fi
}

# ============================================================================
# 7. PHASE AND ACTION TIMINGS
# ============================================================================
# 7.1 section_07: run section 7 (phase and action timings).
# Sets: FW_WAIT, ENROLL_WAIT, RECON_TOTAL, RECON_COUNT, timings_sorted
section_07() {

    hdr "TIMINGS (longest first)"

    timings="$(sed -n "s/.*completed '\(.*\)' (\([0-9.]*\)s).*/\2|\1/p" "$SM_LOG")"

    if [ -z "$timings" ] && [ "$HAVE_SM_LOG" = "no" ]; then
        logI "No step timings: the Setup Manager log is not present."
    elif [ -z "$timings" ]; then
        logE "No completed-step lines found. Log format differs from expected."
        DEGRADED=1
    else
        # Sorted once; reused by the summary.
        timings_sorted="$(printf '%s\n' "$timings" | sort -t'|' -k1,1 -gr)"
        printf '%s\n' "$timings_sorted" | awk -F'|' '{ s = int($1 + 0.5); printf "  %3dm %02ds  %s\n", s / 60, s % 60, $2 }'

        RECON_TOTAL="$(printf '%s\n' "$timings" \
            | awk -F'|' -v m="$RECON_MATCH" 'tolower($2) ~ m { s += $1 } END { printf "%.0f", s+0 }')"
        RECON_COUNT="$(printf '%s\n' "$timings" \
            | awk -F'|' -v m="$RECON_MATCH" 'tolower($2) ~ m { n++ } END { print n+0 }')"
        FW_WAIT="$(printf '%s\n' "$timings" \
            | awk -F'|' 'tolower($2) ~ /waiting for jamf binary/ && tolower($2) !~ /again/ { printf "%.0f", $1; exit }')"
        # The other MDM-bound wait.
        ENROLL_WAIT="$(printf '%s\n' "$timings" \
            | awk -F'|' 'tolower($2) ~ /wait for enrollment complete/ { printf "%.0f", $1; exit }')"

        printf '\n'
        logI "Recon steps: ${RECON_COUNT}, totaling $(fmt_secs "$RECON_TOTAL") (${RECON_TOTAL}s) $(pct_of_total "$RECON_TOTAL")"
        [ -n "$FW_WAIT" ] && logI "Framework wait: $(fmt_secs "$FW_WAIT") (${FW_WAIT}s) $(pct_of_total "$FW_WAIT")"
        [ -n "$ENROLL_WAIT" ] && logI "Enrollment-complete wait: $(fmt_secs "$ENROLL_WAIT") (${ENROLL_WAIT}s) $(pct_of_total "$ENROLL_WAIT")"
    fi
}

# ============================================================================
# 8. FRAMEWORK PACKAGE INSTALLS
# ============================================================================
# 8.1 section_08: run section 8 (framework package installs).
# Sets: QUICKADD_COUNT
section_08() {

    hdr "FRAMEWORK PACKAGE"

    QUICKADD_COUNT="$(count_in -F 'Installation of quickadd.pkg completed' "$SM_LOG")"
    logI "quickadd.pkg completed installs: $QUICKADD_COUNT"
    [ "$QUICKADD_COUNT" -gt 1 ] && logI "More than one: the first framework download most likely failed and Jamf Pro resent it. See GETTING READY DIAGNOSIS."
}

# ============================================================================
# 9. PER-ACTION RESULTS
# ============================================================================
# 9.1 section_09: run section 9 (per-action results).
# Sets: RUN_MISMATCH
section_09() {

    hdr "PER-ACTION RESULTS"

    if [ -r "$SM_USERDATA" ]; then
        normalize_userdata "$SM_USERDATA" | sed 's/^/  /'
        printf '\n'
        # Guard against blending two separate Setup Manager runs.
        ud_start="$(sed -n 's/^start:[[:space:]]*//p' "$SM_USERDATA" 2>/dev/null \
            | head -n 1 | tr -d '[:space:]')"

        if [ -n "$ud_start" ] && [ -n "$start_ts" ] && [ "$ud_start" != "$start_ts" ]; then
            ud_epoch="$(iso_to_epoch "$ud_start")"
            log_epoch="$(iso_to_epoch "$start_ts")"
            if [ -n "$ud_epoch" ] && [ -n "$log_epoch" ]; then
                skew=$((log_epoch - ud_epoch))
                [ "$skew" -lt 0 ] && skew=$((-skew))
            else
                # Say so rather than silently treating an unparseable value as a
                # match, which would hide a real mismatch.
                skew=0
                logW "Run mismatch check skipped: could not parse the user data start time."
                logW "  User data start: $ud_start"
                logW "  Expected ISO 8601 Zulu, like $start_ts"
            fi

            # A few seconds of drift is normal.
            if [ "$skew" -gt "$RUN_SKEW_TOLERANCE" ]; then
                RUN_MISMATCH="yes"
                printf '\n'
                logE "RUN MISMATCH: the log and the per-action file describe different runs."
                logE "  Setup Manager log started:  $start_ts"
                logE "  User data file started:     $ud_start"
                logE "  Difference:                 ${skew}s"
                logE "  The log is overwritten on each launch but the user data file is not,"
                logE "  so timings and per-action results below are not from the same run."
                logE "  Treat this run as NOT COMPARABLE. Wipe and re-enroll for clean data."
            fi
        fi
    else
        if [ "$HAVE_SM_LOG" = "no" ]; then
            logI "No per-action results: this Mac has no Setup Manager run data."
        elif is_root; then
            logE "User data file not readable: $SM_USERDATA"
        else
            logI "Skipped, needs sudo"
        fi
        DEGRADED=1
    fi
}

# ============================================================================
# 10. FLAG FILES
# ============================================================================
# 10.1 section_10: run section 10 (flag files).
# Sets: FLAG_DONE_STATE
section_10() {

    hdr "FLAG FILES"

    if [ -e "$FLAG_STARTED" ]; then
        logI "Started flag: present"
    else
        logI "Started flag: absent"
    fi

    if [ -e "$FLAG_DONE" ]; then
        FLAG_DONE_STATE="present"
        logI "Done flag:    present"
        logI "To re-test: remove the flag AND reinstall the pkg, or Erase All Content and Settings."
    else
        logI "Done flag:    absent"
    fi
}

# ============================================================================
# 11. SOFTWARE PRESENCE
# ============================================================================
# 11.1 section_11: run section 11 (software presence).
# Sets: JC_STATE
section_11() {

    hdr "SOFTWARE PRESENCE"

    if [ -d "$JAMF_CONNECT_APP" ]; then
        JC_STATE="yes"
        logI "Jamf Connect: yes"
    else
        logI "Jamf Connect: no"
    fi
}

# ============================================================================
# 12. FILEVAULT AND TOKEN POSTURE
# ============================================================================
# 12.1 fv_bootstrap_token: record the FileVault bootstrap token escrow. Read-only. Sets
#     BOOTSTRAP_SUPPORTED, BOOTSTRAP_TOKEN.
fv_bootstrap_token() {
    local bt_out
    if ! is_root; then
        logI "Bootstrap token: skipped, needs sudo"
        DEGRADED=1
        return
    fi
    bt_out="$(/usr/bin/profiles status -type bootstraptoken 2>/dev/null)"
    if printf '%s' "$bt_out" | grep -qi 'escrowed to server: YES'; then
        BOOTSTRAP_TOKEN="YES"
    elif printf '%s' "$bt_out" | grep -qi 'escrowed to server: NO'; then
        BOOTSTRAP_TOKEN="NO"
    fi
    if printf '%s' "$bt_out" | grep -qi 'supported on server: NO'; then
        BOOTSTRAP_SUPPORTED="NO"
    elif printf '%s' "$bt_out" | grep -qi 'supported on server: YES'; then
        BOOTSTRAP_SUPPORTED="YES"
    fi
    logI "Bootstrap token supported on server: $BOOTSTRAP_SUPPORTED"
    logI "Bootstrap token escrowed to server:  $BOOTSTRAP_TOKEN"
    if [ "$BOOTSTRAP_TOKEN" = "NO" ]; then
        logE "No escrowed bootstrap token. Managed software updates and new-user secure tokens will suffer."
    fi
}

# 12.2 fv_state: FileVault on, off, or deferred. Sets DEFERRAL_INFO, FILEVAULT.
fv_state() {
    if is_root; then
        DEFERRAL_INFO="$(/usr/bin/fdesetup showdeferralinfo 2>/dev/null)"
    fi
    if /usr/bin/fdesetup isactive >/dev/null 2>&1; then
        FILEVAULT="on"
        logI "FileVault: on"
    elif [ -n "$DEFERRAL_INFO" ]; then
        FILEVAULT="deferred"
        logI "FileVault: off, deferred enablement is pending"
        logI "  Expected right after enrollment. It enables at the next qualifying login."
    else
        FILEVAULT="off"
        logI "FileVault: off, no deferred configuration found"
    fi
}

# 12.3 fv_recovery_keys: Recovery keys, and the gotcha that neither key means a lost key.
# Sets FV_EXTENDED, PRK_STATE, IRK_STATE.
fv_recovery_keys() {
    is_root || return
    FV_EXTENDED="$(/usr/bin/fdesetup status -extended 2>/dev/null)"
    if printf '%s' "$FV_EXTENDED" | grep -qiE 'percent|progress'; then
        logI "Extended status reports encryption progress. See Enrollment Details.txt for the raw text."
    fi
    PRK_STATE="$(fde_bool haspersonalrecoverykey)"
    logI "Personal recovery key set: $PRK_STATE"
    IRK_STATE="$(fde_bool hasinstitutionalrecoverykey)"
    logI "Institutional recovery key set: $IRK_STATE"
    [ "$FILEVAULT" = "on" ] && [ "$PRK_STATE" = "false" ] || return
    if [ "$IRK_STATE" = "true" ]; then
        logI "No PRK, but an institutional key is set. That is a valid configuration,"
        logI "  not a lost key. The Mac was likely enabled with -norecoverykey."
    else
        logE "FileVault is on with no personal and no institutional recovery key."
        logE "  This can also be the encryption ramp-up window. Re-check after encryption"
        logE "  completes before treating the key as lost."
    fi
}

# 12.4 fv_deferral_scope: Who the deferral applies to, and whether its OutputPath file exists.
# Sets DEFER_USERS. Contents of the OutputPath file are never read.
fv_deferral_scope() {
    local prk_out
    if [ -z "$DEFERRAL_INFO" ]; then
        DEFER_USERS="n/a, no deferral configured"
        return
    fi
    prk_out="$(printf '%s' "$DEFERRAL_INFO" \
        | sed -n 's/.*OutputPath[[:space:]]*=[[:space:]]*"\{0,1\}\([^";]*\)"\{0,1\};.*/\1/p' \
        | head -n 1)"
    if [ -n "$prk_out" ]; then
        if [ -f "$prk_out" ]; then
            logI "Deferral OutputPath file exists (contents not read): $prk_out"
        else
            logI "Deferral OutputPath is set but the file is not present yet: $prk_out"
        fi
    fi
    DEFER_USERS="$(printf '%s' "$DEFERRAL_INFO" \
        | sed -n '/Usernames/,/)/p' \
        | grep -oE '"[^"]+"' | tr -d '"' | tr '\n' ' ')"
    DEFER_USERS="${DEFER_USERS% }"
    if [ -n "$DEFER_USERS" ]; then
        logI "Deferral is scoped to: $DEFER_USERS"
    else
        DEFER_USERS="next qualifying login"
        logI "Deferral names no specific user, so it applies at the next qualifying login"
    fi
}

# 12.5 fv_enabled_users: FileVault-enabled users. Sets FV_LIST_EXTENDED, FV_USERS, FV_USER_COUNT.
fv_enabled_users() {
    is_root || return
    FV_LIST_EXTENDED="$(/usr/bin/fdesetup list -extended 2>/dev/null)"
    FV_USERS="$(printf '%s' "$FV_LIST_EXTENDED" \
        | awk '/OS User/ { print $NF }' | tr '\n' ' ')"
    FV_USERS="${FV_USERS% }"
    FV_USER_COUNT="$(printf '%s' "$FV_USERS" | wc -w | tr -d ' ')"
    if [ "$FV_USER_COUNT" -gt 0 ]; then
        logI "FileVault-enabled OS users ($FV_USER_COUNT): $FV_USERS"
    else
        logI "FileVault-enabled OS users: none found"
    fi
    if printf '%s' "$FV_LIST_EXTENDED" | grep -qi 'Bootstrap Token'; then
        logI "Bootstrap Token appears as a FileVault-enabled entry"
    fi
}

# 12.6 fv_apfs_users: One diskutil read, used by 12.7, 12.9 and section 14's cross-check.
# Sets APFS_USERS.
fv_apfs_users() {
    is_root || return 0
    APFS_USERS="$(/usr/sbin/diskutil apfs listUsers / 2>/dev/null)"
}

# 12.7 fv_volume_owners: Volume owners by name rather than by count. Sets VOLUME_OWNER_NAMES.
fv_volume_owners() {
    local owner_uuids ouuid oname
    [ -n "$APFS_USERS" ] || return
    owner_uuids="$(printf '%s' "$APFS_USERS" \
        | awk '
            /[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-/ {
                for (i = 1; i <= NF; i++)
                    if ($i ~ /^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-/) { last = $i }
            }
            /Volume Owner/ && /Yes/ { if (last != "") print last }
        ')"
    VOLUME_OWNER_NAMES=""
    while IFS= read -r ouuid; do
        [ -n "$ouuid" ] || continue
        # Rows read "ESCROW UUID TYPE USER", but the USER column is only
        # present for real accounts.
        oname="$(printf '%s' "$FV_LIST_EXTENDED" | awk -v u="$ouuid" '
            index($0, u) {
                rest = substr($0, index($0, u) + length(u))
                gsub(/^[[:space:]]+|[[:space:]]+$/, "", rest)
                print rest
                exit
            }')"
        # Order matters: the more specific record types must be matched before
        # the generic "... Record".
        case "$oname" in
            *"Bootstrap Token"*) oname="BootstrapToken" ;;
            *"Personal Recovery"*) oname="PersonalRecoveryKey" ;;
            *"Institutional Recovery"*) oname="InstitutionalRecoveryKey" ;;
            "OS User "*) oname="${oname#OS User }" ;;
            *"iCloud"*) oname="iCloudUser" ;;
            *"Directory Record"*) oname="DirectoryRecord" ;;
            *" Record") oname="DirectoryRecord" ;;
        esac
        # Trim, then fall back to the UUID if nothing usable survived or the
        # result still looks like a type phrase rather than a username.
        oname="$(printf '%s' "$oname" | tr -d '[:space:]')"
        case "$oname" in
            "" | *-*-*-*) oname="$ouuid" ;;
        esac
        VOLUME_OWNER_NAMES="${VOLUME_OWNER_NAMES}${oname} "
    done <<EOF
$owner_uuids
EOF
    VOLUME_OWNER_NAMES="${VOLUME_OWNER_NAMES% }"
    [ -n "$VOLUME_OWNER_NAMES" ] && logI "Volume owners by name: $VOLUME_OWNER_NAMES"
}

# 12.8 fv_local_accounts: Every real local account: UID, admin, hidden, secure token, whether
# tokens were blocked at creation, and whether it is a named LAPS account.
# Sets ACCOUNT_ROWS, TOKEN_DETAIL, TOKEN_USER_COUNT, CONSOLE_TOKEN,
# LAPS_WITH_TOKEN, LAPS_MISSING.
fv_local_accounts() {
    local laps_list u uid st adm hid blocked laps la
    laps_list=",$(printf '%s' "$LAPS_ACCOUNTS" | tr -d '[:space:]'),"
    while IFS=' ' read -r u uid; do
        [ -n "$u" ] || continue
        st="$(/usr/sbin/sysadminctl -secureTokenStatus "$u" 2>&1 \
            | grep -oiE 'ENABLED|DISABLED' | head -n 1 | tr '[:upper:]' '[:lower:]')"
        [ -z "$st" ] && st="unknown"
        TOKEN_DETAIL="${TOKEN_DETAIL}${u}=${st} "
        [ "$st" = "enabled" ] && TOKEN_USER_COUNT=$((TOKEN_USER_COUNT + 1))
        [ "$u" = "$CONSOLE_USER" ] && CONSOLE_TOKEN="$st"
        adm="standard"
        /usr/sbin/dseditgroup -o checkmember -m "$u" admin >/dev/null 2>&1 && adm="admin"
        hid=""
        /usr/bin/dscl . -read "/Users/$u" IsHidden 2>/dev/null | grep -qiE ' (1|yes|true)$' && hid="hidden"
        blocked=""
        /usr/bin/dscl . -read "/Users/$u" AuthenticationAuthority 2>/dev/null | grep -qF 'DisabledTags;SecureToken' \
            && blocked="tokens blocked at creation"
        laps=""
        case "$laps_list" in *",$u,"*) laps="LAPS" ;; esac
        [ -n "$laps" ] && [ "$st" = "enabled" ] && LAPS_WITH_TOKEN="${LAPS_WITH_TOKEN}${u} "
        ACCOUNT_ROWS="${ACCOUNT_ROWS}${u}|${uid}|${adm}|${hid}|${st}|${blocked}|${laps}"$'\n'
    done <<EOF
$(/usr/bin/dscl . -list /Users UniqueID 2>/dev/null \
        | awk '$2 >= 501 && $2 < 5000 && $1 !~ /^_/ { print $1, $2 }' | sort -k2 -n)
EOF
    TOKEN_DETAIL="${TOKEN_DETAIL% }"
    LAPS_WITH_TOKEN="${LAPS_WITH_TOKEN% }"
    for la in $(printf '%s' "$LAPS_ACCOUNTS" | tr ',' ' '); do
        printf '%s' "$ACCOUNT_ROWS" | cut -d'|' -f1 | grep -qxF "$la" || LAPS_MISSING="${LAPS_MISSING}${la} "
    done
    LAPS_MISSING="${LAPS_MISSING% }"
    [ -n "$LAPS_WITH_TOKEN" ] && logW "LAPS account(s) holding a secure token: $LAPS_WITH_TOKEN"
    [ -n "$LAPS_MISSING" ] && logW "LAPS account(s) named in parameter 4 but not on this Mac: $LAPS_MISSING"
    if [ -n "$TOKEN_DETAIL" ]; then
        logI "Secure tokens: $TOKEN_DETAIL"
    else
        logI "Secure tokens: no local users found in the normal UID range"
    fi
    [ -n "$CONSOLE_USER" ] || return
    logI "Console user $CONSOLE_USER secure token: $CONSOLE_TOKEN"
    if [ "$CONSOLE_TOKEN" != "enabled" ] && [ "$TOKEN_USER_COUNT" -gt 0 ]; then
        logE "Another account holds a secure token but $CONSOLE_USER does not."
        logE "  This is the classic 'wrong account became volume owner' case."
    fi
}

# 12.9 fv_ownership_crosscheck: Volume ownership count, and whether the MDM bootstrap token key is
#     on
# the volume. Sets VOLUME_OWNERS.
fv_ownership_crosscheck() {
    [ -n "$APFS_USERS" ] || return
    VOLUME_OWNERS="$(printf '%s' "$APFS_USERS" | grep -ci 'Volume Owner: *Yes')"
    logI "APFS cryptographic users with volume ownership: $VOLUME_OWNERS"
    if printf '%s' "$APFS_USERS" | grep -qi 'MDM Bootstrap Token External Key'; then
        logI "MDM Bootstrap Token External Key present on the volume"
    else
        logI "MDM Bootstrap Token External Key not found on the volume"
    fi
}

# 12.10 section_12: run section 12 (filevault and token posture).
section_12() {
    hdr "FILEVAULT AND TOKENS"
    fv_bootstrap_token
    fv_state
    fv_recovery_keys
    fv_deferral_scope
    fv_enabled_users
    fv_apfs_users
    fv_volume_owners
    fv_local_accounts
    fv_ownership_crosscheck
}

# ============================================================================
# 13. VERSION AND PROFILE AUDIT
# ============================================================================
# 13.1 ver_setup_manager: Setup Manager version, read from the app bundle rather than the log, so
# it is still available on a Mac that has not enrolled recently.
ver_setup_manager() {
    if [ -d "$SM_APP" ]; then
        SM_VERSION="$(bundle_version "$SM_APP")"
        sm_build="$(/usr/bin/defaults read "${SM_APP}/Contents/Info" CFBundleVersion 2>/dev/null)"
        logI "Setup Manager:   $SM_VERSION${sm_build:+ ($sm_build)}"
    else
        logI "Setup Manager:   not installed at $SM_APP"
    fi
}

# 13.2 ver_installomator: Bundled Installomator version.
ver_installomator() {
    if [ -r "$SM_INSTALLOMATOR" ]; then
        INSTALLOMATOR_VERSION="$(grep -m1 -E '^VERSION=' "$SM_INSTALLOMATOR" 2>/dev/null \
            | sed -e 's/^VERSION=//' -e 's/[":]//g' -e "s/'//g" | tr -d '[:space:]')"
        [ -z "$INSTALLOMATOR_VERSION" ] && INSTALLOMATOR_VERSION="unknown"
        logI "Installomator:   $INSTALLOMATOR_VERSION (bundled with Setup Manager)"
    else
        logI "Installomator:   bundled script not found"
    fi
}

# 13.3 ver_jamf_connect: Jamf Connect app and login plugin versions, read separately.
ver_jamf_connect() {
    JC_VERSION="not-installed"
    [ -d "$JAMF_CONNECT_APP" ] && JC_VERSION="$(bundle_version "$JAMF_CONNECT_APP")"
    logI "Jamf Connect app:    $JC_VERSION"

    JC_LOGIN_VERSION="not-installed"
    [ -d "$JC_LOGIN_BUNDLE" ] && JC_LOGIN_VERSION="$(bundle_version "$JC_LOGIN_BUNDLE")"
    logI "Jamf Connect Login:  $JC_LOGIN_VERSION"

    if [ "$JC_VERSION" != "not-installed" ] && [ "$JC_LOGIN_VERSION" != "not-installed" ] \
        && [ "$JC_VERSION" != "$JC_LOGIN_VERSION" ]; then
        logI "  Note: app and login plugin report different versions."
    fi
}

# 13.4 ver_jamf_binary: Jamf binary version, which implies the Jamf Pro version it enrolled to.
ver_jamf_binary() {
    if [ -x "$JAMF_BINARY" ]; then
        JAMF_VERSION="$("$JAMF_BINARY" version 2>/dev/null | sed -e 's/^version=//' | tr -d '[:space:]')"
        [ -z "$JAMF_VERSION" ] && JAMF_VERSION="unknown"
        logI "jamf binary:     $JAMF_VERSION"
    else
        logI "jamf binary:     not found at $JAMF_BINARY"
    fi
}

# 13.5 audit_fv_escrow_payload: FileVault escrow payload audit.
audit_fv_escrow_payload() {
    local fv_prof fv_keys esc_old esc_new fv_max fv_lo fv_login fv_logout fv_d
    if is_root; then
        PROFILES_XML="$(/usr/bin/profiles show -output stdout-xml 2>/dev/null)"
        if [ -n "$PROFILES_XML" ]; then
            esc_new="$(printf '%s' "$PROFILES_XML" | grep -cF '<string>com.apple.security.FDERecoveryKeyEscrow</string>')"
            esc_old="$(printf '%s' "$PROFILES_XML" | grep -cF '<string>com.apple.security.FDERecoveryRedirect</string>')"
            FV_PROFILE_COUNT=$((esc_new + esc_old))

            if [ "$esc_new" -gt 0 ] && [ "$esc_old" -gt 0 ]; then
                FV_PAYLOAD="both"
            elif [ "$esc_new" -gt 0 ]; then
                FV_PAYLOAD="KeyEscrow"
            elif [ "$esc_old" -gt 0 ]; then
                FV_PAYLOAD="Redirect"
            else
                FV_PAYLOAD="none"
            fi

            logI "FV escrow payload:       $FV_PAYLOAD"
            logI "FV escrow payload count: $FV_PROFILE_COUNT (KeyEscrow: $esc_new, Redirect: $esc_old)"

            # Where the "Your administrator requires that you enable
            #        FileVault" prompt comes from: the deferral keys in the
            #        installed FileVault profile.
            fv_keys="$(printf '%s\n' "$PROFILES_XML" | awk '
            /<key>ProfileDisplayName<\/key>/ { getline; n = $0; sub(/.*<string>/, "", n); sub(/<\/string>.*/, "", n); cur = n }
            /<key>Defer<\/key>/ { getline; if ($0 ~ /true/) { d = "true"; p = cur } }
            /<key>DeferForceAtUserLoginMaxBypassAttempts<\/key>/ { getline; v = $0; gsub(/[^0-9-]/, "", v); mx = v; p = cur }
            /<key>DeferDontAskAtUserLogout<\/key>/ { getline; lo = ($0 ~ /true/) ? "true" : "false" }
            END { printf "%s|%s|%s|%s", d, mx, lo, p }')"
            IFS='|' read -r fv_d fv_max fv_lo fv_prof <<EOF
$fv_keys
EOF
            if [ "$fv_d" = "true" ]; then
                case "${fv_max:-}" in
                    "") fv_login="no login setting" ;;
                    -1) fv_login="no prompt at login (not set)" ;;
                    0) fv_login="prompt at login, cannot be skipped" ;;
                    *) fv_login="prompt at login, can be skipped $fv_max time(s)" ;;
                esac
                fv_logout="prompt at logout"
                [ "$fv_lo" = "true" ] && fv_logout="no prompt at logout"
                FV_PROMPT="$fv_login; $fv_logout. From profile \"${fv_prof:-unknown}\" (DeferForceAtUserLoginMaxBypassAttempts=${fv_max:-unset}, DeferDontAskAtUserLogout=${fv_lo:-false})."
            elif [ -n "$DEFERRAL_INFO" ]; then
                FV_PROMPT="A deferral is pending but no installed profile sets it, so it likely came from a Jamf policy or fdesetup. See Enrollment Details.txt Appendix B."
            else
                FV_PROMPT="No deferred FileVault profile installed, so no enable prompt."
            fi
            logI "FileVault prompt:        $FV_PROMPT"

            if [ "$esc_new" -gt 1 ]; then
                logE "More than one FDERecoveryKeyEscrow payload is installed."
                logE "  Apple documents that this results in an error. Remove one."
            fi
            if [ "$esc_old" -gt 0 ]; then
                logI "A Redirect payload is present. Apple has not supported it since"
                logI "  macOS 10.13, so the system ignores it rather than conflicting."
            fi
        else
            logI "FV escrow payload: could not read installed profiles"
            DEGRADED=1
        fi
    else
        logI "Profile audit: skipped, needs sudo"
        DEGRADED=1
    fi
}

# 13.6 audit_sm_profiles: Profiles that reference the Setup Manager app domain. More than one is a
# likely duplicate Setup Manager profile. Reuses PROFILES_XML from 13.5.
audit_sm_profiles() {
    SM_DOMAIN_PROFILES=""
    SM_DOMAIN_COUNT=0
    if [ -n "$PROFILES_XML" ]; then
        SM_DOMAIN_PROFILES="$(printf '%s\n' "$PROFILES_XML" | awk -v dom="$SM_DOMAIN" '
        /<key>ProfileDisplayName<\/key>/ { getline; n = $0; sub(/.*<string>/, "", n); sub(/<\/string>.*/, "", n); name = n }
        /<key>ProfileIdentifier<\/key>/  { getline; i = $0; sub(/.*<string>/, "", i); sub(/<\/string>.*/, "", i); id = i }
        index($0, dom) && name != "" { print name " (" id ")" }
    ' | sort -u)"
        SM_DOMAIN_COUNT="$(printf '%s' "$SM_DOMAIN_PROFILES" | grep -c .)"
    fi

    if [ -z "$PROFILES_XML" ]; then
        logI "Setup Manager profiles:  not checked, no profile data (needs sudo)"
    elif [ "$SM_DOMAIN_COUNT" -eq 0 ]; then
        logI "Setup Manager profiles:  none reference $SM_DOMAIN"
    elif [ "$SM_DOMAIN_COUNT" -eq 1 ]; then
        logI "Setup Manager profiles:  1 references $SM_DOMAIN: $SM_DOMAIN_PROFILES"
    else
        logE "Setup Manager profiles:  $SM_DOMAIN_COUNT reference $SM_DOMAIN. Possible duplicates:"
        while IFS= read -r p; do
            logE "  - $p"
        done <<EOF
$SM_DOMAIN_PROFILES
EOF
        flag "Duplicate Setup Manager profiles ($SM_DOMAIN_COUNT reference $SM_DOMAIN)"
    fi
}

# 13.7 section_13: run section 13 (version and profile audit).
section_13() {
    #
    # All read-only.
    #
    hdr "VERSIONS AND PROFILES"
    ver_setup_manager
    ver_installomator
    ver_jamf_connect
    ver_jamf_binary
    audit_fv_escrow_payload
    audit_sm_profiles
}

# ============================================================================
# 14. LOGIN WINDOW, MDM HEALTH, AND SETUP MANAGER CONFIGURATION
# ============================================================================
# 14.1 lw_jc_plugin: read the Jamf Connect login plugin. Read-only. Sets JC_LOGIN_PLUGIN.
lw_jc_plugin() {
    if [ -d "$JC_LOGIN_BUNDLE" ]; then
        JC_LOGIN_PLUGIN="yes"
        logI "Jamf Connect login plugin: present"
    else
        logI "Jamf Connect login plugin: not present"
    fi
}

# 14.2 lw_mechanisms: Which login window mechanisms are actually active, from authchanger.
# Sets AUTHCHANGER_RAW, AUTHCHANGER_STATE.
lw_mechanisms() {
    if [ -x "$AUTHCHANGER_BIN" ]; then
        logI "authchanger:               present at $AUTHCHANGER_BIN"
        AUTHCHANGER_RAW="$("$AUTHCHANGER_BIN" -print 2>&1)"
        if printf '%s' "$AUTHCHANGER_RAW" | grep -qi 'JamfConnect'; then
            AUTHCHANGER_STATE="jamfconnect"
            logI "Login window:              Jamf Connect mechanisms are active"
        elif [ -n "$AUTHCHANGER_RAW" ]; then
            AUTHCHANGER_STATE="native"
            logI "Login window:              native macOS, no Jamf Connect mechanisms found"
            if [ "$JC_LOGIN_PLUGIN" = "yes" ]; then
                logE "The Jamf Connect login plugin is installed but not activated."
                logE "  This is the 'package installed, login window still stock' case."
                logE "  Activate with: sudo $AUTHCHANGER_BIN -reset -JamfConnect"
            fi
        fi
    elif [ "$JC_LOGIN_PLUGIN" = "no" ]; then
        AUTHCHANGER_STATE="native"
        logI "authchanger:               not installed"
        logI "Login window:              native macOS, Jamf Connect Login not installed"
    else
        logI "authchanger:               not found at $AUTHCHANGER_BIN"
        logW "Login window:              unknown, plugin present but authchanger missing"
    fi
}

# 14.3 lw_bypass_keys: The two keys that stop the FileVault pre-boot unlock from skipping
# straight past the login window.
# Sets FDE_AUTOLOGIN_DISABLED, DENY_LOCAL.
lw_bypass_keys() {
    FDE_AUTOLOGIN_DISABLED="$(pref_bool "$LOGINWINDOW_DOMAIN" DisableFDEAutoLogin)"
    DENY_LOCAL="$(pref_bool "$JC_LOGIN_DOMAIN" DenyLocal)"
    logI "DisableFDEAutoLogin:       $FDE_AUTOLOGIN_DISABLED"
    logI "DenyLocal:                 $DENY_LOCAL"
}

# 14.4 lw_bypass_verdict: Login window and FileVault read together. Sets FV_BYPASS_BLOCKED.
lw_bypass_verdict() {
    if [ "$AUTHCHANGER_STATE" != "jamfconnect" ]; then
        FV_BYPASS_BLOCKED="n/a"
        logI "FileVault pre-boot bypass: n/a, the Jamf Connect login window is not active"
    elif [ "$FILEVAULT" != "on" ]; then
        FV_BYPASS_BLOCKED="n/a"
        logI "FileVault pre-boot bypass: n/a, FileVault is not on yet"
        if [ "$FDE_AUTOLOGIN_DISABLED" != "true" ] && [ "$DENY_LOCAL" != "true" ]; then
            logI "  Neither DisableFDEAutoLogin nor DenyLocal is set, so re-check this"
            logI "  once FileVault is enabled."
        fi
    elif [ "$FDE_AUTOLOGIN_DISABLED" = "true" ] || [ "$DENY_LOCAL" = "true" ]; then
        FV_BYPASS_BLOCKED="yes"
        logI "FileVault pre-boot bypass: blocked"
    else
        FV_BYPASS_BLOCKED="no"
        logE "FileVault is on and the Jamf Connect login window is active, but neither"
        logE "  DisableFDEAutoLogin nor DenyLocal is set. Users authenticating at the"
        logE "  pre-boot screen can land on the desktop without seeing Jamf Connect."
    fi
}

# 14.5 lw_identity_provider: Custom identity provider. A Custom provider needs OIDCDiscoveryURL.
# Only whether it is set is read: the value names the tenant, so it is
# never printed and never copied into the bundle.
# Sets OIDC_PROVIDER, OIDC_DISCOVERY_SET.
lw_identity_provider() {
    OIDC_PROVIDER="$(/usr/bin/defaults read "$JC_LOGIN_DOMAIN" OIDCProvider 2>/dev/null)"
    OIDC_DISCOVERY_SET="no"
    /usr/bin/defaults read "$JC_LOGIN_DOMAIN" OIDCDiscoveryURL >/dev/null 2>&1 && OIDC_DISCOVERY_SET="yes"
    [ -n "$OIDC_PROVIDER" ] && logI "OIDCProvider:            $OIDC_PROVIDER (OIDCDiscoveryURL set: $OIDC_DISCOVERY_SET)"
    return 0
}

# 14.6 lw_unaccounted_crypto: APFS cryptographic users that do not appear in fdesetup list.
# Sets UNACCOUNTED_CRYPTO_USERS.
lw_unaccounted_crypto() {
    local cuuid
    is_root && [ -n "$APFS_USERS" ] && [ -n "$FV_LIST_EXTENDED" ] || return 0
    while IFS= read -r cuuid; do
        [ -n "$cuuid" ] || continue
        if ! printf '%s' "$FV_LIST_EXTENDED" | grep -qiF "$cuuid"; then
            UNACCOUNTED_CRYPTO_USERS=$((UNACCOUNTED_CRYPTO_USERS + 1))
            logI "Cryptographic user not listed by fdesetup: $cuuid"
        fi
    done <<EOF
$(printf '%s' "$APFS_USERS" | awk '
    {
        for (i = 1; i <= NF; i++)
            if ($i ~ /^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$/) { last = $i }
    }
    /Type:/ && /Local Open Directory User/ { if (last != "") { print last; last = "" } }
' | sort -u)
EOF
    if [ "$UNACCOUNTED_CRYPTO_USERS" -gt 0 ]; then
        logE "$UNACCOUNTED_CRYPTO_USERS cryptographic user(s) are unaccounted for."
        logE "  Worth investigating. One known cause is an account that was"
        logE "  FileVault-enabled and later deleted."
    else
        logI "Cryptographic users:       all accounted for"
    fi
}

# 14.7 mdm_host: The Jamf Pro host, from the Setup Manager log when present, else from
# the jamf binary's own plist. Sets MDM_HOST.
mdm_host() {
    MDM_HOST="$(grep -m1 -oE 'MDM server URL: https://[^/]+' "$SM_LOG" 2>/dev/null | sed 's|.*https://||')"
    if [ -z "$MDM_HOST" ]; then
        MDM_HOST="$(/usr/bin/defaults read /Library/Preferences/com.jamfsoftware.jamf jss_url 2>/dev/null | sed -E 's|^https?://||; s|[:/].*||')"
    fi
    logI "Jamf Pro host:        ${MDM_HOST:-unknown}"
}

# 14.8 mdm_profile_state: MDM enrollment profile, by its well-known identifier.
# Sets MDM_PROFILE, MDM_HEALTH_NOTE.
mdm_profile_state() {
    is_root || return 0
    if /usr/libexec/mdmclient QueryInstalledProfiles 2>/dev/null | grep -q '00000000-0000-0000-A000-4A414D460003'; then
        MDM_PROFILE="installed"
    else
        MDM_PROFILE="missing"
        MDM_HEALTH_NOTE="${MDM_HEALTH_NOTE}MDM profile missing; "
        logE "MDM profile not installed. The Mac cannot receive MDM commands."
        flag "MDM profile missing"
    fi
    logI "MDM profile:          $MDM_PROFILE"
}

# 14.9 mdm_apns_topic: APNs topic. Sets APNS_TOPIC, MDM_HEALTH_NOTE.
mdm_apns_topic() {
    APNS_TOPIC="$(/usr/sbin/system_profiler SPConfigurationProfileDataType 2>/dev/null | grep -m1 'Topic' | awk -F '"' '{ print $2 }')"
    logI "APNs topic:           ${APNS_TOPIC:-none found}"
    [ -z "$APNS_TOPIC" ] && MDM_HEALTH_NOTE="${MDM_HEALTH_NOTE}no APNs topic; "
    return 0
}

# 14.10 mdm_identity_errors: MDM identity errors in the last day.
# Sets MDM_IDENTITY_ERRORS, MDM_HEALTH_NOTE.
mdm_identity_errors() {
    is_root || return 0
    MDM_IDENTITY_ERRORS="$(/usr/bin/log show --style compact --last 1d --predicate 'process == "mdmclient" AND eventMessage CONTAINS "Unable to create MDM identity"' 2>/dev/null | grep -c 'Unable to create MDM identity')"
    if [ "$MDM_IDENTITY_ERRORS" -gt 0 ]; then
        MDM_HEALTH_NOTE="${MDM_HEALTH_NOTE}${MDM_IDENTITY_ERRORS} MDM identity errors in 24h; "
        logE "mdmclient logged 'Unable to create MDM identity' $MDM_IDENTITY_ERRORS time(s) in the last 24h. MDM communication is broken."
        flag "MDM identity errors x$MDM_IDENTITY_ERRORS in 24h"
    else
        logI "MDM identity errors:  none in the last 24h"
    fi
}

# 14.11 sm_config_audit: What Setup Manager was told to do, from its managed preferences.
# Sets SM_CFG_SUMMARY, ACTION_TYPES, CFG_ACTION_OUTPUT_LOGGING.
sm_config_audit() {
    local cfg_actions cfg_json cfg_types cfg_debug cfg_runat cfg_fin cfg_fint cfg_nq i a_label a_type k
    if [ ! -r "$SM_CFG" ]; then
        logI "No Setup Manager managed preferences at $SM_CFG"
        return 0
    fi
    cfg_actions="$(cfg enrollmentActions)"
    cfg_json="$(/usr/bin/plutil -convert json -o - "$SM_CFG" 2>/dev/null)"
    cfg_types="$(printf '%s' "$cfg_json" | grep -oE '"(policy|installomator|shell|recon|watchPath|waitForUserEntry|wait)"[[:space:]]*:' | tr -d '": ' | sort | uniq -c | awk '{ printf "%s x%s, ", $2, $1 }')"
    cfg_types="${cfg_types%, }"
    cfg_debug="$(cfg DEBUG)"
    cfg_runat="$(cfg runAt)"
    cfg_fin="$(cfg finishedScript | head -n 1)"
    cfg_fint="$(cfg finishedTrigger)"
    CFG_ACTION_OUTPUT_LOGGING="$(cfg actionOutputLogging)"
    cfg_nq="$(cfg networkQualityCheck)"
    # Label and type of each action, so a failed action points to the right log.
    i=0
    while [ "$i" -lt "${cfg_actions:-0}" ] 2>/dev/null; do
        a_label="$(cfg "enrollmentActions.$i.label")"
        a_type=""
        for k in policy installomator shell watchPath waitForUserEntry recon wait; do
            cfg "enrollmentActions.$i.$k" >/dev/null && {
                a_type="$k"; break
            }
        done
        ACTION_TYPES="${ACTION_TYPES}${a_label}|${a_type}"$'\n'
        i=$((i + 1))
    done
    SM_CFG_SUMMARY="${cfg_actions:-?} actions (${cfg_types:-types unknown}); DEBUG=${cfg_debug:-unset}; runAt=${cfg_runat:-default}; finishedScript=${cfg_fin:-none}; finishedTrigger=${cfg_fint:-none}; actionOutputLogging=${CFG_ACTION_OUTPUT_LOGGING:-default}; networkQualityCheck=${cfg_nq:-default}"
    logI "Configured: $SM_CFG_SUMMARY"
    [ "$cfg_debug" = "true" ] && logW "DEBUG is true in the managed profile. Every timing is synthetic until it is false."
    return 0
}

# 14.12 sm_launch_context: How Setup Manager reported itself at launch: where it was told to run,
# where it actually ran, and as which console user.
# Sets SM_RUNAT_LINE, SM_RUNAT_MISMATCH.
sm_launch_context() {
    local ra rn
    SM_RUNAT_LINE="$(grep -m1 -oE 'runAt: [a-z]+, runningAt: [a-z]+, console user: [^ ]+' "$SM_LOG" 2>/dev/null)"
    [ -n "$SM_RUNAT_LINE" ] || return 0
    logI "Launch context: $SM_RUNAT_LINE"
    ra="$(printf '%s' "$SM_RUNAT_LINE" | sed -E 's/runAt: ([a-z]+),.*/\1/')"
    rn="$(printf '%s' "$SM_RUNAT_LINE" | sed -E 's/.*runningAt: ([a-z]+),.*/\1/')"
    if [ "$ra" != "$rn" ]; then
        logW "Setup Manager ran at '$rn' although configured for '$ra'. The README's known issues (Auto-Advance, all Setup Assistant panes skipped) cause exactly this."
        flag "ran at $rn, configured for $ra"
        SM_RUNAT_MISMATCH="Setup Manager ran at '$rn' although configured for '$ra'."
    fi
}

# 14.13 sm_battery_and_hooks: Battery warnings and the finished hooks' log.
# Sets BATTERY_WARNINGS, SM_FINISHED_ERRORS.
sm_battery_and_hooks() {
    BATTERY_WARNINGS="$(count_in -F '[battery]' "$SM_LOG")"
    [ "$BATTERY_WARNINGS" -gt 0 ] && logW "Battery warnings logged by Setup Manager: $BATTERY_WARNINGS"
    [ -r "$SM_FINISHED_LOG" ] || return 0
    SM_FINISHED_ERRORS="$(count_in -iE 'error|fail' "$SM_FINISHED_LOG")"
    if [ "$SM_FINISHED_ERRORS" -gt 0 ]; then
        logW "setupManagerFinished.log has $SM_FINISHED_ERRORS error/fail line(s). It is in the bundle."
    else
        logI "setupManagerFinished.log present, no error lines"
    fi
}

# 14.14 sm_log_exports: Log-window exports left in /Users/Shared by the Export Logs button.
# One line per export: path|epoch|size in KB|earlier-or-this-run.
# Sets SM_EXPORTS, SM_EXPORT_COUNT, SM_EXPORT_EARLIER.
sm_log_exports() {
    local d d_epoch d_kb when
    for d in $SM_EXPORT_GLOB; do
        # bash 3.2 leaves the literal pattern when nothing matches.
        [ -d "$d" ] || continue
        d_epoch="$(/usr/bin/stat -f%m "$d" 2>/dev/null)"
        d_kb="$(/usr/bin/du -sk "$d" 2>/dev/null | awk '{ print $1 }')"
        when="this run"
        if [ -n "$d_epoch" ] && [ -n "$s_epoch" ] && [ "$d_epoch" -lt "$s_epoch" ] 2>/dev/null; then
            when="earlier run"
            SM_EXPORT_EARLIER=$((SM_EXPORT_EARLIER + 1))
        fi
        SM_EXPORTS="${SM_EXPORTS}${d}|${d_epoch:-0}|${d_kb:-0}|${when}"$'\n'
        SM_EXPORT_COUNT=$((SM_EXPORT_COUNT + 1))
        logI "Log export found: $(basename "$d") ($((${d_kb:-0} / 1024)) MB, $when)"
    done
    [ "$SM_EXPORT_COUNT" -eq 0 ] && logI "Log-window exports: none in /Users/Shared"
    return 0
}

# 14.15 sm_full_disk_access: Full Disk Access for Setup Manager: MDM privacy settings first, then
# the local TCC database. Sets SM_FDA.
sm_full_disk_access() {
    local mdm_fda tcc
    is_root || return 0
    mdm_fda="$(/usr/bin/plutil -convert xml1 -o - "$TCC_DIR/MDMOverrides.plist" 2>/dev/null | awk '
        /<key>com\.jamf\.setupmanager<\/key>/ { app = 1; next }
        app && /<key>kTCCServiceSystemPolicyAllFiles<\/key>/ { svc = 1; next }
        app && svc && /<key>Allowed<\/key>/ { getline; print ($0 ~ /true|>1</ ? "granted" : "denied"); exit }
        app && !svc && /<key>[A-Za-z0-9-]+\.[A-Za-z0-9.-]+<\/key>/ { app = 0 }')"
    if [ -n "$mdm_fda" ]; then
        SM_FDA="$mdm_fda by MDM"
    elif [ -r "$TCC_DIR/TCC.db" ]; then
        if tcc="$(/usr/bin/sqlite3 "$TCC_DIR/TCC.db" \
            "select auth_value from access where service='kTCCServiceSystemPolicyAllFiles' and client='com.jamf.setupmanager' limit 1;" 2>/dev/null)"; then
            case "$tcc" in
                2) SM_FDA="granted" ;;
                0) SM_FDA="denied" ;;
                "") SM_FDA="not set" ;;
                *) SM_FDA="unknown ($tcc)" ;;
            esac
        else
            SM_FDA="unknown, TCC database not readable"
        fi
    fi
    logI "Setup Manager Full Disk Access: $SM_FDA"
}

# 14.16 section_14: run section 14 (login window, mdm health, and setup manager configuration).
section_14() {
    hdr "LOGIN WINDOW AND BYPASS"
    lw_jc_plugin
    lw_mechanisms
    lw_bypass_keys
    lw_bypass_verdict
    lw_identity_provider
    lw_unaccounted_crypto

    # Live checks that need no Setup Manager log.
    hdr "MDM HEALTH"
    mdm_host
    mdm_profile_state
    mdm_apns_topic
    mdm_identity_errors
    MDM_HEALTH_NOTE="${MDM_HEALTH_NOTE%; }"

    # What Setup Manager was told to do, and how it reported itself at launch.
    hdr "SETUP MANAGER CONFIGURATION"
    sm_config_audit
    sm_launch_context
    sm_battery_and_hooks
    sm_log_exports
    sm_full_disk_access
}

# ============================================================================
# 15. ENROLLMENT CONTENTION
# ============================================================================
# 15.1 section_15: run section 15 (enrollment contention).
# Sets: TRIGGERS_FIRED, TRIGGER_DETAIL, POLICIES_RUN, POLICY_DETAIL, EA_RUNS, RECON_LEFTOVERS,
# MDM_WAIT, NET_EVENTS, NETWORK_CHANGES, PROFILES_INSTALLED, GR_SECS, CHECKS
section_15() {
    #
    # Read-only parsing of logs already being archived.
    #
    hdr "ENROLLMENT CONTENTION"

    # Decompose the framework wait. "again" markers are skipped, so a retry
    #      cannot stand in for a missing first marker.
    if [ -n "$FW_WAIT" ] && [ "$FW_WAIT" -gt 0 ] 2>/dev/null; then
        fw_parts="$(awk "$AWK_SECS"'
        /starting .Waiting for Jamf Binary/ && !/again/ && start_t == "" { start_t = secs(substr($0, 1, 20)) }
        /completed .Waiting for Jamf Binary/ && !/again/ && end_t == "" { end_t = secs(substr($0, 1, 20)) }
        /Installation of quickadd.pkg completed/ {
            qc++
            if (qc == 1) first_done = secs(substr($0, 1, 20))
        }
        /Detected installation of quickadd.pkg/ {
            qd++
            if (qd == 2) second_start = secs(substr($0, 1, 20))
        }
        END {
            if (start_t != "" && first_done != "") fi = first_done - start_t
            if (first_done != "" && second_start != "") gp = second_start - first_done
            if (second_start != "" && end_t != "") si = end_t - second_start
            printf "%d|%d|%d|%s|%s", fi + 0, gp + 0, si + 0, start_t, end_t
        }' "$SM_LOG" 2>/dev/null)"

        IFS='|' read -r FW_FIRST_INSTALL FW_DEAD_GAP FW_SECOND_INSTALL FW_START_S FW_END_S <<EOF
$fw_parts
EOF

        if [ "$FW_DEAD_GAP" -gt 0 ]; then
            gap_pct="$(awk -v g="$FW_DEAD_GAP" -v w="$FW_WAIT" 'BEGIN { printf "%d", (g / w) * 100 + 0.5 }')"
            logI "Framework wait breakdown, total $(fmt_secs "$FW_WAIT"):"
            logI "  First quickadd install:  $(fmt_secs "$FW_FIRST_INSTALL")"
            logI "  Idle, no log activity:   $(fmt_secs "$FW_DEAD_GAP")  (${gap_pct}% of the wait)"
            logI "  Second quickadd install: $(fmt_secs "$FW_SECOND_INSTALL")"

            if [ "$gap_pct" -ge "$FW_IDLE_PCT_ALERT" ]; then
                FW_GAP_VERDICT="waiting-not-working"
                logE "Most of the framework wait is idle time, not installation."
                logE "  The first quickadd finished in $(fmt_secs "$FW_FIRST_INSTALL"), then nothing"
                logE "  happened for $(fmt_secs "$FW_DEAD_GAP") until a second quickadd arrived."
                logE "  The GETTING READY DIAGNOSIS below names the cause from install.log."
            else
                FW_GAP_VERDICT="mostly-working"
                logI "  Most of the wait was actual installation rather than idle time."
            fi
        else
            logI "Framework wait breakdown: could not separate install from idle time"
        fi
    fi

    # Total time spent waiting on the server rather than the Mac: the idle
    #        part of the framework wait plus the enrollment-complete wait.
    if [ "$FW_DEAD_GAP" -gt 0 ] || [ -n "$ENROLL_WAIT" ]; then
        MDM_WAIT=$((FW_DEAD_GAP + ${ENROLL_WAIT:-0}))
        logI "MDM-bound wait: $(fmt_secs "$MDM_WAIT") $(pct_of_total "$MDM_WAIT")"
        logI "  Idle framework wait plus enrollment-complete wait. Server-side time."
    fi

    # Custom triggers that fired.
    if [ -r "$JAMF_LOG" ]; then
        jamf_measure_offset
        if [ -n "$JAMF_OFF" ] && [ -n "$start_ts" ] && [ -n "$end_ts" ]; then
            jamf_window="$(jamf_log_between "$start_ts" "$end_ts")"
            window_note="run window"
        else
            jamf_window=""
            window_note="jamf.log clock could not be aligned to this run, so it was not read"
        fi

        TRIGGER_DETAIL="$(printf '%s\n' "$jamf_window" \
            | grep -oE 'Checking for policies triggered by "[^"]*"' \
            | sed -e 's/.*triggered by "//' -e 's/"$//' \
            | sort | uniq -c | sort -rn \
            | awk '{ printf "%s=%s ", $2, $1 }')"
        TRIGGER_DETAIL="${TRIGGER_DETAIL% }"
        TRIGGERS_FIRED="$(count_lines "$jamf_window" 'Checking for policies triggered by')"

        if [ "$TRIGGERS_FIRED" -gt 0 ]; then
            logI "Trigger checks: $TRIGGERS_FIRED total ($window_note)"
            logI "  By trigger:   ${TRIGGER_DETAIL:-none}"
            # Any single trigger firing repeatedly is worth calling out.
            repeat_trigger="$(printf '%s\n' "$TRIGGER_DETAIL" | tr ' ' '\n' \
                | awk -F= '$2 >= 3 { printf "%s (%s times) ", $1, $2 }')"
            if [ -n "$repeat_trigger" ]; then
                logE "A trigger fired repeatedly during enrollment: $repeat_trigger"
                logE "  Repeated trigger checks compete with Setup Manager for the jamf"
                logE "  binary and the network. Worth scoping away from enrolling Macs."
            fi
        else
            logI "Trigger checks: none found in jamf.log ($window_note)"
        fi

        # Policies that actually executed.
        POLICIES_RUN="$(count_lines "$jamf_window" 'Executing Policy')"
        POLICY_DETAIL="$(printf '%s\n' "$jamf_window" | grep -oE 'Executing Policy .*' \
            | sed 's/^Executing Policy //' | sort -u)"

        if [ "$POLICIES_RUN" -gt 0 ]; then
            logI "Policies executed: $POLICIES_RUN ($window_note)"
            printf '%s\n' "$POLICY_DETAIL" | sed 's/^/    /'
        else
            logI "Policies executed: none found in jamf.log ($window_note)"
        fi
    else
        logI "Trigger checks: jamf.log not readable"
    fi

    # Extension attribute executions.
    EA_RUNS="$(count_in -F 'Running script for the extension attribute' "$SM_LOG")"

    if [ "$EA_RUNS" -gt 0 ]; then
        ea_per_recon=""
        [ "$RECON_COUNT" -gt 0 ] && ea_per_recon=" ($((EA_RUNS / RECON_COUNT)) per recon)"
        logI "Extension attribute executions: $EA_RUNS$ea_per_recon"
        if [ "$EA_RUNS" -gt "$EA_COUNT_NOTICE" ]; then
            logI "  That is a lot. Each one runs on every recon, so auditing them for"
            logI "  runtime is the documented way to bring recon time down."
        fi
        # Name the most frequently executed ones, which are the best audit
        # targets.
        ea_top="$(grep -oE 'Running script for the extension attribute [A-Za-z0-9 ._:+-]+' "$SM_LOG" 2>/dev/null \
            | sed 's/^Running script for the extension attribute //' | sort | uniq -c | sort -rn | head -n 5 \
            | awk '{ c = $1; $1 = ""; sub(/^ /, ""); printf "    %3dx  %s\n", c, $0 }')"
        [ -n "$ea_top" ] && printf '%s\n' "$ea_top"
    elif [ "$RECON_COUNT" -gt 0 ] && [ "$CFG_ACTION_OUTPUT_LOGGING" != "always" ]; then
        EA_RUNS="n/a"
        logI "Extension attribute executions: not in the log. Set actionOutputLogging to always to count them."
    else
        logI "Extension attribute executions: none seen"
    fi

    # Recon leftovers.
    if [ -d "$JAMF_TMP_DIR" ]; then
        now_s="$(date +%s)"
        # A plain loop, not $( ... ): bash 3.2 misreads a case pattern inside $( ).
        while IFS= read -r f; do
            [ -n "$f" ] || continue
            bn="$(basename "$f")"
            # Skip this policy's own script and anything still being written.
            case "$bn" in "$SELF_NAME" | "$SELF_NAME".*) continue ;; esac
            age=$((now_s - $(stat -f %m "$f" 2>/dev/null || echo "$now_s")))
            [ "$age" -ge "$RECON_LEFTOVER_MIN_AGE" ] || continue
            RECON_LEFTOVERS="${RECON_LEFTOVERS}${bn} ($(fmt_secs "$age") old); "
        done <<EOF
$(find "$JAMF_TMP_DIR" -mindepth 1 -maxdepth 1 2>/dev/null)
EOF
        RECON_LEFTOVERS="${RECON_LEFTOVERS%; }"
    fi
    if [ -n "$RECON_LEFTOVERS" ]; then
        logE "Recon leftovers in $JAMF_TMP_DIR: $RECON_LEFTOVERS"
        logE "  Each is an extension attribute script that did not exit. If this run"
        logE "  is from a policy a recon may be in progress right now; otherwise these"
        logE "  are the EAs to audit first. Contents are not copied; open them on the Mac."
        flag "recon leftovers: $RECON_LEFTOVERS"
    else
        logI "Recon leftovers:       none (no stuck extension attribute scripts)"
    fi

    # Installs that landed before Setup Manager began its own actions.
    install_before="$(awk '
    /loaded [0-9]+ actions/ { exit }
    /Detected installation of/ && !/quickadd\.pkg/ {
        line = $0
        sub(/.*Detected installation of /, "", line)
        id = line; sub(/^[^(]*\(/, "", id); sub(/[,)].*/, "", id)
        sub(/ \(.*/, "", line)
        if (!(line in seen)) { order[++n] = line; if (tolower(id) !~ /^(com|org)\.jamf/) other++ }
        seen[line]++
    }
    END {
        for (i = 1; i <= n; i++) printf "%s=%d ", order[i], seen[order[i]]
        printf "\n%d\n%d", other + 0, n + 0
    }' "$SM_LOG" 2>/dev/null)"
    INSTALL_BEFORE_DETAIL="$(printf '%s\n' "$install_before" | head -n 1)"
    INSTALL_BEFORE_DETAIL="${INSTALL_BEFORE_DETAIL% }"
    INSTALLS_BEFORE_OTHER="$(printf '%s\n' "$install_before" | sed -n 2p)"
    INSTALLS_BEFORE_ACTIONS="$(printf '%s\n' "$install_before" | sed -n 3p)"

    logI "Packages installed before actions began: $INSTALLS_BEFORE_ACTIONS (Jamf-owned $((INSTALLS_BEFORE_ACTIONS - INSTALLS_BEFORE_OTHER)), other $INSTALLS_BEFORE_OTHER; quickadd.pkg excluded)"
    [ -n "$INSTALL_BEFORE_DETAIL" ] && logI "  $INSTALL_BEFORE_DETAIL"
    if [ "$INSTALLS_BEFORE_OTHER" -gt 2 ]; then
        logE "More than two non-Jamf packages installed before Setup Manager started its actions."
        logE "  These installs ran alongside the Jamf framework install. Defer"
        logE "  non-essential apps with a smart group."
    fi

    # Network changes.
    NET_EVENTS="$(count_in -F 'network change' "$SM_LOG")"
    NETWORK_CHANGES=$((NET_EVENTS - $(count_in -F 'network change: satisfied' "$SM_LOG")))
    [ "$NETWORK_CHANGES" -lt 0 ] && NETWORK_CHANGES=0
    degraded_net="$(count_in -E 'LQM: (poor|moderate)' "$SM_LOG")"
    logI "Network path events: $NET_EVENTS (routine; one per profile or interface update)"
    logI "Network drops:       $NETWORK_CHANGES (path unsatisfied)"
    [ "$degraded_net" -gt 0 ] && logI "  $degraded_net event(s) reported degraded link quality (moderate or poor)."

    # Profile installs and removals.
    PROFILES_INSTALLED="$(count_in -F 'Detected Profile Installed' "$SM_LOG")"
    PROFILES_REMOVED="$(count_in -F 'Detected Profile Removed' "$SM_LOG")"
    logI "Profiles installed: $PROFILES_INSTALLED, removed: $PROFILES_REMOVED"

    # The FAQ's actual diagnostic: look for profiles installed shortly before
    #      a network drop.
    if [ "$NETWORK_CHANGES" -gt 0 ] && [ "$PROFILES_INSTALLED" -gt 0 ]; then
        suspects="$(awk "$AWK_SECS"'
        /^[0-9]{4}-/ {
            ts = substr($0, 1, 20)
            if ($0 ~ /Detected Profile Installed/) {
                name = $0
                sub(/.*Detected Profile Installed: /, "", name)
                sub(/ \(.*/, "", name)
                pn[++pc] = name; pt[pc] = secs(ts)
            }
            else if ($0 ~ /network change/ && $0 !~ /network change: satisfied/) {
                nt = secs(ts)
                for (i = 1; i <= pc; i++) {
                    d = nt - pt[i]
                    if (d >= 0 && d <= 60 && !seen[pn[i]]) {
                        seen[pn[i]] = 1
                        print pn[i]
                    }
                }
            }
        }' "$SM_LOG" 2>/dev/null | head -n 8)"

        if [ -n "$suspects" ]; then
            logI "Profiles installed within 60s before a network drop:"
            printf '%s\n' "$suspects" | sed 's/^/    /'
            logI "  The FAQ points here first. Profiles touching Wi-Fi, firewall, VPN,"
            logI "  or security tooling are the ones worth deferring."
        fi
    fi

    # Longest silent gap in the Setup Manager log.
    if [ -n "$timings" ]; then
        gap_out="$(grep -oE '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z' "$SM_LOG" 2>/dev/null \
            | awk -v fs="${FW_START_S:-}" -v fe="${FW_END_S:-}" "$AWK_SECS"'
            {
                s = secs($0)
                if (prev != "" && s >= prev) {
                    d = s - prev
                    if (d > maxd) { maxd = d; at = prevstamp; ats = prev }
                }
                prev = s
                prevstamp = $0
            }
            END {
                note = ""
                if (fs != "" && fe != "" && ats >= fs && ats <= fe) note = "inside the framework wait"
                printf "%d|%s|%s", maxd + 0, at, note
            }
        ')"
        IFS='|' read -r LONGEST_GAP LONGEST_GAP_AFTER LONGEST_GAP_NOTE <<EOF
$gap_out
EOF
        [ -z "$LONGEST_GAP" ] && LONGEST_GAP=0

        logI "Longest silent gap: $(fmt_secs "$LONGEST_GAP") after ${LONGEST_GAP_AFTER:-unknown}${LONGEST_GAP_NOTE:+ ($LONGEST_GAP_NOTE)}"
        if [ "$LONGEST_GAP" -ge "$SILENT_GAP_ALERT" ] && [ -z "$LONGEST_GAP_NOTE" ]; then
            logE "That gap is five minutes or more with no log activity."
            logE "  Check what ran at that timestamp. A stalled action looks exactly"
            logE "  like this, and the main log will not say so on its own."
        fi
    fi

    # UNIFIED LOG SLICES AND NETWORK SNAPSHOT
    #
    # Saved into the staging directory now, so the diagnosis below can read them
    # and the zip picks them up.
    #
    hdr "LOG SLICES AND NETWORK SNAPSHOT"

    # mdmclient.log is the only slice this script parses rather than only
    # archives.
    MDMCLIENT_LOG="${STAGE_INNER}/mdmclient.log"
    DOWNLOADS_LOG="${STAGE_INNER}/downloads.log"
    NET_SNAPSHOT="${STAGE_INNER}/${NET_SNAPSHOT_NAME}"
    MDM_EVENTS=""
    WIFI_SUMMARY=""

    # 15.2 log_slice:
    # One slice of the unified log, bounded to the run window plus a
    #          minute each side.
    log_slice() {
        { [ -n "$s_epoch" ] && [ -n "$e_epoch" ]; } || return 1
        /usr/bin/log show --style compact --info --timezone UTC \
            --start "$(date -r $((s_epoch - 60)) '+%Y-%m-%d %H:%M:%S%z')" \
            --end "$(date -r $((e_epoch + 60)) '+%Y-%m-%d %H:%M:%S%z')" \
            --predicate "$1" >"$2" 2>/dev/null && [ -s "$2" ]
    }

    if [ "$MDM_LOG_SLICE" = "true" ] && is_root; then
        # Jamf Connect, only when present: the login window verdict in
        #          section 14 is read from disk, and this is the log behind it.
        if [ -d "$JAMF_CONNECT_APP" ] || [ -d "$JC_LOGIN_BUNDLE" ]; then
            LOG_SLICES+=("jamfconnect.log|subsystem == \"com.jamf.connect\" OR subsystem == \"com.jamf.connect.login\"|Jamf Connect app and login window")
        fi

        # One pass over the LOG_SLICES table from 2.8.
        for slice in "${LOG_SLICES[@]}"; do
            s_name="${slice%%|*}"
            s_rest="${slice#*|}"
            s_pred="${s_rest%|*}"
            s_desc="${slice##*|}"
            s_path="${STAGE_INNER}/${s_name}"
            if log_slice "$s_pred" "$s_path"; then
                logI "$s_name: $(wc -l <"$s_path" | tr -d ' ') lines ($s_desc)"
            else
                logI "$s_name: unified log slice empty or unavailable"
            fi
        done

        # mdmclient.log is the one slice that gets parsed rather than
        #          only archived.
        if [ -s "$MDMCLIENT_LOG" ]; then
            MDM_EVENTS="$(awk '
            function z(   t) { t = $1 "T" substr($2, 1, 8) "Z"; return t }
            /APS: Received push message/ { printf "push|%s||\n", z(); next }
            /Scheduling connection\./ { printf "sched|%s||\n", z(); next }
            /Received HTTP response \([0-9]+\)/ {
                c = $0; sub(/.*Received HTTP response \(/, "", c); sub(/\).*/, "", c)
                printf "http|%s|%s|\n", z(), c
            }
            /Processing server request: / {
                m = $0; sub(/.*Processing server request: /, "", m)
                ty = m; sub(/ .*/, "", ty)
                u = m; sub(/.*\(/, "", u); sub(/\).*/, "", u)
                printf "req|%s|%s|%s\n", z(), ty, u; next
            }
            /Received HTTP response \([0-9]+\) \[Acknowledged\(/ {
                m = $0; sub(/.*\[Acknowledged\(/, "", m)
                ty = m; sub(/\).*/, "", ty)
                u = m; sub(/[^:]*:/, "", u); sub(/\].*/, "", u)
                printf "ack|%s|%s|%s\n", z(), ty, u
            }' "$MDMCLIENT_LOG" 2>/dev/null)"
            logI "  $(count_lines "$MDM_EVENTS" '^push') push(es), $(count_lines "$MDM_EVENTS" '^req') server request(s) in the window"
        fi
    elif [ "$MDM_LOG_SLICE" = "true" ]; then
        logI "Unified log slices skipped, needs sudo"
    fi

    # Environment on record: the interface Setup Manager saw during the run, Wi-
    # Fi, resolver, proxy, the network system extensions present, and which
    # installed profiles carry network payloads (content filter, firewall, VPN,
    # Wi-Fi, DNS, relay, system-extension policy).
    NET_IFACE="$(grep -m1 -oE 'interface: [^,]+' "$SM_LOG" | sed 's/interface: //')"
    {
        printf 'Collected %s\nInterface during the run: %s\n\n== Wi-Fi ==\n' \
            "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "${NET_IFACE:-unknown}"
        if is_root && [ -x /usr/bin/wdutil ]; then
            /usr/bin/wdutil info 2>/dev/null | sed -n '/^WIFI/,/^$/p'
        else
            /usr/sbin/ipconfig getsummary en0 2>/dev/null | grep -E 'SSID|Channel|Security'
        fi
        printf '\n== DNS (scutil --dns, resolver #1) ==\n'
        /usr/sbin/scutil --dns 2>/dev/null | sed -n '1,/^resolver #2/p'
        printf '\n== Proxy (scutil --proxy) ==\n'
        /usr/sbin/scutil --proxy 2>/dev/null
        printf '\n== Network system extensions (systemextensionsctl list) ==\n'
        /usr/bin/systemextensionsctl list 2>/dev/null | sed -n '/network_extension/,/^---/p' | grep -v '^---'
        printf '\n== Installed profiles with network payloads (profiles show) ==\n'
        if is_root; then
            printf '%s\n' "$PROFILES_XML" | awk '
            /<key>ProfileDisplayName<\/key>/ {
                getline; n = $0; sub(/.*<string>/, "", n); sub(/<\/string>.*/, "", n)
                if (cur != "" && types != "") print cur "=" types
                cur = n; types = ""
            }
            /<key>PayloadType<\/key>/ {
                getline; t = $0; sub(/.*<string>/, "", t); sub(/<\/string>.*/, "", t)
                if (t ~ /webcontent-filter|security\.firewall|vpn\.managed|wifi\.managed|dnsSettings|relay\.managed|system-extension-policy|networkextension|proxy/ \
                    && index(types, t) == 0) types = types (types == "" ? "" : "+") t
            }
            END { if (cur != "" && types != "") print cur "=" types }'
        else
            printf 'needs sudo\n'
        fi
    } >"$NET_SNAPSHOT" 2>/dev/null
    WIFI_SUMMARY="$(grep -E '^[[:space:]]*(SSID|Channel|RSSI|Noise|Tx Rate|Security)[[:space:]]*:' "$NET_SNAPSHOT" 2>/dev/null \
        | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*:[[:space:]]*/=/' | tr '\n' ';' | sed 's/;$//')"
    # "bundleID (version)  name  [state]" rows only.
    NET_EXTENSIONS="$(sed -n '/^== Network system extensions/,/^== Installed/p' "$NET_SNAPSHOT" 2>/dev/null \
        | awk -F'\t' '/\[.*\]$/ && $1 !~ /^enabled/ { printf "%s %s; ", $4, $NF }' | sed 's/; $//')"
    NET_PAYLOAD_PROFILES="$(sed -n '/^== Installed profiles with network payloads/,$p' "$NET_SNAPSHOT" 2>/dev/null \
        | grep '=' | grep -v '^==' | tr '\n' ';' | sed 's/;$//')"
    case "$NET_IFACE" in
        *802.11*) logI "Network snapshot: ${WIFI_SUMMARY:-Wi-Fi detail unavailable}" ;;
        "") logI "Network snapshot: interface not logged by Setup Manager" ;;
        *) logI "Network snapshot: run used $NET_IFACE (wired); Wi-Fi detail not relevant" ;;
    esac
    logI "  Network extensions: ${NET_EXTENSIONS:-none listed}"
    logI "  Profiles with network payloads: ${NET_PAYLOAD_PROFILES:-none, or needs sudo} (full detail in network-at-collection.txt)"

    # GETTING READY DIAGNOSIS
    #
    # Reconstructs the "Getting Ready" phase, from 'Waiting for Jamf Binary' to
    # 'loaded N actions', as a what / when / how long / why timeline, then grades
    # the run against each item in the Setup Manager FAQ entry "Getting Ready is
    # taking very long".
    #
    hdr "GETTING READY DIAGNOSIS"

    GR_ROWS=""
    GR_SECS=""
    FW_ATTEMPTS=0
    FW_FAILED=0
    FW_RESEND_WAIT=0
    FW_RETRIES=0
    FW_RETRY_SET="no"
    INSTALLS_DURING_ENROLL=""
    EC_POLICIES=""
    GR_TRIGGERS=""
    RECON_PARALLEL=""
    # 15.3 gr_row:
    # Timeline row and checklist verdict accumulators.
    gr_row() { GR_ROWS="${GR_ROWS}$1|$2|$3|$4"$'\n'; }

    GR_START="$(sm_ts "starting 'Waiting for Jamf Binary" nonretry)"
    GR_END="$(grep -E 'loaded [0-9]+ actions' "$SM_LOG" | head -n 1 | cut -c1-20)"
    gr_s="$(iso_to_epoch "$GR_START")"
    gr_e="$(iso_to_epoch "$GR_END")"
    [ -n "$gr_s" ] && [ -n "$gr_e" ] && GR_SECS=$((gr_e - gr_s))

    if [ -z "$GR_SECS" ]; then
        if [ "$HAVE_SM_LOG" = "no" ]; then
            logI "Getting Ready diagnosis skipped: no Setup Manager log on this Mac."
        else
            logI "Getting Ready markers not found in the log; skipping the diagnosis."
        fi
    else
        # Framework download attempts, from install.log.
        fw_prev_end=""
        fw_ok_z=""
        fw_first_start_z=""
        fw_first_end_z=""

        if [ -r "$INSTALL_LOG" ]; then
            while IFS='|' read -r a_start a_end a_result a_ip a_code a_ips a_conns a_tls a_rs a_c1 a_c2; do
                { [ -n "$a_start" ] && [ -n "$a_end" ]; } || continue
                s_z="$(installlog_ts_to_z "$a_start")"
                e_z="$(installlog_ts_to_z "$a_end")"
                { [ -n "$s_z" ] && [ -n "$e_z" ]; } || continue
                a_s="$(iso_to_epoch "$s_z")"
                a_e="$(iso_to_epoch "$e_z")"
                # Ignore attempts from earlier enrollments in a persisted
                # install.log.
                [ "$a_s" -ge $((gr_s - 60)) ] || continue
                FW_ATTEMPTS=$((FW_ATTEMPTS + 1))
                dur=$((a_e - a_s))
                [ "$a_rs" = "1" ] && FW_RETRY_SET="yes"
                [ "${a_conns:-0}" -gt 1 ] && FW_RETRIES=$((FW_RETRIES + a_conns - 1))
                [ -z "$fw_first_start_z" ] && {
                    fw_first_start_z="$s_z"
                    fw_first_end_z="$e_z"
                }
                if [ -n "$fw_prev_end" ]; then
                    resend=$((a_s - fw_prev_end))
                    FW_RESEND_WAIT=$((FW_RESEND_WAIT + resend))
                    gr_row "$(zulu_from_epoch "$fw_prev_end")" \
                        "Waiting for Jamf Pro to resend quickadd.pkg" "$resend" \
                        "Nothing happens on the Mac. The failed install still wrote a receipt, so MDM saw success; only Jamf Pro's own check noticed no enrollment and re-sent the package. Server-side cadence; mdmclient.log shows when the new command arrived."
                    fw_prev_end=""
                fi
                # Item 2: which address was used, out of which resolver answer.
                route="via ${a_ip:-no connection}"
                [ -n "$a_ips" ] && route="$route, chosen from resolver answer: $a_ips"
                if [ "$a_result" = "failed" ]; then
                    FW_FAILED=$((FW_FAILED + 1))
                    why="jamf binary download $(curl_code_name "$a_code") after ${dur}s $route. curl exit $a_code, from install.log."
                    [ -n "$a_tls" ] && why="$why Last step before the stall: TLS $a_tls sent, no reply from the server."
                    [ "$a_rs" = "1" ] || why="$why No curl retry setting was in use."
                    # Item 5: a round duration is the client's own timeout, not a
                    # server reset.
                    [ "$dur" -ge 10 ] && [ $((dur % 5)) -eq 0 ] && why="$why A duration landing exactly on ${dur}s is the postinstall's curl timeout firing, not the server closing the connection."
                    gr_row "$s_z" "Framework download attempt $FW_ATTEMPTS: FAILED" "$dur" "$why"
                    fw_prev_end="$a_e"
                else
                    [ -z "$fw_ok_z" ] && fw_ok_z="$s_z"
                    if [ "${a_conns:-0}" -gt 1 ]; then
                        gap="$(secs_between "$(installlog_ts_to_z "$a_c1")" "$(installlog_ts_to_z "$a_c2")")"
                        gr_row "$s_z" "Framework download attempt $FW_ATTEMPTS: OK after retry" "$dur" \
                            "The first connection stalled${a_tls:+ after TLS $a_tls} with no reply. curl's retry setting reconnected ${gap}s later $route and the download finished. Without that setting this attempt would have failed and waited for Jamf Pro to resend."
                    else
                        gr_row "$s_z" "Framework download attempt $FW_ATTEMPTS: OK" "$dur" \
                            "jamf binary downloaded $route; postinstall handed off to jamf enroll."
                    fi
                fi
            done <<EOF
$(awk '
    function emit() { printf "%s|%s|%s|%s|%s|%s|%d|%s|%d|%s|%s\n", start, end, res, ip, code, ips, conns, (t1 != "" ? t1 : tls), rs, c1, c2; start = "" }
    /postinstall: .*Downloading jamf binary/ { if (start != "") { end = $1 " " $2; res = "failed"; emit() }
                                               start = $1 " " $2; ip = ""; code = ""; res = ""; ips = ""
                                               conns = 0; tls = ""; t1 = ""; rs = 0; c1 = ""; c2 = ""; next }
    start != "" && /postinstall: Using curl --retry/ { rs = 1 }
    start != "" && /postinstall: \* IPv4: / { ips = $0; sub(/.*IPv4: /, "", ips) }
    start != "" && /postinstall: \* Connected to/ { if (conns == 1 && t1 == "") t1 = tls; conns++; if (c1 == "") c1 = $1 " " $2; c2 = $1 " " $2
                                                     ip = $0; sub(/.*\(/, "", ip); sub(/\).*/, "", ip) }
    start != "" && /postinstall: .*TLS handshake, / { tls = $0; sub(/.*TLS handshake, /, "", tls); sub(/ \([0-9]+\):.*/, "", tls) }
    start != "" && /postinstall: Download complete/ { res = "ok"; end = $1 " " $2; emit() }
    start != "" && /postinstall: Download failed with error code: / { res = "failed"; code = $NF; end = $1 " " $2; emit() }
' "$INSTALL_LOG" 2>/dev/null)
EOF
        fi

        if [ "$FW_ATTEMPTS" -eq 0 ]; then
            add_check GR "INFO" "Framework download" \
                "No quickadd postinstall found in install.log for this run, so download attempts could not be reconstructed."
        elif [ "$FW_FAILED" -gt 0 ]; then
            why="$FW_FAILED of $FW_ATTEMPTS attempt(s) failed. $(fmt_secs "$FW_RESEND_WAIT") was spent waiting for Jamf Pro to resend the package. "
            why="${why}See the timeline for the curl error."
            add_check GR "FAIL" "Framework download" "$why" \
                "Check install.log for a 'Using curl --retry' line. If it is missing, ask Jamf Support whether curl retry settings for the QuickAdd postinstall can be enabled for this server. Each failed first attempt costs the server resend timer."
            flag "Framework download failed $FW_FAILED of $FW_ATTEMPTS, $(fmt_secs "$FW_RESEND_WAIT") lost"
        elif [ "$FW_RETRIES" -gt 0 ]; then
            why="Succeeded after curl retried $FW_RETRIES time(s) inside the same attempt. The first connection stalled; the retry setting absorbed it instead of a resend from Jamf Pro. "
            why="${why}The stall itself still happened."
            add_check GR "INFO" "Framework download" "$why"
        elif [ "$FW_RETRY_SET" = "yes" ]; then
            add_check GR "PASS" "Framework download" "Succeeded on the first attempt, with the curl retry setting in use."
        else
            add_check GR "PASS" "Framework download" \
                "Succeeded on the first attempt. No curl retry setting was in use, so a stalled download would have cost a resend from Jamf Pro."
        fi

        net_ok_z="$(sm_ts 'network change: satisfied')"

        # 15.9.1a Item 1: prove whether the Mac was online during a failed
        #         download.
        launch_line="$(grep -F 'posted launch notification' "$SM_LOG" | head -n 1)"
        if [ -n "$launch_line" ]; then
            launch_z="${launch_line:0:20}"
            launch_status="$(printf '%s' "$launch_line" | grep -oE 'status: [0-9]+' | cut -d' ' -f2)"
            why="Setup Manager itself reached the MDM server over HTTPS (HTTP ${launch_status:-?})."
            if [ "$FW_FAILED" -gt 0 ] && [ -n "$fw_first_end_z" ] \
                && [ "$launch_z" \> "$fw_first_start_z" ] && [ "$launch_z" \< "$fw_first_end_z" ]; then
                why="$why This happened while download attempt 1 was still hanging, so the Mac was online and the stall was specific to that one connection."
            fi
            gr_row "$launch_z" "Setup Manager contacted the MDM server" "" "$why"
        fi
        [ -n "$net_ok_z" ] && gr_row "$net_ok_z" "Network path satisfied" "" \
            "First time Setup Manager saw a usable network path. Anything before this ran on a network that was still settling."

        # 15.9.1b Item 3: the MDM command timeline from mdmclient.log.
        HTTP_SILENCE=0
        HTTP_SILENCE_AT=""
        QUICKADD_RESEND=""
        if [ -n "$MDM_EVENTS" ]; then
            gr_floor="$(zulu_from_epoch $((gr_s - 120)))"
            mdm_in_gr="$(printf '%s\n' "$MDM_EVENTS" | awk -F'|' -v s="$gr_floor" -v e="$GR_END" '$2 >= s && $2 <= e')"
            push_n="$(count_lines "$mdm_in_gr" '^push')"
            req_n="$(count_lines "$mdm_in_gr" '^req')"
            req_types="$(printf '%s\n' "$mdm_in_gr" | awk -F'|' '$1 == "req" { print $3 }' | sort | uniq -c | sort -rn \
                | awk '{ printf "%s x%s, ", $2, $1 }')"
            req_types="${req_types%, }"

            # MDM-managed package installs that installd began, from install.log,
            # as zulu|id|file.
            mdm_installs=""
            while IFS='|' read -r i_ts i_id; do
                [ -n "$i_ts" ] || continue
                i_z="$(installlog_ts_to_z "$i_ts")" || continue
                if [ -z "$i_z" ] || [ "$i_z" \< "$gr_floor" ]; then
                    continue
                fi
                i_name="$(grep -m1 -oE "Detected installation of [^ ]+ \($i_id," "$SM_LOG" | awk '{ print $4 }')"
                mdm_installs="${mdm_installs}${i_z}|${i_id}|${i_name:-$i_id}"$'\n'
            done <<EOF
$(awk '
    /MDMManagedAppInstall=YES/ { want = 3; ts = $1 " " $2; next }
    want > 0 && /PKLeopardPackage <id=/ { id = $0; sub(/.*<id=/, "", id); sub(/,.*/, "", id); print ts "|" id; want = 0; next }
    want > 0 { want-- }' "$INSTALL_LOG" 2>/dev/null)
EOF

            # Rows: each InstallEnterpriseApplication.
            iea_first=""
            iea_resend=""
            while IFS='|' read -r r_z r_uuid a_z; do
                [ -n "$r_z" ] || continue
                [ "$r_z" \< "$gr_floor" ] && continue
                [ -z "$iea_first" ] && iea_first="$r_z"
                [ -n "$fw_ok_z" ] && [ "$r_z" \< "$fw_ok_z" ] && iea_resend="$r_z"
                ackd=""
                [ -n "$a_z" ] && ackd=" Acknowledged $(secs_between "$r_z" "$a_z")s later."
                # The command does not name its package, so list the MDM-managed
                # installs that began after it rather than guess which was its
                # own.
                after="$(printf '%s' "$mdm_installs" | awk -F'|' -v t="$r_z" "$AWK_SECS"'
                $1 > t { printf "%s +%ds, ", $3, secs($1) - secs(t); if (++n >= 3) exit }')"
                after="${after%, }"
                [ -n "$after" ] && after=" MDM-managed installs that began afterwards: ${after}."
                gr_row "$r_z" "  MDM: InstallEnterpriseApplication received" "" \
                    "Command ${r_uuid:0:8} arrived from Jamf Pro.${ackd}${after}"
            done <<EOF
$(printf '%s\n' "$MDM_EVENTS" | awk -F'|' '
            $1 == "req" && $3 == "InstallEnterpriseApplication" { rq[$4] = $2; order[++n] = $4 }
            $1 == "ack" && $3 == "InstallEnterpriseApplication" { ak[$4] = $2 }
            END { for (i = 1; i <= n; i++) printf "%s|%s|%s\n", rq[order[i]], order[i], ak[order[i]] }')
EOF

            # Jamf Pro's resend timer: original quickadd command to the command
            # that preceded the successful download.
            if [ "$FW_FAILED" -gt 0 ] && [ -n "$iea_first" ] && [ -n "$iea_resend" ] && [ "$iea_resend" != "$iea_first" ]; then
                QUICKADD_RESEND=$(secs_between "$iea_first" "$iea_resend")
                why="Jamf Pro issued InstallEnterpriseApplication again $(fmt_secs "$QUICKADD_RESEND") after the original command (${iea_first:11:9} to ${iea_resend:11:9}). "
                why="${why}The same value across runs is the server's retry timer; nothing on the Mac sets it."
                add_check GR "INFO" "quickadd resend timer" "$why"
            fi

            # Longest stretch without a completed HTTP exchange.
            sil="$(printf '%s\n' "$mdm_in_gr" | awk -F'|' '$1 == "http" { print $2 }' | sort -u | awk "$AWK_SECS"'
            { s = secs($0); if (prev != "" && s - prev > maxd) { maxd = s - prev; at = prevstamp; to = $0 } prev = s; prevstamp = $0 }
            END { printf "%d|%s|%s", maxd + 0, at, to }')"
            IFS='|' read -r HTTP_SILENCE HTTP_SILENCE_AT http_resume <<EOF
$sil
EOF
            if [ "$HTTP_SILENCE" -ge "$HTTP_SILENCE_ALERT" ]; then
                in_gap="$(printf '%s\n' "$mdm_in_gr" | awk -F'|' -v a="$HTTP_SILENCE_AT" -v b="$http_resume" \
                    '$2 > a && $2 < b { if ($1 == "push") p++; if ($1 == "sched") s++ } END { printf "%d|%d", p + 0, s + 0 }')"
                gr_row "$HTTP_SILENCE_AT" "  MDM: no HTTP exchange with Jamf Pro for $(fmt_secs "$HTTP_SILENCE")" "$HTTP_SILENCE" \
                    "Last completed exchange ${HTTP_SILENCE_AT:11:9}, next ${http_resume:11:9}. In between: ${in_gap%%|*} push(es) received over APNs and ${in_gap#*|} scheduled poll(s) that left no HTTP trace. APNs reached the Mac; its own outbound HTTPS did not complete. Detail in mdmclient.log, necp.log and downloads.log."
                why="No completed HTTP exchange with Jamf Pro for $(fmt_secs "$HTTP_SILENCE") after ${HTTP_SILENCE_AT:11:9}, while ${in_gap%%|*} push(es) still arrived. "
                why="${why}$push_n push(es), $req_n server request(s) overall (${req_types:-none}). Look at what changed on the Mac at ${HTTP_SILENCE_AT:11:9}: profiles with network payloads, extensions, interface."
                add_check GR "WARN" "Outbound HTTPS during Getting Ready" "$why"
            else
                why="Longest gap between completed HTTP exchanges with Jamf Pro: $(fmt_secs "$HTTP_SILENCE"). "
                why="${why}$push_n push(es), $req_n server request(s) (${req_types:-none})."
                add_check GR "PASS" "Outbound HTTPS during Getting Ready" "$why"
            fi
        elif [ "$MDM_LOG_SLICE" = "true" ]; then
            add_check GR "INFO" "Outbound HTTPS during Getting Ready" \
                "No mdmclient.log slice (needs root), so command arrival times are not available."
        fi

        # 15.9.1c2 Low data branch count. Recorded in the CSV, deliberately not a check.
        # 'Implicitly denied for low data' is appstored's internal branch label, not an
        # outcome. The following line reads 'exceeds limit, but not prompting for
        # unconstrained network' and the install imports a millisecond later, so the
        # string alone says nothing about whether anything was deferred. 8.6.0 raised a
        # WARN on it and was wrong on every run. Do not reinstate without corroboration,
        # meaning an actual deferral in the log or Low Data Mode on the interface.
        if [ -r "$DOWNLOADS_LOG" ]; then
            LOW_DATA_HITS="$(count_in -F 'Implicitly denied for low data' "$DOWNLOADS_LOG")"
        fi

        # 15.9.1d Item 7: the environment on record.
        add_check GR "INFO" "Network at collection time" \
            "${WIFI_SUMMARY:-Wi-Fi detail unavailable}. Resolver and proxy in network-at-collection.txt."

        # Network readiness and policy.
        NECP_DENIALS="$(count_in -F 'denied by NECP policy' "$SM_LOG")"
        necp_line="$(grep -m1 -F 'denied by NECP policy' "$SM_LOG")"
        iface_note="Interface ${NET_IFACE:-not logged}."
        if [ "$FW_FAILED" -gt 0 ] && [ -n "${launch_z:-}" ] && [ -n "$fw_first_end_z" ] && [ "$launch_z" \< "$fw_first_end_z" ]; then
            why="$iface_note Setup Manager completed an HTTPS exchange with Jamf Pro at ${launch_z:11:9} while download attempt 1 was hanging, $(secs_between "$fw_first_start_z" "$launch_z")s after it began. "
            why="${why}No exchange completed after that until the download succeeded, so whether the Mac stayed online in between is not established by this log. "
            why="${why}First satisfied-path event from the path monitor: ${net_ok_z:-none logged}. link.log, necp.log and mdmclient.log are the record."
            add_check GR "WARN" "Network readiness" "$why"
        elif [ "$FW_FAILED" -gt 0 ] && [ -n "$fw_first_start_z" ] && [ -n "$net_ok_z" ] && [ "$net_ok_z" \> "$fw_first_start_z" ]; then
            race=$(secs_between "$fw_first_start_z" "$net_ok_z")
            add_check GR "WARN" "Network readiness" \
                "$iface_note The first download began ${race}s before Setup Manager saw a satisfied network path (${net_ok_z:11:9}) and no other HTTPS exchange is on record before it, so the download may have raced the network coming up."
        elif [ "$NETWORK_CHANGES" -gt 0 ]; then
            add_check GR "WARN" "Network readiness" \
                "$iface_note $NETWORK_CHANGES network drop(s) during the run. The profile audit in Enrollment Details.txt section 2 lists profiles installed just before them."
        else
            add_check GR "PASS" "Network readiness" \
                "$iface_note Network was satisfied before the first download and never dropped."
        fi
        if [ "$NECP_DENIALS" -gt 0 ]; then
            gr_row "${necp_line:0:20}" "  Network path denied by NECP policy" "" \
                "Setup Manager's path monitor reported '$(printf '%s' "$necp_line" | grep -oE 'denied by NECP policy[^)]*')' on ${NET_IFACE:-?}. A network policy, usually a content filter or firewall extension, refused the path. Network extensions present now: ${NET_EXTENSIONS:-none listed}. Decision detail in necp.log."
            why="$NECP_DENIALS NECP denial(s) logged, first at ${necp_line:11:9}. Network extensions on the Mac: ${NET_EXTENSIONS:-none listed}. "
            why="${why}Open necp.log for the policy that refused the path."
            add_check GR "WARN" "Network policy" "$why"
            flag "network path denied by NECP policy x$NECP_DENIALS"
        fi

        # Profiles with network payloads that landed before the framework.
        lim_z="${fw_ok_z:-$GR_END}"
        if [ -n "$NET_PAYLOAD_PROFILES" ]; then
            net_profiles=""
            while IFS='=' read -r pname ptypes; do
                [ -n "$pname" ] || continue
                p_z="$(sm_ts "Detected Profile Installed: $pname (")"
                [ -n "$p_z" ] && [ "$p_z" \> "$lim_z" ] && continue
                net_profiles="${net_profiles}${pname} [${ptypes//+/, }]${p_z:+ at ${p_z:11:9}};"
            done <<EOF
$(printf '%s\n' "$NET_PAYLOAD_PROFILES" | tr ';' '\n')
EOF
            net_profiles="${net_profiles%;}"
            audit_src="from the payload audit"
        else
            net_profiles="$(awk -v lim="$lim_z" '
            /Detected Profile Installed/ && substr($0, 1, 20) <= lim {
                n = $0; sub(/.*Installed: /, "", n); sub(/ \(.*/, "", n); print n
            }' "$SM_LOG" 2>/dev/null \
                | grep -iE 'firewall|vpn|wi-?fi|network|proxy|dns|filter|protect|zscaler|netskope|crowdstrike|umbrella|sentinel|defender|cisco|palo' \
                | sort -u | tr '\n' ';' | sed 's/;$//')"
            audit_src="name match only; run as root for payload types"
        fi
        ext_note=""
        if [ -n "$fw_first_start_z" ] && printf '%s' "$net_profiles" | grep -qiE 'webcontent-filter|system-extension-policy|protect|filter'; then
            ext_pkg="$(grep -m1 -E 'Detected installation of [^ ]*([Pp]rotect|[Ff]ilter)[^ ]* ' "$SM_LOG")"
            if [ -n "$ext_pkg" ] && [ "${ext_pkg:0:20}" \> "$fw_first_start_z" ]; then
                ext_note=" The package providing the filter extension ($(printf '%s' "$ext_pkg" | grep -oE 'installation of [^ ]+' | cut -d' ' -f3)) was not installed until ${ext_pkg:11:9}, after the first download began at ${fw_first_start_z:11:9}: the policy was in place before its provider."
            fi
        fi
        if [ -n "$net_profiles" ] && { [ "$FW_FAILED" -gt 0 ] || [ "$NETWORK_CHANGES" -gt 0 ] || [ "$NECP_DENIALS" -gt 0 ]; }; then
            add_check GR "WARN" "Network-affecting profiles before the framework" \
                "Installed before the jamf binary arrived and a network problem followed ($audit_src): ${net_profiles//;/; }.${ext_note} Consider deferring them with a smart group."
        elif [ -n "$net_profiles" ]; then
            add_check GR "INFO" "Network-affecting profiles before the framework" \
                "Present, no network problem followed ($audit_src): ${net_profiles//;/; }.${ext_note}"
        else
            add_check GR "PASS" "Network-affecting profiles before the framework" "None ($audit_src)."
        fi

        # The enrollment itself.
        ENROLL_START_Z="$(sm_ts "starting 'Wait for Enrollment Complete'")"
        ENROLL_END_Z="$(sm_ts 'Detected enrollment complete')"
        FW_DONE_Z="$(sm_ts "completed 'Waiting for Jamf Binary" nonretry)"

        if [ -n "$ENROLL_START_Z" ] && [ -n "$ENROLL_END_Z" ]; then
            # Packages installed inside the enrollment window, with how long each
            # took.
            INSTALLS_DURING_ENROLL="$(awk -v s="$ENROLL_START_Z" -v e="$ENROLL_END_Z" "$AWK_SECS"'
            substr($0, 1, 20) >= s && substr($0, 1, 20) <= e && /Detected installation of/ && !/quickadd\.pkg/ {
                n = $0; sub(/.*Detected installation of /, "", n); sub(/ \(.*/, "", n)
                if (!(n in st)) { st[n] = secs(substr($0, 1, 20)); order[++k] = n }
            }
            substr($0, 1, 20) <= e && /Installation of .* completed/ {
                n = $0; sub(/.*Installation of /, "", n); sub(/ completed.*/, "", n)
                if (n in st) en[n] = secs(substr($0, 1, 20))
            }
            END { for (i = 1; i <= k; i++) printf "%s=%ds;", order[i], (order[i] in en ? en[order[i]] - st[order[i]] : 0) }' "$SM_LOG" 2>/dev/null)"
            INSTALLS_DURING_ENROLL="${INSTALLS_DURING_ENROLL%;}"

            DURING_LIST="${INSTALLS_DURING_ENROLL//;/, }"
            n_during="$(printf '%s' "$INSTALLS_DURING_ENROLL" | tr ';' '\n' | grep -c .)"

            enroll_lines="$(jamf_log_between "${FW_DONE_Z:-$ENROLL_START_Z}" "$ENROLL_END_Z")"
            cert_ts="$(printf '%s\n' "$enroll_lines" | jamf_stamp 'device certificate was created')"
            fwup_ts="$(printf '%s\n' "$enroll_lines" | jamf_stamp 'Upgrading jamfHelper')"
            restart_ts="$(printf '%s\n' "$enroll_lines" | jamf_stamp 'Policy execution will now restart')"
            xpc_errs="$(count_lines "$enroll_lines" 'daemon.binary was invalidated')"
            enforce_n="$(count_lines "$enroll_lines" 'Enforcing management framework')"
            pids_n="$(printf '%s\n' "$enroll_lines" | grep -oE 'jamf\[[0-9]+\]' | sort -u | grep -c .)"
            enroll_triggers="$(printf '%s\n' "$enroll_lines" | grep -oE 'triggered by "[^"]*"' | sed 's/triggered by //; s/"//g' \
                | sort | uniq -c | awk '{ printf "%s x%s;", $2, $1 }')"
            enroll_triggers="${enroll_triggers%;}"

            why="jamf enroll ran for $(fmt_secs "$ENROLL_WAIT")."
            [ "$n_during" -gt 0 ] && why="$why $n_during package(s) installed while it ran: $DURING_LIST."
            [ -n "$enroll_triggers" ] && why="$why Policy trigger(s) fired during enrollment: ${enroll_triggers//;/, }."
            [ "$enforce_n" -gt 1 ] && why="$why $enforce_n concurrent framework enforcements across $pids_n jamf processes."
            [ "$xpc_errs" -gt 0 ] && why="$why $xpc_errs XPC 'daemon.binary was invalidated' errors (normal while the daemon is being replaced)."
            # Enrollment gating.
            ENROLL_BLOCKED=0
            enroll_pid="$(printf '%s\n' "$enroll_lines" | grep -F 'Enrolling computer' | head -n 1 | grep -oE 'jamf\[[0-9]+\]' | tr -dc '0-9')"
            gate_ts="$(printf '%s\n' "$enroll_lines" | jamf_stamp 'enforced as soon as all policies are done')"
            resume_ts=""
            [ -n "$enroll_pid" ] && resume_ts="$(printf '%s\n' "$enroll_lines" | grep -F "jamf[$enroll_pid]" \
                | jamf_stamp 'Enforcing management framework' last)"
            if [ -n "$gate_ts" ] && [ -n "$resume_ts" ]; then
                g_z="$(jamf_ts_to_z "$gate_ts")"
                r_z="$(jamf_ts_to_z "$resume_ts")"
                ge="$(iso_to_epoch "$g_z")"
                re="$(iso_to_epoch "$r_z")"
                [ -n "$ge" ] && [ -n "$re" ] && [ "$re" -gt "$ge" ] && ENROLL_BLOCKED=$((re - ge))
            fi
            sig_errs="$(count_lines "${jamf_window:-}" 'Device Signature Error')"
            if [ "$ENROLL_BLOCKED" -gt 0 ]; then
                others="$(printf '%s\n' "$enroll_lines" | awk -v g="$gate_ts" -v r="$resume_ts" -v p="jamf[$enroll_pid]" "$AWK_JKEY"'
                function skey(s,   x, c) { split(s, x, " "); split(x[3], c, ":"); return key(idx[x[1]], x[2], c[1], c[2], c[3]) }
                ($2 in idx) && lkey() >= skey(g) && lkey() <= skey(r) && index($0, p) == 0 && /triggered by "/ {
                    trig = $0; sub(/.*triggered by "/, "", trig); sub(/".*/, "", trig)
                    pid = $0; sub(/.*jamf\[/, "", pid); sub(/\].*/, "", pid)
                    printf "%s (pid %s), ", trig, pid
                }')"
                others="${others%, }"
                gr_row "$g_z" "  enrollment paused, waiting for other jamf processes" "$ENROLL_BLOCKED" \
                    "jamf enroll logged 'will be enforced as soon as all policies are done executing' and resumed only when the other jamf processes had exited. Running in between: ${others:-no trigger lines, see jamf.log}."
                why="$why Enrollment was paused for $(fmt_secs "$ENROLL_BLOCKED") waiting for other jamf processes to finish."
            fi
            [ "$sig_errs" -gt 0 ] && why="$why $sig_errs 'Device Signature Error' message(s) in jamf.log: jamf processes tried to run before the device certificate existed."
            gr_row "$ENROLL_START_Z" "jamf enroll (Wait for Enrollment Complete)" "$ENROLL_WAIT" "$why"
            if [ "$ENROLL_BLOCKED" -ge "$ENROLL_BLOCKED_ALERT" ]; then
                pct=""
                [ -n "$ENROLL_WAIT" ] && [ "$ENROLL_WAIT" -gt 0 ] && pct=" ($((ENROLL_BLOCKED * 100 / ENROLL_WAIT))% of the enrollment wait)"
                why="$(fmt_secs "$ENROLL_BLOCKED")${pct}. jamf enroll will not finish while another jamf process is executing a policy. "
                why="${why}Running in between: ${others:-see jamf.log}. Stop installers from calling 'jamf policy -event' during enrollment, or scope those policies away from enrolling Macs."
                add_check GR "FAIL" "Enrollment blocked by running policies" "$why" \
                    "Stop installers from calling jamf policy -event during enrollment, or scope those policies away from enrolling Macs."
            else
                add_check GR "PASS" "Enrollment blocked by running policies" "$(fmt_secs "$ENROLL_BLOCKED")."
            fi

            # Enrollment return code.
            ENROLL_RC="$(printf '%s\n' "$enroll_lines" | grep -oE 'Enroll return code: -?[0-9]+' | tail -n 1 | awk '{ print $NF }')"
            if [ -z "$ENROLL_RC" ]; then
                ENROLL_RC="$(grep -oE 'Enroll return code: -?[0-9]+' "$JAMF_LOG" 2>/dev/null | tail -n 1 | awk '{ print $NF }')"
            fi
            if [ "$ENROLL_RC" = "0" ]; then
                add_check GR "PASS" "Enrollment return code" "jamf enroll returned 0 and logged 'Enrollment Complete'."
            elif [ -n "$ENROLL_RC" ]; then
                why="jamf enroll returned $ENROLL_RC. Anything but 0 means the framework is not fully enrolled, whatever Setup Manager detected afterwards. "
                why="${why}Read jamf.log around 'Enroll return code'."
                add_check GR "FAIL" "Enrollment return code" "$why" \
                    "Read jamf.log around Enroll return code and re-enroll if the framework is incomplete."
                logE "jamf enroll returned $ENROLL_RC (expected 0)."
                flag "Enrollment return code $ENROLL_RC from jamf enroll"
            else
                add_check GR "WARN" "Enrollment return code" \
                    "No 'Enroll return code' line in jamf.log, so enrollment completion cannot be confirmed from the binary's side."
            fi

            # Device Signature Error.
            if [ "$sig_errs" -gt 0 ]; then
                sig_at="$(printf '%s\n' "${jamf_window:-}" | grep -B3 -F 'Device Signature Error' | grep -oE 'jamf\[[0-9]+\]' | sort -u | tr '\n' ' ')"
                why="$sig_errs occurrence(s) in jamf.log from jamf process(es) ${sig_at:-unknown}. Each is a jamf call made before the device certificate existed, so it failed. "
                why="${why}Find which installer or trigger started those processes and keep it out of the enrollment window."
                add_check GR "WARN" "Device Signature Error" "$why" \
                    "Find which installer or trigger started the named jamf processes and keep it out of the enrollment window."
                logE "Device Signature Error seen $sig_errs time(s) in jamf.log. See the Getting Ready checklist."
                flag "Device Signature Error x$sig_errs"
            else
                add_check GR "PASS" "Device Signature Error not detected" "None in jamf.log."
            fi
            cert_z="$(jamf_ts_to_z "$cert_ts")"
            fwup_z="$(jamf_ts_to_z "$fwup_ts")"
            restart_z="$(jamf_ts_to_z "$restart_ts")"
            [ -n "$cert_z" ] && gr_row "$cert_z" "  device certificate created" "" "jamf.log"
            [ -n "$fwup_z" ] && gr_row "$fwup_z" "  management framework upgraded" "" "jamf.log; waits for installd"
            [ -n "$restart_z" ] && gr_row "$restart_z" "  policy execution restarted on new binary" "" "jamf.log"

            if [ "$n_during" -gt 0 ]; then
                why="Installed: $DURING_LIST. Jamf Pro scoping is on or off for the whole feature, so turn it off if these should wait. "
                why="${why}The Getting Ready check above shows whether they cost time."
                add_check GR "PASS" "Apps installing during enrollment" "$why"
            else
                add_check GR "PASS" "Apps installing during enrollment" "None."
            fi
        else
            add_check GR "INFO" "Enrollment" "'Wait for Enrollment Complete' markers not found; enrollment detail skipped."
        fi

        # Policies on the enrollmentComplete trigger.
        EC_POLICIES="$(printf '%s\n' "${jamf_window:-}" | awk '
        /triggered by "enrollmentComplete"/ { p = $0; sub(/.*jamf\[/, "", p); sub(/\].*/, "", p); pids[p] = 1; next }
        /Executing Policy/ { p = $0; sub(/.*jamf\[/, "", p); sub(/\].*/, "", p)
                             if (p in pids) { n = $0; sub(/.*Executing Policy /, "", n); print n } }' \
            | sort -u | tr '\n' ';' | sed 's/;$//')"
        if [ -n "$EC_POLICIES" ]; then
            add_check GR "FAIL" "Policies on enrollmentComplete" \
                "${EC_POLICIES//;/, }. These run in parallel with Setup Manager's own recon. The FAQ: move them to another trigger." \
                "Move the named policies off the enrollmentComplete trigger."
        else
            add_check GR "PASS" "Policies on enrollmentComplete" "None executed."
        fi

        # Any custom trigger that fired inside Getting Ready.
        GR_TRIGGERS="$(jamf_log_between "$GR_START" "$GR_END" | grep -oE 'triggered by "[^"]*"' | grep -v '"enrollmentComplete"' \
            | sed 's/triggered by //; s/"//g' | sort | uniq -c | awk '{ printf "%s x%s;", $2, $1 }')"
        GR_TRIGGERS="${GR_TRIGGERS%;}"
        if [ -n "$GR_TRIGGERS" ]; then
            why="${GR_TRIGGERS//;/, }. Usually an installer's postinstall calling 'jamf policy -event'. "
            why="${why}Scope those policies away from enrolling Macs."
            add_check GR "WARN" "Triggers fired during Getting Ready" "$why" \
                "Scope the policies behind the named triggers away from enrolling Macs."
        else
            add_check GR "PASS" "Triggers fired during Getting Ready" "None."
        fi

        # Recon, and what ran alongside it.
        RECON_START_Z="$(sm_ts "starting 'Updating Jamf Inventory")"
        RECON_END_Z="$(sm_ts "completed 'Updating Jamf Inventory")"
        if [ -n "$RECON_START_Z" ] && [ -n "$RECON_END_Z" ]; then
            recon_secs=$(secs_between "$RECON_START_Z" "$RECON_END_Z")
            RECON_PARALLEL="$(jamf_log_between "${ENROLL_END_Z:-$RECON_START_Z}" "$RECON_END_Z" | grep -oE 'Executing Policy .*' \
                | sed 's/Executing Policy //' | sort -u | tr '\n' ';' | sed 's/;$//')"
            ea_each=""
            [ "$EA_RUNS" -gt 0 ] 2>/dev/null && [ "$RECON_COUNT" -gt 0 ] && ea_each="$((EA_RUNS / RECON_COUNT)) extension attributes"
            why="Full inventory. ${ea_each:-Extension attribute count not logged}."
            [ -n "$RECON_PARALLEL" ] && why="$why Ran in parallel with policy: ${RECON_PARALLEL//;/, }."
            gr_row "$RECON_START_Z" "Recon (Updating Jamf Inventory)" "$recon_secs" "$why"
            if [ -n "$RECON_PARALLEL" ]; then
                why="$(fmt_secs "$recon_secs") with ${ea_each:-? EAs}, and policies ran alongside it (${RECON_PARALLEL//;/, }). "
                why="${why}Review inventory settings (home folder sizes, fonts, software updates) and EA runtimes."
                add_check GR "WARN" "Recon" "$why"
            elif [ "$recon_secs" -ge "$RECON_SLOW_ALERT" ]; then
                add_check GR "WARN" "Recon" \
                    "$(fmt_secs "$recon_secs") with ${ea_each:-? EAs}. Review inventory collection settings (home folder sizes, fonts, software updates) and EA runtimes per the FAQ."
            else
                add_check GR "PASS" "Recon" "$(fmt_secs "$recon_secs")."
            fi
        fi

        gr_row "$GR_END" "Setup Manager actions begin" "" "Getting Ready is over."

        # The headline verdict, against the FAQ's 1 to 3 minute guideline.
        if [ "$GR_SECS" -gt "$GETTING_READY_TARGET" ]; then
            why="$(fmt_secs "$GR_SECS"). The FAQ expects 1 to 3 minutes on a decent network; anything well beyond that means the workflow can be improved. "
            why="${why}The timeline above shows where the time went."
            add_check GR "FAIL" "Getting Ready duration" "$why" "Work the items above in order; the duration is their sum."
        else
            add_check GR "PASS" "Getting Ready duration" "$(fmt_secs "$GR_SECS"), inside the FAQ's 1 to 3 minute guideline."
        fi

        # 15.4 getting_ready_report: Timeline and checklist renderer for Enrollment
        #     Details.txt.
        getting_ready_report() {
            local w what secs why st item ev
            printf 'Getting Ready took %s, from %s to %s.\n' "$(fmt_secs "$GR_SECS")" "$GR_START" "$GR_END"
            printf 'Timeline (what happened, when, for how long, and why):\n\n'
            while IFS='|' read -r w what secs why; do
                [ -n "$what" ] || continue
                printf '  %-9s  %-46s %8s\n' "${w:11:9}" "$what" "$([ -n "$secs" ] && fmt_secs "$secs")"
                [ -n "$why" ] && printf '%s\n' "$why" | fold -s -w 66 | sed 's/^/             /'
            done <<EOF
$(printf '%s' "$GR_ROWS" | sort -s -t'|' -k1,1)
EOF
            printf '\nFAQ checklist (Setup Manager FAQ, "Getting Ready is taking very long"):\n\n'
            while IFS='|' read -r phase st item ev rem chk; do
                [ "$phase" = GR ] && [ -n "$item" ] || continue
                printf '  [%-4s] %s\n' "$st" "$item"
                [ -n "$ev" ] && printf '%s\n' "$ev" | fold -s -w 70 | sed 's/^/         /'
                [ -n "$rem" ] && printf '%s\n' "Fix: $rem" | fold -s -w 70 | sed 's/^/         /'
            done <<EOF
$CHECKS
EOF
        }
        logI "Getting Ready diagnosis ready; printed once in the SUMMARY section below."
    fi
}

# ============================================================================
# 16. USER DATA DETAIL
# ============================================================================
# 16.1 ud_entered_values: record the values the tech entered. Shown in the summary only.
ud_entered_values() {
    UD_ASSETTAG="$(sed -n 's/^assetTag:[[:space:]]*//p' "$SM_USERDATA" 2>/dev/null | head -n 1)"
    UD_COMPUTERNAME="$(sed -n 's/^computerName:[[:space:]]*//p' "$SM_USERDATA" 2>/dev/null | head -n 1)"
    logI "Asset tag entered:     ${UD_ASSETTAG:-none}"
    logI "Computer name entered: ${UD_COMPUTERNAME:-none}"
}

# 16.2 ud_name_applied: Did the name actually apply?
ud_name_applied() {
    local actual_name
    if [ -n "$UD_COMPUTERNAME" ]; then
        actual_name="$(/usr/sbin/scutil --get ComputerName 2>/dev/null)"
        if [ -z "$actual_name" ]; then
            NAME_APPLIED="unknown"
            logI "Computer name applied: could not read ComputerName"
        elif [ "$actual_name" = "$UD_COMPUTERNAME" ]; then
            NAME_APPLIED="yes"
            logI "Computer name applied: $actual_name (matches)"
        else
            NAME_APPLIED="no"
            logE "Computer name MISMATCH."
            logE "  Entered: $UD_COMPUTERNAME"
            logE "  Applied: $actual_name"
            logE "  The Set Computer Name action ran but the name did not stick."
        fi
    fi
}

# 16.3 ud_throughput: Throughput.
ud_throughput() {
    local dl_raw ul_raw
    dl_raw="$(sed -n 's/.*downloadThroughput:[[:space:]]*\([0-9,]*\).*/\1/p' "$SM_USERDATA" 2>/dev/null | head -n 1 | tr -d ',')"
    ul_raw="$(sed -n 's/.*uploadThroughput:[[:space:]]*\([0-9,]*\).*/\1/p' "$SM_USERDATA" 2>/dev/null | head -n 1 | tr -d ',')"

    if [ -n "$dl_raw" ] && [ "$dl_raw" -gt 0 ] 2>/dev/null; then
        DL_MBPS="$(awk -v b="$dl_raw" 'BEGIN { printf "%.0f", b / 1000000 }')"
        logI "Download throughput:   ${DL_MBPS} Mbit/s (as reported)"
    fi
    if [ -n "$ul_raw" ] && [ "$ul_raw" -gt 0 ] 2>/dev/null; then
        UL_MBPS="$(awk -v b="$ul_raw" 'BEGIN { printf "%.0f", b / 1000000 }')"
        logI "Upload throughput:     ${UL_MBPS} Mbit/s (as reported)"
    fi
}

# 16.4 ud_duration: Reported duration.
ud_duration() {
    UD_DURATION="$(sed -n 's/^duration:[[:space:]]*//p' "$SM_USERDATA" 2>/dev/null | head -n 1 | tr -d '[:space:]')"
    if [ -n "$UD_DURATION" ] && [ "$UD_DURATION" -ge 0 ] 2>/dev/null; then
        logI "Reported duration:     $(fmt_secs "$UD_DURATION") (start to submit)"
        if [ -n "$TOTAL_SECS" ] && [ "$TOTAL_SECS" -gt 0 ]; then
            logI "  Log total is $(fmt_secs "$TOTAL_SECS"); the difference is the work"
            logI "  that happens after user data is submitted."
        fi
    fi
}

# 16.5 ud_action_status: Per-action status, parsed properly rather than counted by keyword.
ud_action_status() {
    local actions_failed_parsed
    ACTIONS_FINISHED="$(count_in 'action [0-9]*: finished' "$SM_USERDATA")"
    ACTIONS_FAILED_NAMES="$(sed -n 's/.*action [0-9]*:[[:space:]]*failed[[:space:]]*-[[:space:]]*//p' "$SM_USERDATA" 2>/dev/null \
        | tr '\n' ';' | sed 's/;$//')"
    actions_failed_parsed="$(count_in 'action [0-9]*:[[:space:]]*failed' "$SM_USERDATA")"
    if [ "$ACTIONS_FINISHED" -gt 0 ] || [ "$actions_failed_parsed" -gt 0 ]; then
        ACTIONS_FAILED="$actions_failed_parsed"
    fi
}

# 16.6 ud_installomator_results: Installomator results per label, from its own log.
ud_installomator_results() {
    local il_lines il_from il_to
    if [ -r "$INSTALLOMATOR_LOG" ]; then
        il_lines="$(cat "$INSTALLOMATOR_LOG" 2>/dev/null)"
        # Its timestamps are local time, the same clock as jamf.log.
        if [ -n "$JAMF_OFF" ] && [ -n "$s_epoch" ] && [ -n "$e_epoch" ]; then
            il_from="$(date -u -r $((s_epoch + JAMF_OFF - 60)) '+%Y-%m-%d %H:%M:%S')"
            il_to="$(date -u -r $((e_epoch + JAMF_OFF + 60)) '+%Y-%m-%d %H:%M:%S')"
            il_lines="$(printf '%s\n' "$il_lines" | awk -v a="$il_from" -v b="$il_to" 'substr($0, 1, 19) >= a && substr($0, 1, 19) <= b')"
        fi
        INSTALLOMATOR_RESULTS="$(printf '%s\n' "$il_lines" | grep -oE 'REQ   : [^ ]+ : #+ End Installomator, exit code [0-9]+' | awk '{ printf "%s=%s; ", $3, $NF }')"
        INSTALLOMATOR_RESULTS="${INSTALLOMATOR_RESULTS%; }"
        [ -n "$INSTALLOMATOR_RESULTS" ] && logI "Installomator results: $INSTALLOMATOR_RESULTS"
        if printf '%s' "$INSTALLOMATOR_RESULTS" | grep -qE '=4(;|$)'; then
            logE "An Installomator label exited 4: Gatekeeper rejected the download."
            logE "  Check the Gatekeeper setting (App Store only) rather than the label."
            flag "Installomator exit 4: Gatekeeper rejected a download"
        fi
    fi
}

# 16.7 ud_action_failures: Action failures.
ud_action_failures() {
    local fname detail
    logI "Actions finished:      $ACTIONS_FINISHED"
    FAILED_ACTION_DETAIL=""
    if [ -n "$ACTIONS_FAILED_NAMES" ]; then
        logE "Actions FAILED:        $ACTIONS_FAILED_NAMES"
        logE "  The main log may still show these as completed. This file is the"
        logE "  authoritative record of what actually worked."
        # Why.
        while IFS= read -r fname; do
            [ -n "$fname" ] || continue
            detail="$(awk -v n="starting '${fname}'" -v q="'" '
                index($0, n) { on = 1; next }
                on && index($0, "starting " q) { exit }
                on && /ERROR|FAIL/ && index($0, "completed " q) == 0 && $0 !~ /<Debug>|<Info>|<Notice>|installer\[/ {
                    sub(/^\[[^]]*\] /, ""); print "    " substr($0, 1, 110); if (++c >= 4) exit
                }' "$SM_LOG" 2>/dev/null)"
            if [ -n "$detail" ]; then
                logE "  Why '$fname' failed, from the Setup Manager log:"
                printf '%s\n' "$detail" >&2
                FAILED_ACTION_DETAIL="${FAILED_ACTION_DETAIL}${fname}: $(printf '%s\n' "$detail" | head -n 1 | sed 's/^ *//');"
            fi
        done <<EOF
$(printf '%s\n' "$ACTIONS_FAILED_NAMES" | tr ';' '\n')
EOF
        FAILED_ACTION_DETAIL="${FAILED_ACTION_DETAIL%;}"
    else
        logI "Actions failed:        none"
    fi
}

# 16.8 section_16: run section 16 (user data detail).
section_16() {
    hdr "USER DATA DETAIL"
    if [ ! -r "$SM_USERDATA" ]; then
        logI "User data file not readable, skipping"
        return 0
    fi
    ud_entered_values
    ud_name_applied
    ud_throughput
    ud_duration
    ud_action_status
    ud_installomator_results
    ud_action_failures
}

# ============================================================================
# 17. AUTO-LABEL THIS RUN
# ============================================================================
# 17.1 section_17: run section 17 (auto-label this run).
# Sets: RUN_LABEL, CRASH_REPORTS, CRASH_FILES
section_17() {

    seq_num=1
    if [ -f "$CSV_PATH" ]; then
        existing="$(($(wc -l <"$CSV_PATH") - 1))"
        [ "$existing" -ge 0 ] && seq_num=$((existing + 1))
    fi

    RUN_LABEL="$(printf '%02d' "$seq_num")"

    # Mark a mismatched run in its own label so it cannot be mistaken for
    #      comparable data later, in the ledger or in the bundle filename.
    [ "$RUN_MISMATCH" = "yes" ] && RUN_LABEL="${RUN_LABEL}-MIXED"
    [ "$DEBUG_RUN" = "yes" ] && RUN_LABEL="${RUN_LABEL}-DEBUG"

    # Crash reports from enrollment processes during the run. Counted before
    #      the summary and CSV; copied into the bundle in section 19.
    CRASH_FILES=""
    if is_root && [ -n "$s_epoch" ] && [ -n "$e_epoch" ] && [ -d /Library/Logs/DiagnosticReports ]; then
        while IFS= read -r cr; do
            [ -n "$cr" ] || continue
            m="$(stat -f %m "$cr" 2>/dev/null || echo 0)"
            [ "$m" -ge $((s_epoch - 60)) ] && [ "$m" -le $((e_epoch + 600)) ] || continue
            CRASH_FILES="${CRASH_FILES}${cr}"$'\n'
            CRASH_REPORTS=$((CRASH_REPORTS + 1))
        done <<EOF
$(find /Library/Logs/DiagnosticReports -maxdepth 1 -type f \
            \( -iname 'jamf*' -o -iname 'Setup Manager*' -o -iname 'Installomator*' \
            -o -iname 'mdmclient*' -o -iname 'appstored*' -o -iname 'installd*' \) 2>/dev/null)
EOF
        if [ "$CRASH_REPORTS" -gt 0 ]; then
            logE "$CRASH_REPORTS crash report(s) from enrollment processes in the run window."
            flag "$CRASH_REPORTS crash report(s) during the run"
        fi
    fi
}

# ============================================================================
# 18. SUMMARY
# ============================================================================
# 18.1 section_18: run section 18 (summary).
section_18() {
    # 18.2 write_verdict:
    # Writes Enrollment Details.txt.
    # Verdict paragraph and problem lines for section 0 of Enrollment Details.txt.
    write_verdict() {
        local st item ev rem chk first
        if [ "$HAVE_SM_LOG" = "yes" ] && [ -n "$TOTAL_SECS" ]; then
            label_line "Enrollment:" "$(fmt_secs "$TOTAL_SECS") total."
            [ -n "$GR_SECS" ] && label_line "Getting Ready:" "$(fmt_secs "$GR_SECS") against a $(fmt_secs "$GETTING_READY_TARGET") target."
            if [ -n "$timings_sorted" ]; then
                printf '  Slowest steps:\n'
                printf '%s\n' "$timings_sorted" | head -n 3 | awk -F'|' -v t="${TOTAL_SECS:-0}" '{
                s = int($1 + 0.5)
                pct = (t > 0) ? sprintf(" (%d%%)", (s / t) * 100 + 0.5) : ""
                printf "    %s %dm %02ds%s\n", $2, s / 60, s % 60, pct
            }'
            fi
            [ -n "$MDM_WAIT" ] && label_line "Server wait:" "$(fmt_secs "$MDM_WAIT") of the total was waiting on the Jamf server (idle framework wait plus enrollment-complete wait)."
        elif [ "$HAVE_SM_LOG" = "yes" ]; then
            label_line "Note:" "The Setup Manager log holds no complete run, so there are no enrollment timings."
        else
            label_line "Note:" "No Setup Manager log on this Mac, so this is a posture report only."
        fi
        printf '\n'

        if [ "$N_FAIL" -gt 0 ] || [ "$N_WARN" -gt 0 ]; then
            printf '  Problems: %s failed, %s warning(s).\n\n' "$N_FAIL" "$N_WARN"
            while IFS='|' read -r st item ev rem chk; do
                [ -n "$item" ] || continue
                first="$(printf '%s' "$ev" | awk -F'\\. ' '{ print $1 (NF > 1 ? ". " $2 : "") }')"
                printf '%-4s  %s\n' "$st" "$item" | wrap 2 6
                [ -n "$first" ] && printf '%s\n' "${first%.}." | wrap 8 0
                [ -n "$rem" ] && printf 'Fix: %s\n' "$rem" | wrap 8 5
                printf '\n'
            done <<EOF
$(printf '%s\n' "$PROBS" | sort -s -t'|' -k1,1)
EOF
        elif [ -n "$GR_SECS" ]; then
            printf '  Problems: none. Getting Ready passed every FAQ check.\n\n'
        fi

        printf '  The Mac now:\n'
        label_line "FileVault:" "$FILEVAULT. Personal recovery key: $PRK_STATE."
        label_line "Bootstrap:" "Token escrowed: $BOOTSTRAP_TOKEN."
        label_line "Secure tokens:" "${TOKEN_DETAIL:-none}."
        label_line "Login window:" "$AUTHCHANGER_STATE."
        label_line "MDM profile:" "$MDM_PROFILE${MDM_HEALTH_NOTE:+ ($MDM_HEALTH_NOTE)}."
        label_line "Jamf Connect:" "$JC_VERSION."
        label_line "Setup Manager:" "$SM_VERSION."
        label_line "jamf binary:" "$JAMF_VERSION."
        [ -n "$RECON_LEFTOVERS" ] && label_line "Recon:" "Stuck extension attribute script(s) in the jamf tmp directory: $RECON_LEFTOVERS."
        [ -n "$ACTIONS_FAILED_NAMES" ] && label_line "Failed actions:" "${FAILED_ACTION_DETAIL:-${ACTIONS_FAILED_NAMES//;/, }}."
        [ "${CRASH_REPORTS:-0}" -gt 0 ] && label_line "Crash reports:" "$CRASH_REPORTS from enrollment processes during the run, in crash-reports/."
        [ -n "$NOTIFY_FLAGS" ] && printf '\nRed flags raised during this run:\n%s' "$NOTIFY_FLAGS" | wrap 2 0
    }

    # 18.3 report_header:
    # Enrollment Details.txt writer.
    # The report's own header: which run, which Mac, which script.
    report_header() {
        printf '===============================================================\n'
        printf ' SETUP MANAGER ENROLLMENT REPORT: DETAILS\n'
        printf '===============================================================\n'
        printf ' Run label      %s\n' "$RUN_LABEL"
        printf ' Collected      %s\n' "$(date '+%Y-%m-%d %H:%M:%S %Z')"
        printf ' Computer       %s\n' "$(/usr/sbin/scutil --get ComputerName 2>/dev/null || echo unknown)"
        printf ' macOS          %s (%s)\n' \
            "$(/usr/bin/sw_vers -productVersion 2>/dev/null)" \
            "$(/usr/bin/sw_vers -buildVersion 2>/dev/null)"
        printf ' Script         %s\n' "$SCRIPT_VERSION"
        printf '===============================================================\n'
        printf ' Start with Enrollment Summary.txt. This file has every\n'
        printf ' check and its full evidence. Section 2 is the Getting Ready\n'
        printf ' timeline with reasons.\n'
        printf ' Sections 1 and 3 are the numbers, 4 to 6 what else ran, 7 to 10\n'
        printf ' the state of the Mac now. Appendices are raw command output.\n'
        printf '===============================================================\n'
    }

    # 18.4 report_data_quality:
    # A run that must not be compared is labelled before anything else.
    report_data_quality() {
        if [ "$DEBUG_RUN" = "yes" ] || [ "$RUN_MISMATCH" = "yes" ]; then
            printf '\n  !! THIS RUN IS NOT COMPARABLE !!\n'
            [ "$DEBUG_RUN" = "yes" ] \
                && printf '  DEBUG mode was on. Timings are synthetic placeholders.\n'
            [ "$RUN_MISMATCH" = "yes" ] \
                && printf '  Log and user data describe different runs. Values are blended.\n'
        fi
    }

    # 18.5 report_headline:
    # Section 1: the numbers that fit on one screen.
    report_headline() {
        if [ "$HAVE_SM_LOG" = "no" ]; then
            printf '\n  NOTE: no Setup Manager log on this Mac, so enrollment timings and the\n'
            printf '  Getting Ready diagnosis are not available. Live posture below is current.\n'
        fi
        sect 1 "HEADLINE"
        kv 'Total duration' "$(fmt_secs "$TOTAL_SECS")"
        kv 'Framework wait' "$(fmt_secs "$FW_WAIT") $(pct_of_total "${FW_WAIT:-}")"
        kv 'Enrollment wait' "$(fmt_secs "$ENROLL_WAIT") $(pct_of_total "${ENROLL_WAIT:-}")"
        kv 'MDM-bound wait' "$(fmt_secs "$MDM_WAIT") $(pct_of_total "${MDM_WAIT:-}")"
        kv 'Recon total' "$(fmt_secs "$RECON_TOTAL") $(pct_of_total "${RECON_TOTAL:-}")"
        kv 'Recon steps' "$RECON_COUNT"
        kv 'Action failures' "$ACTIONS_FAILED"
        kv 'Longest silent gap' "$(fmt_secs "$LONGEST_GAP")${LONGEST_GAP_NOTE:+ ($LONGEST_GAP_NOTE)}"
    }

    # 18.6 report_getting_ready:
    # Section 2: the Getting Ready timeline and checklist.
    report_getting_ready() {
        sect 2 "GETTING READY DIAGNOSIS"
        if [ -n "$GR_SECS" ]; then
            getting_ready_report
        else
            printf '  Getting Ready markers not found in the Setup Manager log.\n'
        fi
        if [ "$FW_DEAD_GAP" -gt 0 ] 2>/dev/null; then
            printf '\n  Framework wait breakdown: first quickadd %s, idle %s, second quickadd %s (%s).\n' \
                "$(fmt_secs "$FW_FIRST_INSTALL")" "$(fmt_secs "$FW_DEAD_GAP")" \
                "$(fmt_secs "$FW_SECOND_INSTALL")" "$FW_GAP_VERDICT"
        fi
    }

    # 18.7 report_step_timings:
    # Section 3: every step, longest first.
    report_step_timings() {
        sect 3 "STEP TIMINGS (longest first)"
        printf '%s\n' "$timings_sorted" \
            | awk -F'|' -v t="${TOTAL_SECS:-0}" '{
              s = int($1 + 0.5)
              if (t > 0) { printf "  %3dm %02ds  %4d%%  %s\n", s / 60, s % 60, ($1 / t) * 100 + 0.5, $2 }
              else       { printf "  %3dm %02ds         %s\n", s / 60, s % 60, $2 }
          }'
    }

    # 18.8 report_contention:
    # Section 4: what else was running during enrollment.
    report_contention() {
        sect 4 "ENROLLMENT CONTENTION"
        kv 'Trigger checks' "$TRIGGERS_FIRED (${window_note:-n/a})"
        kv 'By trigger' "${TRIGGER_DETAIL:-none}"
        kv 'Policies executed' "$POLICIES_RUN"
        [ -n "$POLICY_DETAIL" ] && printf '%s\n' "$POLICY_DETAIL" | sed 's/^/      - /'
        kv 'EA executions' "$EA_RUNS"
        kv 'Installs pre-actions' "$INSTALLS_BEFORE_ACTIONS (other $INSTALLS_BEFORE_OTHER, quickadd.pkg excluded)"
        [ -n "$INSTALL_BEFORE_DETAIL" ] && printf '      %s\n' "$INSTALL_BEFORE_DETAIL"
        kv 'Network path events' "$NET_EVENTS (routine)"
        kv 'Network drops' "$NETWORK_CHANGES"
        kv 'Profiles installed' "$PROFILES_INSTALLED (removed $PROFILES_REMOVED)"
        kv 'quickadd installs' "$QUICKADD_COUNT"
    }

    # 18.9 report_user_data:
    # Section 5: what the tech entered and what the actions did.
    report_user_data() {
        sect 5 "USER DATA"
        kv 'Asset tag entered' "${UD_ASSETTAG:-none}"
        kv 'Name entered' "${UD_COMPUTERNAME:-none}"
        kv 'Name applied' "$NAME_APPLIED"
        kv 'Download' "${DL_MBPS:-n/a} Mbit/s (as reported)"
        kv 'Upload' "${UL_MBPS:-n/a} Mbit/s (as reported)"
        kv 'Reported duration' "$(fmt_secs "${UD_DURATION:-}") (start to submit)"
        kv 'Actions finished' "$ACTIONS_FINISHED"
        kv 'Actions failed' "${ACTIONS_FAILED_NAMES:-none}"
        [ -n "$INSTALLOMATOR_RESULTS" ] && kv 'Installomator' "$INSTALLOMATOR_RESULTS"
        [ -n "$FAILED_ACTION_DETAIL" ] && kv 'Why it failed' "$FAILED_ACTION_DETAIL"
    }

    # 18.10 report_versions:
    # Section 6: versions, so a bug can be tied to a build.
    report_versions() {
        sect 6 "SOFTWARE AND VERSIONS"
        kv 'Setup Manager' "$SM_VERSION"
        kv 'Installomator' "$INSTALLOMATOR_VERSION"
        kv 'jamf binary' "$JAMF_VERSION"
        kv 'Jamf Connect app' "$JC_VERSION"
        kv 'Jamf Connect Login' "$JC_LOGIN_VERSION"
    }

    # 18.11 report_filevault:
    # Section 7: FileVault, recovery keys, tokens, volume owners.
    report_filevault() {
        sect 7 "FILEVAULT AND TOKENS"
        kv 'FileVault' "$FILEVAULT"
        kv 'Bootstrap supported' "$BOOTSTRAP_SUPPORTED"
        kv 'Bootstrap escrowed' "$BOOTSTRAP_TOKEN"
        kv 'Personal recovery key' "$PRK_STATE"
        kv 'Institutional key' "$IRK_STATE"
        kv 'FV escrow payload' "$FV_PAYLOAD ($FV_PROFILE_COUNT installed)"
        kv 'FV-enabled users' "${FV_USERS:-none}"
        kv 'Secure tokens' "${TOKEN_DETAIL:-none}"
        kv 'Console user' "${CONSOLE_USER:-none} (token: $CONSOLE_TOKEN)"
        kv 'APFS volume owners' "$VOLUME_OWNERS"
        kv 'Volume owners' "${VOLUME_OWNER_NAMES:-unknown}"
        kv 'Unaccounted crypto' "$UNACCOUNTED_CRYPTO_USERS"
        kv 'Deferral scoped to' "$DEFER_USERS"
        kv 'FileVault prompt' "${FV_PROMPT:-unknown}"
        kv 'LAPS accounts' "${LAPS_ACCOUNTS:-not set (Jamf parameter 4)}"
        [ -n "$LAPS_WITH_TOKEN" ] && kv 'LAPS with a token' "$LAPS_WITH_TOKEN"
    }

    # 18.12 report_login_window:
    # Section 8: login window and the FileVault bypass verdict.
    report_login_window() {
        sect 8 "LOGIN WINDOW"
        kv 'JC login plugin' "$JC_LOGIN_PLUGIN"
        kv 'Login window' "$AUTHCHANGER_STATE"
        kv 'DenyLocal' "$DENY_LOCAL"
        kv 'FV bypass blocked' "$FV_BYPASS_BLOCKED"
    }

    # 18.13 report_flags:
    # Section 9: flags and data quality.
    report_flags() {
        sect 9 "FLAGS AND DATA QUALITY"
        kv 'Done flag' "$FLAG_DONE_STATE"
        kv 'Run mismatch' "$RUN_MISMATCH"
        kv 'Debug run' "$DEBUG_RUN"
        kv 'Configured' "${SM_CFG_SUMMARY:-no managed preferences}"
        kv 'Launch context' "${SM_RUNAT_LINE:-not logged}"
        kv 'Battery warnings' "$BATTERY_WARNINGS"
        kv 'Finished-hook errors' "$SM_FINISHED_ERRORS"
        kv 'Setup Manager FDA' "$SM_FDA"
        kv 'Log-window exports' "${SM_EXPORT_COUNT} (${SM_EXPORT_EARLIER} from an earlier run)"
        if [ -n "$SM_EXPORTS" ]; then
            while IFS='|' read -r e_path e_epoch e_kb e_when; do
                [ -n "$e_path" ] || continue
                printf '      %s  %s MB, %s\n' "$(basename "$e_path")" "$((e_kb / 1024))" "$e_when"
            done <<EOF
$SM_EXPORTS
EOF
        fi
    }

    # 18.14 report_mdm:
    # Section 10: MDM health.
    report_mdm() {
        sect 10 "MDM HEALTH"
        kv 'Jamf Pro host' "${MDM_HOST:-unknown}"
        kv 'MDM profile' "$MDM_PROFILE"
        kv 'APNs topic' "${APNS_TOPIC:-none found}"
        kv 'MDM identity errors' "$MDM_IDENTITY_ERRORS in the last 24h"
        kv 'Recon leftovers' "${RECON_LEFTOVERS:-none}"
        kv 'Crash reports' "${CRASH_REPORTS:-0} in the run window"
    }

    # 18.15 report_appendices:
    # Appendices: the raw output the verdicts rest on.
    report_appendices() {
        local ac_lines
        if [ -n "$FV_LIST_EXTENDED" ]; then
            sect "APPENDIX A" "fdesetup list -extended (raw)"
            printf '  ESCROW means scheduled, not confirmed delivered.\n'
            printf '%s\n' "$FV_LIST_EXTENDED" | sed 's/^/  /'
        fi
        if [ -n "$FV_EXTENDED" ]; then
            sect "APPENDIX B" "fdesetup status -extended (raw)"
            printf '%s\n' "$FV_EXTENDED" | sed 's/^/  /'
        fi
        if [ -n "$AUTHCHANGER_RAW" ]; then
            sect "APPENDIX C" "authchanger -print (mechanisms only)"
            printf '  Section 8 holds the verdict. These are the lines it rests on:\n'
            printf '  the Jamf Connect mechanisms, or their absence.\n'
            ac_lines="$(printf '%s\n' "$AUTHCHANGER_RAW" | grep -iE 'jamfconnect|loginwindow:|^system\.login' | head -n 12)"
            printf '%s\n' "${ac_lines:-  (no Jamf Connect mechanisms in the authorization database)}" | sed 's/^/  /'
        fi
    }

    # 18.16 report_footer:
    # Where to look next.
    report_footer() {
        printf '\n%s\n' "$RULE_LINE"
        printf ' Enrollment Summary.txt section 5 lists the folders and\n'
        printf ' what each one is for.\n'
        printf '===============================================================\n'
    }

    # 18.17 write_summary:
    # Enrollment Details.txt, in the order a reader works through it.
    write_summary() {
        report_header
        report_data_quality
        sect 0 "VERDICT"
        write_verdict
        report_headline
        report_getting_ready
        report_step_timings
        report_contention
        report_user_data
        report_versions
        report_filevault
        report_login_window
        report_flags
        report_mdm
        report_appendices
        report_footer
    }

    if [ -n "$ACTIONS_FAILED_NAMES" ]; then
        while IFS= read -r fname; do
            [ -n "$fname" ] || continue
            fdet="$(printf '%s\n' "$FAILED_ACTION_DETAIL" | tr ';' '\n' | awk -v n="$fname: " 'index($0, n) == 1 { print substr($0, length(n) + 1); exit }' \
                | sed -E 's/^[0-9-]+ [0-9:]+ : [A-Z]+ : [^:]+ : //')"
            ftype="$(printf '%s' "$ACTION_TYPES" | awk -F'|' -v n="$fname" '$1 == n { print $2; exit }')"
            fchk="logs/SetupManagerUserData.txt; logs/Setup Manager.log, search \"starting '$fname'\""
            case "$ftype" in
                policy) fchk="$fchk; logs/jamf.log (policy output)" ;;
                installomator) fchk="$fchk; logs/Installomator.log" ;;
                shell) ;;
                *) fchk="$fchk; logs/jamf.log for a policy, logs/Installomator.log for an Installomator label" ;;
            esac
            add_check OTHER "FAIL" "Action failed: $fname" \
                "Setup Manager.log shows it as completed, but the user data file says failed.${fdet:+ $fdet}" \
                "Read the action's lines in Setup Manager.log. For Installomator, check the label exists." "$fchk"
        done <<EOF
$(printf '%s\n' "$ACTIONS_FAILED_NAMES" | tr ';' '\n')
EOF
    fi
if [ "$HAVE_SM_LOG" = "yes" ] && [ -n "$TOTAL_SECS" ] && [ -z "$GR_SECS" ] && [ -z "${ENROLL_END_Z:-}" ]; then
    add_check OTHER "WARN" "Enrollment may not have finished" \
        "The run lasted ${TOTAL_SECS}s, with no Getting Ready markers and no enrollment-complete line." \
        "Read the end of Setup Manager.log and jamf.log for the run." "logs/Setup Manager.log"
fi
    [ "$BOOTSTRAP_TOKEN" = "NO" ] && add_check OTHER "FAIL" "Bootstrap token not escrowed" \
        "Jamf Pro has no bootstrap token for this Mac." \
        "Have a secure-token user log in, or escrow it with 'sudo profiles install -type bootstraptoken'." \
        "Enrollment Details.txt section 7"
    if [ -n "$CONSOLE_USER" ] && [ "$CONSOLE_TOKEN" != "enabled" ] && [ "$TOKEN_USER_COUNT" -gt 0 ]; then
        add_check OTHER "FAIL" "Logged-in user has no secure token" \
            "$CONSOLE_USER has no token while another account does. They cannot unlock FileVault or approve updates." \
            "Escalate. Check which account received the first token." "Enrollment Details.txt section 7 and Appendix A"
    fi
    [ "$FV_BYPASS_BLOCKED" = "no" ] && add_check OTHER "WARN" "FileVault login skips Jamf Connect" \
        "FileVault is on and the Jamf Connect login window is active, but neither DenyLocal nor DisableFDEAutoLogin is set." \
        "Set DenyLocal true in com.jamf.connect.login, or DisableFDEAutoLogin true in com.apple.loginwindow." \
        "config/ (login window profile, when deployed)"
    [ "$OIDC_PROVIDER" = "Custom" ] && [ "$OIDC_DISCOVERY_SET" = "no" ] && add_check OTHER "FAIL" "Custom identity provider has no discovery URL" \
        "OIDCProvider is Custom, and Jamf Connect needs OIDCDiscoveryURL to find the provider's login endpoints. Without it, login through the provider fails." \
        "Add OIDCDiscoveryURL to com.jamf.connect.login with your provider's discovery URL. See Minimum Authentication Settings by Identity Provider, page 6." \
        "config/com.jamf.connect.login.plist (OIDCProvider and OIDCDiscoveryURL)"
    [ -n "$LAPS_WITH_TOKEN" ] && add_check OTHER "WARN" "LAPS account holds a secure token" \
        "$LAPS_WITH_TOKEN has a token. If MDM rotates the password (PreStage admin), the token breaks at the next rotation and FileVault unlock stops working for that account. If the jamf binary rotates it (management account), it stays in sync." \
        "Jamf recommends no token for any LAPS account. Use the escrowed recovery key to unlock FileVault." \
        "Enrollment Details.txt section 7"
    [ "$MDM_PROFILE" = "missing" ] && add_check OTHER "FAIL" "MDM profile missing" \
        "The MDM enrollment profile is not installed. The Mac cannot receive MDM commands." "Re-enroll the Mac." "Enrollment Details.txt section 10"
    [ "${MDM_IDENTITY_ERRORS:-0}" -gt 0 ] && add_check OTHER "FAIL" "MDM identity errors" \
        "mdmclient logged 'Unable to create MDM identity' $MDM_IDENTITY_ERRORS time(s) in 24h." "Re-enroll the Mac." \
        "On the Mac: log show --last 1d --predicate 'process == \"mdmclient\"'"
    [ -n "$RECON_LEFTOVERS" ] && add_check OTHER "WARN" "Stuck extension attribute scripts" \
        "$RECON_LEFTOVERS" "Audit these EAs first." "/Library/Application Support/JAMF/tmp on the Mac"
    [ "${CRASH_REPORTS:-0}" -gt 0 ] && add_check OTHER "WARN" "Crash reports during the run" \
        "$CRASH_REPORTS crash report(s) from enrollment processes." "Read the crashed process and time." "crash-reports/"
    [ "$NAME_APPLIED" = "no" ] && add_check OTHER "WARN" "Computer name did not apply" \
        "Entered '$UD_COMPUTERNAME', the Mac shows a different name." "Check the Set Computer Name step." \
        "logs/Setup Manager.log, search \"Set Computer Name\""
    [ "$UNACCOUNTED_CRYPTO_USERS" -gt 0 ] && add_check OTHER "WARN" "Unknown cryptographic users" \
        "$UNACCOUNTED_CRYPTO_USERS FileVault user(s) not listed by fdesetup." "Investigate. One known cause is a deleted FileVault user." \
        "Enrollment Details.txt Appendix A"
    if [ "$SM_EXPORT_EARLIER" -gt 0 ]; then
        add_check OTHER "INFO" "Log export from an earlier run" \
            "$SM_EXPORT_EARLIER export folder(s) in /Users/Shared predate this run. Setup Manager.log is overwritten on every launch, so these may hold the only copy of an earlier run's log." \
            "" "exports/ in this bundle"
    elif [ "$SM_EXPORT_COUNT" -gt 0 ]; then
        add_check OTHER "INFO" "Log export from this run" \
            "$SM_EXPORT_COUNT export folder(s) in /Users/Shared. Someone opened the log window and exported during this run." \
            "" "exports/ in this bundle"
    else
        add_check OTHER "PASS" "Log export from the log window" \
            "No SetupManagerLogs folder in /Users/Shared. Nobody exported from the log window, so there is nothing extra to collect." \
            "" ""
    fi
    [ -n "$SM_RUNAT_MISMATCH" ] && add_check OTHER "WARN" "Setup Manager ran at the wrong time" \
        "$SM_RUNAT_MISMATCH" "Check Auto-Advance and that one Setup Assistant screen is left on." "logs/Setup Manager.log, search \"runAt\""

    # 18.18 check_hint:
    # The file to open for each Getting Ready check.
    check_hint() {
        case "$1" in
            "Framework download") printf '%s' 'logs/install.log, search "Downloading jamf binary"' ;;
            "quickadd resend timer") printf '%s' 'unified-logs/mdmclient.log, search "InstallEnterpriseApplication"' ;;
            "Outbound HTTPS during Getting Ready") printf '%s' 'unified-logs/mdmclient.log, search "Received HTTP response"; network/necp.log' ;;
            "Network readiness") printf '%s' 'logs/Setup Manager.log, search "network change"; network/link.log' ;;
            "Network policy") printf '%s' 'network/necp.log; logs/Setup Manager.log, search "NECP"' ;;
            "Network-affecting profiles before the framework") printf '%s' 'logs/Setup Manager.log, search "Detected Profile Installed"; network/network-at-collection.txt' ;;
            "Enrollment blocked by running policies") printf '%s' 'logs/jamf.log, search "as soon as all policies are done"' ;;
            "Enrollment return code") printf '%s' 'logs/jamf.log, search "Enroll return code"' ;;
            "Device Signature Error") printf '%s' 'logs/jamf.log, search "Device Signature Error"' ;;
            "Apps installing during enrollment") printf '%s' 'logs/Setup Manager.log, search "Detected installation of"' ;;
            "Policies on enrollmentComplete") printf '%s' 'logs/jamf.log, search "enrollmentComplete"' ;;
            "Triggers fired during Getting Ready") printf '%s' 'logs/jamf.log, search "triggered by"' ;;
            "Recon") printf '%s' 'logs/Setup Manager.log, search "Updating Jamf Inventory"' ;;
            *) printf '%s' 'Enrollment Details.txt section 2' ;;
        esac
    }

    # 18.19 first_sentences:
    # First one or two sentences of a longer explanation. Empty in, empty
    #      out: without this guard the sed below turns nothing into a bare ".".
    first_sentences() {
        [ -n "$1" ] || return 0
        printf '%s' "$1" | awk -F'\\. ' '{ s = $1; if (NF > 1 && length(s ". " $2) <= 220) s = s ". " $2; print s }' | sed 's/\.*$/./'
    }

    # 18.20 pointer_note:
    # A log pointer next to a log that was left out of the bundle (parameter 6
    #        false) says so. Only logs/ depends on parameter 6; unified-logs/ and network/ do not.
    pointer_note() {
        if [ "$ARCHIVE_LOGS" = "false" ] && [ "${1#*unified-logs/}" = "$1" ] && [ "${1#*logs/}" != "$1" ]; then
            printf '%s (not in this bundle: parameter 6 is false. Read it on the Mac)' "$1"
        else
            printf '%s' "$1"
        fi
    }

    # 18.21 label_line:
    # One labelled line: label in a 16-column gutter, text wrapped under it.
    label_line() { printf '%s\n' "$2" | wrap 18 0 | awk -v l="$1" 'NR == 1 { printf "  %-16s%s\n", l, substr($0, 19); next } { print }'; }

    # 18.22 all_problems:
    # All problems, FAIL first, as status|item|why|fix|check.
    all_problems() {
        local want phase st item why fix chk
        for want in FAIL WARN; do
            while IFS='|' read -r phase st item why fix chk; do
                [ "$st" = "$want" ] || continue
                if [ "$phase" = GR ]; then
                    why="$(first_sentences "$why")"
                    chk="$(check_hint "$item")"
                fi
                printf '%s|%s|%s|%s|%s\n' "$st" "$item" "$why" "$fix" "$chk"
            done <<EOF
$CHECKS
EOF
        done
    }

    # 18.23 build_facts:
    # Facts both reports need, worked out once before they are written:
    #        the problem list, its counts, and the Getting Ready target wording.
    build_facts() {
        local f_st f_item
        PROBS="$(all_problems)"
        # Every FAIL is a red flag in the completion dialog. Checks raise their
        # own flag only for detail a bare item name would lose.
        while IFS='|' read -r f_st f_item _; do
            [ "$f_st" = "FAIL" ] && [ -n "$f_item" ] || continue
            case "$NOTIFY_FLAGS" in *"$f_item"*) ;; *) flag "$f_item" ;; esac
        done <<EOF
$PROBS
EOF
        N_FAIL="$(count_lines "$PROBS" '^FAIL|')"
        N_WARN="$(count_lines "$PROBS" '^WARN|')"
        TGT="$((GETTING_READY_TARGET / 60))m"
        [ $((GETTING_READY_TARGET % 60)) -ne 0 ] && TGT="$(fmt_secs "$GETTING_READY_TARGET")"
        TGT_SRC="from the Setup Manager FAQ"
        [ "$GETTING_READY_TARGET" = "180" ] || TGT_SRC="set by Jamf parameter 5"
    }

    # 18.24 timeline_rows:
    # One line per step for the report timeline: zulu|what|seconds.
    timeline_rows() {
        if [ -n "$GR_SECS" ]; then
            printf '%s' "$GR_ROWS" | awk -F'|' '$2 !~ /^  / && $2 != "" && ($3 != "" || $2 ~ /actions begin/) { print $1 "|" $2 "|" $3 }'
        fi
        awk -v from="${GR_SECS:+${GR_END:-}}" -v failed=";${ACTIONS_FAILED_NAMES};" -v grd="${GR_SECS:+1}" '
        /starting \x27/ { ts = substr($0, 1, 20); n = $0; sub(/.*starting \x27/, "", n); sub(/\x27.*/, "", n); st[n] = ts; next }
        /completed \x27/ {
            n = $0; sub(/.*completed \x27/, "", n); sub(/\x27.*/, "", n)
            d = $0; sub(/.*\x27 \(/, "", d); sub(/s\).*/, "", d)
            ts = (n in st) ? st[n] : substr($0, 1, 20)
            if (from != "" && ts < from) next
            bad = index(failed, ";" n ";") > 0
            # The Getting Ready table already has these two as rows
            if (grd && (n == "Updating Jamf Inventory" || n == "Wait for Enrollment Complete")) next
            if (d + 0 < 2 && !bad) next
            printf "%s|%s%s|%d\n", ts, n, (bad ? ": FAILED" : ""), d + 0.5
        }
        /Setup Manager finished!/ { printf "%s|Setup Manager finished|\n", substr($0, 1, 20) }
    ' "$SM_LOG" 2>/dev/null
    }

    # Enrollment Summary.txt: verdict, problems, timeline, the Mac now, the files.

    # 18.25 summary_verdict:
    # Section 1: the one-screen verdict.
    summary_verdict() {
        local main
        sect 1 "VERDICT"
        if [ "$HAVE_SM_LOG" = "yes" ] && [ -n "$TOTAL_SECS" ]; then
            label_line "Enrollment:" "$(fmt_secs "$TOTAL_SECS")."
            [ -n "$GR_SECS" ] && label_line "Getting Ready:" "$(fmt_secs "$GR_SECS") (target: up to $TGT, $TGT_SRC)."
            main="$(printf '%s\n' "$PROBS" | head -n 1)"
            if [ -n "$main" ]; then
                label_line "Main problem:" "$(printf '%s' "$main" | cut -d'|' -f2). $(printf '%s' "$main" | cut -d'|' -f3)"
            else
                label_line "Problems:" "None found."
            fi
            if [ -n "$ACTIONS_FAILED_NAMES" ]; then
                label_line "Actions:" "$ACTIONS_FINISHED finished, failed: ${ACTIONS_FAILED_NAMES//;/, }."
            elif [ "$ACTIONS_FINISHED" -gt 0 ]; then
                label_line "Actions:" "All $ACTIONS_FINISHED finished."
            fi
        elif [ "$HAVE_SM_LOG" = "yes" ]; then
            label_line "Note:" "The Setup Manager log holds no complete run, so there are no timings. The rest is the state of the Mac now."
        else
            label_line "Note:" "No Setup Manager log on this Mac. This report covers the state of the Mac now."
        fi
    }

    # 18.26 summary_problems:
    # Section 2: every problem, with why, fix and what to open.
    summary_problems() {
        local st item why fix chk
        sect 2 "PROBLEMS ($N_FAIL fail, $N_WARN warn)"
        if [ -z "$PROBS" ]; then
            printf '  None.\n'
        else
            while IFS='|' read -r st item why fix chk; do
                [ -n "$item" ] || continue
                printf '  %-4s  %s\n' "$st" "$item"
                [ -n "$why" ] && label_line "Why:" "$why"
                [ -n "$fix" ] && label_line "Fix:" "$fix"
                [ -n "$chk" ] && label_line "Check:" "$(pointer_note "$chk")"
                printf '\n'
            done <<EOF
$PROBS
EOF
        fi
    }

    # 18.27 summary_timeline:
    # Section 3: the run as a timeline.
    summary_timeline() {
        local w what secs
        sect 3 "TIMELINE (UTC)"
        if [ "$HAVE_SM_LOG" = "yes" ]; then
            while IFS='|' read -r w what secs; do
                [ -n "$what" ] || continue
                what="${what//$ELLIPSIS/...}"
                printf '  %s  %-44.44s %s\n' "${w:11:8}" "$what" "$([ -n "$secs" ] && fmt_secs "$secs")"
            done <<EOF
$(timeline_rows | sort -s -t'|' -k1,1)
EOF
            printf '  Full timeline with reasons: Enrollment Details.txt, section 2.\n'
        else
            printf '  No Setup Manager log.\n'
        fi
    }

    # 18.28 summary_mac_now:
    # Section 4: the state of the Mac at collection time.
    summary_mac_now() {
        local u uid adm hid st blocked laps acc
        sect 4 "THE MAC NOW"
        label_line "FileVault:" "$FILEVAULT."
        label_line "Recovery key:" "$PRK_STATE."
        label_line "Escrow:" "$FV_PAYLOAD."
        [ -n "$FV_PROMPT" ] && label_line "FV prompt:" "$FV_PROMPT"
        label_line "Bootstrap:" "Token escrowed: $BOOTSTRAP_TOKEN."
        printf '  Accounts:\n'
        while IFS='|' read -r u uid adm hid st blocked laps; do
            [ -n "$u" ] || continue
            acc="$u ($uid) $adm${hid:+, $hid}, token $st"
            case " $VOLUME_OWNER_NAMES " in *" $u "*) acc="$acc, volume owner" ;; esac
            [ -n "$blocked" ] && acc="$acc, $blocked"
            if [ -n "$laps" ]; then
                if [ "$st" = "enabled" ]; then acc="$acc [LAPS: should not have a token]"; else acc="$acc [LAPS: correct]"; fi
            fi
            [ "$u" = "$CONSOLE_USER" ] && acc="$acc [logged in]"
            printf '%s\n' "$acc" | wrap 4 2
        done <<EOF
$ACCOUNT_ROWS
EOF
        [ -z "$LAPS_ACCOUNTS" ] && printf '    LAPS accounts not named. Set Jamf parameter 4 to check them.\n'
        [ -n "$LAPS_MISSING" ] && printf '    LAPS account(s) not found on this Mac: %s\n' "$LAPS_MISSING"
        {
            printf 'Login window: %s. FileVault bypass blocked: %s.\n' "$AUTHCHANGER_STATE" "$FV_BYPASS_BLOCKED"
            printf 'MDM: profile %s, %s identity error(s) in 24h.\n' "$MDM_PROFILE" "${MDM_IDENTITY_ERRORS:-0}"
            printf 'Setup Manager %s, Full Disk Access %s. jamf %s. Jamf Connect Login %s. Installomator %s.\n' \
                "$SM_VERSION" "$SM_FDA" "$JAMF_VERSION" "$JC_LOGIN_VERSION" "$INSTALLOMATOR_VERSION"
        } | wrap 2 4
    }

    # 18.29 summary_files:
    # Section 5: what is in the bundle and what each part is for.
    summary_files() {
        sect 5 "FILES"
        printf '  Enrollment Details.txt\n                  every check with full evidence, step timings, raw output\n'
        printf '  sm_runs.csv     one row per run, to compare runs\n'
        [ -d "$BUNDLE_DIR/logs" ] && printf '  logs/           Setup Manager.log (steps), SetupManagerUserData.txt (what\n                  worked), install.log (framework download), jamf.log (enroll,\n                  policies), Installomator.log (app installs)\n'
        [ -d "$BUNDLE_DIR/unified-logs" ] && printf '  unified-logs/   mdmclient.log (MDM commands), downloads.log, and Setup\n                  Manager and Jamf Connect logs from the unified log\n'
        [ -d "$BUNDLE_DIR/network" ] && printf '  network/        Wi-Fi, link and network policy logs; network-at-collection.txt\n'
        [ -d "$BUNDLE_DIR/config" ] && printf '  config/         Setup Manager and login window profiles as deployed, plus the\n                  Jamf Connect login keys\n'
        [ -d "$BUNDLE_DIR/crash-reports" ] && printf '  crash-reports/  crashes from enrollment processes during the run\n'
        [ -d "$BUNDLE_DIR/exports" ] && printf '  exports/        log-window exports found in /Users/Shared. An export dated\n                  before this run may hold the only copy of that run\x27s log\n'
        return 0
    }

    # 18.30 write_summary_file:
    # Enrollment Summary.txt: the file to open first.
    write_summary_file() {
        local main w what secs acc

        printf 'SETUP MANAGER ENROLLMENT REPORT\n'
        printf 'Run %s | %s | macOS %s | script %s\n' "$RUN_LABEL" \
            "$(/usr/sbin/scutil --get ComputerName 2>/dev/null || echo 'unknown Mac')" \
            "$(/usr/bin/sw_vers -productVersion 2>/dev/null || echo '?')" "$SCRIPT_VERSION"
        printf 'Collected %s. Times below are UTC, the same clock as Setup Manager.log.\n' "$(date '+%Y-%m-%d %H:%M %Z')"
        if [ "$DEBUG_RUN" = "yes" ] || [ "$RUN_MISMATCH" = "yes" ]; then
            printf '\n!! NOT COMPARABLE: '
            [ "$DEBUG_RUN" = "yes" ] && printf 'DEBUG mode was on, timings are placeholders. '
            [ "$RUN_MISMATCH" = "yes" ] && printf 'The log and user data are from different runs.'
            printf '\n'
        fi
        summary_verdict
        summary_problems
        summary_timeline
        summary_mac_now
        summary_files
    }

    build_facts
    hdr "SUMMARY"
    if ! write_summary >"${STAGE_INNER}/Enrollment Details.txt" 2>/dev/null; then
        logE "Could not write Enrollment Details.txt"
        DEGRADED=1
    fi
    logI "Enrollment Summary.txt is written and printed once the bundle is organized, below."
}

# ============================================================================
# 19. WRITE CSV ROW
# ============================================================================
# 19.1 section_19: run section 19 (write csv row).
section_19() {

    hdr "LEDGER"

    # The row is an array in CSV_COLS order, joined with commas, so the
    #      column count can never drift from the header.
    csv_row=(
        "$RUN_LABEL" "${TOTAL_SECS:-}" "${FW_WAIT:-}" "$RECON_TOTAL" "$RECON_COUNT"
        "$QUICKADD_COUNT" "$ACTIONS_FAILED" "$FLAG_DONE_STATE"
        "$JC_STATE"
        "$BOOTSTRAP_TOKEN" "$FILEVAULT" "$PRK_STATE" "$IRK_STATE" "$TOKEN_USER_COUNT" "$VOLUME_OWNERS"
        "$SM_VERSION" "$INSTALLOMATOR_VERSION" "$JC_VERSION" "$JC_LOGIN_VERSION" "$FV_PAYLOAD"
        "$AUTHCHANGER_STATE" "$FV_BYPASS_BLOCKED" "$UNACCOUNTED_CRYPTO_USERS"
        "$RUN_MISMATCH" "$DEBUG_RUN"
        "$TRIGGERS_FIRED" "$POLICIES_RUN" "$EA_RUNS" "$LONGEST_GAP"
        "$INSTALLS_BEFORE_ACTIONS" "$NETWORK_CHANGES" "$PROFILES_INSTALLED"
        "${DL_MBPS:-}" "${UL_MBPS:-}"
        "$NAME_APPLIED" "$ACTIONS_FINISHED"
        "$FW_FIRST_INSTALL" "$FW_DEAD_GAP" "$FW_SECOND_INSTALL" "${MDM_WAIT:-}"
        "${GR_SECS:-}" "$FW_ATTEMPTS" "$FW_FAILED" "$FW_RESEND_WAIT"
        "$(csv_safe "$INSTALLS_DURING_ENROLL")"
        "$(csv_safe "$EC_POLICIES")"
        "$(csv_safe "$GR_TRIGGERS")"
        "${ENROLL_BLOCKED:-0}" "${HTTP_SILENCE:-0}" "${QUICKADD_RESEND:-}" "${NECP_DENIALS:-0}"
        "${ENROLL_RC:-}" "${sig_errs:-0}" "${LOW_DATA_HITS:-0}"
        "$MDM_PROFILE" "${MDM_IDENTITY_ERRORS:-0}"
        "$(csv_safe "$RECON_LEFTOVERS")" "${CRASH_REPORTS:-0}"
        "$FW_RETRIES" "$(csv_safe "${ENROLL_END_Z:-}")"
    )
    if [ "${#csv_row[@]}" -ne "${#CSV_COLS[@]}" ]; then
        logE "Internal error: ${#csv_row[@]} values for ${#CSV_COLS[@]} columns. Row not written."
        DEGRADED=1
    else
        # The collect policy can run more than once per enrollment. One row per enrollment.
        if [ -n "${ENROLL_END_Z:-}" ] && grep -q ",${ENROLL_END_Z}\$" "$CSV_PATH" 2>/dev/null; then
            logI "This enrollment is already in the ledger, so no new row was added."
        else
            (
                IFS=,
                printf '%s\n' "${csv_row[*]}"
            ) >>"$CSV_PATH"
            logI "Recorded run as: $RUN_LABEL"
        fi
    fi
}

# ============================================================================
# 20. BUILD THE ZIP BUNDLE FOR THIS RUN
# ============================================================================
# 20.1 bundle_copy_logs: Sets: BUNDLE_DIR, ZIP_PATH
# Copy the logs in.
bundle_copy_logs() {
    local src
    if [ "$ARCHIVE_LOGS" = "true" ]; then
        mkdir -p "$BUNDLE_DIR/logs"
        for src in "$SM_LOG" "$SM_USERDATA" "$INSTALL_LOG" "$JAMF_LOG" "$INSTALLOMATOR_LOG" \
            "/private/var/log/setupManagerFinished.log"; do
            [ "$src" = "/dev/null" ] && continue
            if [ -r "$src" ] && cp -p "$src" "$BUNDLE_DIR/logs/" 2>/dev/null; then
                logI "Included logs/$(basename "$src")"
            fi
        done
    fi
}

# 20.2 bundle_sort_folders: Sort the unified log slices and the network snapshot into folders.
bundle_sort_folders() {
    # 20.3 move_into: move the named files into a folder inside the bundle. Args: folder name, file
    #     names.
    move_into() {
        local dir="$1" f
        shift
        mkdir -p "$BUNDLE_DIR/$dir"
        for f in "$@"; do
            [ -f "$BUNDLE_DIR/$f" ] && mv "$BUNDLE_DIR/$f" "$BUNDLE_DIR/$dir/"
        done
    }
    move_into unified-logs setupmanager.log mdmclient.log downloads.log jamfconnect.log
    move_into network wifi.log link.log necp.log "$NET_SNAPSHOT_NAME"
}

# 20.4 bundle_add_context: Context a reader needs next to the logs: crash reports from the
# enrollment processes inside the run window, since a crash is one
# of the few things that produces a silent gap; the Setup Manager
# and login-window managed preferences, so what was configured can
# be read beside what happened; and any recon leftovers.
bundle_add_context() {
    local cr pl out
    if is_root; then
        if [ -n "$CRASH_FILES" ]; then
            mkdir -p "$BUNDLE_DIR/crash-reports"
            while IFS= read -r cr; do
                [ -n "$cr" ] && cp -p "$cr" "$BUNDLE_DIR/crash-reports/" 2>/dev/null
            done <<EOF
$CRASH_FILES
EOF
            logI "Included $CRASH_REPORTS crash report(s) in crash-reports/"
        fi
        mkdir -p "$BUNDLE_DIR/config"
        for pl in "$SM_CFG" "$LOGINWINDOW_DOMAIN"; do
            [ -f "$pl" ] || continue
            out="$BUNDLE_DIR/config/$(basename "$pl")"
            /usr/bin/plutil -convert xml1 -o "$out" "$pl" 2>/dev/null || continue
            /usr/bin/plutil -remove webhooks "$out" >/dev/null 2>&1
        done
        # Jamf Connect login profile: listed login keys only (no license or IdP IDs).
        if [ -f "$JC_LOGIN_DOMAIN" ]; then
            copy_jc_login "$JC_LOGIN_DOMAIN" "$BUNDLE_DIR/config/com.jamf.connect.login.plist" || logW "Could not copy the Jamf Connect login profile"
        fi
        logI "Included config/ ($(find "$BUNDLE_DIR/config" -type f 2>/dev/null | wc -l | tr -d ' ') plist(s))"
    fi
    bundle_add_log_exports
}

# 20.5 bundle_add_log_exports: Log-window exports, under the same parameter 6 gate as logs/ because
# they hold the same content. An export over the size cap is named in
# the report rather than copied.
bundle_add_log_exports() {
    local e_path e_epoch e_kb e_when cap_kb
    [ "$ARCHIVE_LOGS" = "true" ] || return 0
    [ -n "$SM_EXPORTS" ] || return 0
    cap_kb=$((SM_EXPORT_MAX_MB * 1024))
    while IFS='|' read -r e_path e_epoch e_kb e_when; do
        [ -d "$e_path" ] || continue
        if [ "${e_kb:-0}" -gt "$cap_kb" ] 2>/dev/null; then
            logW "Log export $(basename "$e_path") is $((e_kb / 1024)) MB, over the ${SM_EXPORT_MAX_MB} MB cap. Not copied; read it on the Mac."
            continue
        fi
        mkdir -p "$BUNDLE_DIR/exports"
        if cp -R "$e_path" "$BUNDLE_DIR/exports/" 2>/dev/null; then
            logI "Included exports/$(basename "$e_path") ($e_when)"
        else
            logW "Could not copy $e_path into the bundle."
        fi
    done <<EOF
$SM_EXPORTS
EOF
    return 0
}

# 20.6 bundle_redact: Remove signed download tokens from copied text, and phone numbers from
# the managed preferences copies.
bundle_redact() {
    find "$BUNDLE_DIR" -type f \( -name '*.log' -o -name '*.txt' \) \
        -exec sed -i '' -E 's#(https?://[^[:space:]"<>?]+)\?[^[:space:]"<>]*#\1?[query removed]#g' {} + 2>/dev/null
    [ -d "$BUNDLE_DIR/config" ] && find "$BUNDLE_DIR/config" -type f \
        -exec sed -i '' -E 's/[0-9]{3}-[0-9]{3}-[0-9]{4}/[phone removed]/g' {} + 2>/dev/null
}

# 20.7 bundle_write_summary_file: Drop empty files and folders, then write and print Enrollment
#     Summary.txt.
bundle_write_summary_file() {
    find "$BUNDLE_DIR" -type f -size 0 -delete 2>/dev/null
    find "$BUNDLE_DIR" -mindepth 1 -type d -empty -delete 2>/dev/null
    if write_summary_file >"$BUNDLE_DIR/Enrollment Summary.txt" 2>/dev/null; then
        printf '\n'
        cat "$BUNDLE_DIR/Enrollment Summary.txt"
    else
        logE "Could not write Enrollment Summary.txt"
        DEGRADED=1
    fi
}

# 20.8 bundle_zip: Zip it.
bundle_zip() {
    local zip_name zip_size
    zip_name="${ZIP_PREFIX}-${RUN_LABEL}-$(date '+%Y%m%d-%H%M%S').zip"
    ZIP_PATH="${RESULTS_DIR}/${zip_name}"
    if (cd "$STAGE_DIR" && /usr/bin/zip -q -r "$zip_name" "$(basename "$BUNDLE_DIR")") 2>/dev/null \
        && place_file "${STAGE_DIR}/${zip_name}" "$ZIP_PATH"; then
        logI "Created $ZIP_PATH"
        zip_size="$(du -h "$ZIP_PATH" 2>/dev/null | awk '{ print $1 }')"
        [ -n "$zip_size" ] && logI "Bundle size: $zip_size"
    else
        logE "Could not create the zip at $ZIP_PATH"
        ZIP_PATH=""
        DEGRADED=1
    fi
}

# 20.9 section_20: run section 20 (build the zip bundle for this run).
# One bundle folder, filled step by step, then zipped. Preflight created
# the staging directory, which already holds the ledger and
# Enrollment Details.txt.
section_20() {
    local tmp_csv
    hdr "ZIP BUNDLE"
    BUNDLE_DIR="${STAGE_DIR}/${ZIP_PREFIX}-${RUN_LABEL}"
    if mv "$STAGE_INNER" "$BUNDLE_DIR" 2>/dev/null; then
        STAGE_INNER="$BUNDLE_DIR"
        CSV_PATH="${BUNDLE_DIR}/${CSV_NAME}"
    else
        logE "Could not prepare the bundle directory. Skipping the zip."
        DEGRADED=1
    fi

    if [ -d "$BUNDLE_DIR" ]; then
        bundle_copy_logs
        bundle_sort_folders
        bundle_add_context
        bundle_redact
        bundle_write_summary_file
        bundle_zip
    else
        # No bundle folder, so the report goes to the console instead.
        printf '\n'
        write_summary_file
    fi

    # A failed zip leaves the ledger only in the staging directory, which
    #      the exit trap removes, so save it beside the Desktop instead.
    if [ -z "$ZIP_PATH" ] && [ -f "$CSV_PATH" ]; then
        tmp_csv="${STAGE_DIR}/${CSV_NAME}.loose"
        # Remove the old ledger only once the new copy exists, so a failed copy keeps the history.
        if cp "$CSV_PATH" "$tmp_csv" 2>/dev/null && rm -f "$LOOSE_CSV" 2>/dev/null && place_file "$tmp_csv" "$LOOSE_CSV"; then
            logW "Ledger saved loose at $LOOSE_CSV so this run is not lost."
        else
            logE "Could not save the ledger loose either. This run's row is lost."
        fi
    fi
}


# ============================================================================
# 21. HAND OWNERSHIP TO THE LOGGED-IN USER
# ============================================================================
# ============================================================================
# 22. COMPARISON OF ALL RUNS
# ============================================================================
# 22.1 section_22: run section 22 (comparison of all runs).
section_22() {

    if [ "$SHOW_COMPARISON" = "true" ] && [ -f "$CSV_PATH" ]; then
        hdr "ALL RUNS SO FAR"
        awk -F, '
        NR == 1 { for (i = 1; i <= NF; i++) c[$i] = i
                  printf "  %-10s %7s %7s %7s %7s %4s %5s %5s %5s %9s\n",
                      "LABEL", "TOTAL", "FWWAIT", "MDMWAIT", "RECON", "#RC", "FAIL", "JC", "BTOK", "FILEVAULT"
                  next }
        { printf "  %-10s %7s %7s %7s %7s %4s %5s %5s %5s %9s\n",
              $c["label"], $c["total_secs"], $c["framework_wait_secs"], $c["mdm_wait_secs"],
              $c["recon_total_secs"], $c["recon_count"], $c["action_failures"],
              $c["jamf_connect"], $c["bootstrap_token"], $c["filevault"] }' "$CSV_PATH"
        printf '\n'
        logI "Times in seconds. #RC recon count. MDMWAIT is server-side time no local tuning can remove."
    fi
}

# ============================================================================
# 23. COMPLETION DIALOG
# ============================================================================
# 23.1 section_23: run section 23 (completion dialog).
section_23() {

    hdr "NOTIFICATION"

    if [ "$SHOW_DIALOG" = "false" ]; then
        logI "Completion dialog off (parameter 7). The bundle was still written."
    elif [ -z "$CONSOLE_USER" ]; then
        logI "Nobody logged in, so no dialog was shown. The bundle was still written."
    else
        uid="$(id -u "$CONSOLE_USER" 2>/dev/null)"
        msg="$(build_notify_message)"
        shown=""

        # jamfHelper first.
        if [ -n "$uid" ] && [ -x "$JAMFHELPER_BIN" ]; then
            launchctl asuser "$uid" "$JAMFHELPER_BIN" \
                -windowType hud \
                -title "$NOTIFY_TITLE" \
                -heading "Enrollment data collected" \
                -description "$msg" \
                -icon "$NOTIFY_ICON" \
                -button1 "OK" \
                -timeout "$NOTIFY_TIMEOUT" >/dev/null 2>&1 &
            shown="jamfHelper"
        # osascript backup.
        elif [ -n "$uid" ]; then
            # Text goes in as arguments, never into the AppleScript source, so
            # nothing in it can run as code.
            launchctl asuser "$uid" sudo -u "$CONSOLE_USER" /usr/bin/osascript \
                -e 'on run argv' \
                -e 'display dialog (item 1 of argv) with title (item 2 of argv) buttons {"OK"} default button "OK" giving up after ((item 3 of argv) as integer)' \
                -e 'end run' "$msg" "$NOTIFY_TITLE" "$NOTIFY_TIMEOUT" >/dev/null 2>&1 &
            shown="osascript"
        fi

        if [ -n "$shown" ]; then
            logI "Showed $CONSOLE_USER a dialog via $shown (closes after ${NOTIFY_TIMEOUT}s)"
        else
            logI "Could not show a dialog. All data was still saved."
        fi
    fi
}

# RUN ORDER. Sections run in numeric order.
section_05
section_06
section_07
section_08
section_09
section_10
section_11
section_12
section_13
section_14
section_15
section_16
section_17
section_18
section_19
section_20
section_22
section_23


# ============================================================================
# 24. EXIT
# ============================================================================
printf '\n'
if [ -n "$ZIP_PATH" ]; then
    logI "Bundle:  $ZIP_PATH"
    logI "Ledger:  inside the bundle as $CSV_NAME"
elif [ -f "$LOOSE_CSV" ]; then
    logI "Ledger:  $LOOSE_CSV"
fi

if [ "$DEBUG_RUN" = "yes" ] || [ "$RUN_MISMATCH" = "yes" ]; then
    printf '\n'
    [ "$DEBUG_RUN" = "yes" ] && logE "This run is flagged DEBUG. Timings are synthetic."
    [ "$RUN_MISMATCH" = "yes" ] && logE "This run is flagged MIXED. Two launches were blended."
    logE "Do not compare it against clean runs."
fi

# Always exit 0 when the bundle was written.
if [ "$DEGRADED" -eq 1 ]; then
    printf '\n'
    logW "Some data was unavailable. The bundle was still written."
    logW "Most often this means the script was not run as root."
    logI "Done, with warnings. Exit 0."
    exit 0
fi
logI "Done. Exit 0."
exit 0
