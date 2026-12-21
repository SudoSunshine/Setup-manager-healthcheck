# setup-manager-healthcheck

Read-only health check for a Mac enrolled with Jamf Setup Manager.

![Status](https://img.shields.io/badge/status-BETA-orange.svg)
![Version](https://img.shields.io/badge/version-8.6.1-green.svg)
![License](https://img.shields.io/badge/license-MIT-blue.svg)
![Shell](https://img.shields.io/badge/shell-bash-yellow.svg)
![macOS](https://img.shields.io/badge/macOS-13.5+-blue.svg)
![Jamf Pro](https://img.shields.io/badge/Jamf%20Pro-10.32+-orange.svg)

> **BETA:** This script is under active development. Test it on a non-production Mac before relying on it.

## What it does

- Shows how long enrollment took and where the time went.
- Lists failed Setup Manager actions and the reason.
- Reports FileVault, secure token, login window, and MDM state.

It contacts nothing. It writes one zip to the logged-in user's Desktop.

## Run

```bash
sudo ./setup-manager-healthcheck.sh
```

Open `Enrollment Summary.txt` first.

## Jamf Pro

Add the script to a Scripts payload, set it to Ongoing with a Recurring Check-in trigger, and scope it to the "Setup Manager Done" smart group.

| Parameter | Use |
|---|---|
| 4 | LAPS account names, comma-separated (optional) |
| 5 | Getting Ready target in seconds (default 180) |
| 6 | Include logs in the zip: `true` or `false` (default `true`) |
| 7 | Show the completion dialog: `true` or `false` (default `true`) |

## Output

- `Enrollment Summary.txt`: verdict, problems, timeline.
- `Enrollment Details.txt`: every check with its evidence.
- `sm_runs.csv`: one row per run.
- Folders with the logs, when parameter 6 is `true`.

## Privacy

The zip holds host names, account names and IP addresses. Run it on test Macs, or set `OUTPUT_DIR` to an admin-only folder. Before you post a zip in an issue, remove host names, account names and IP addresses.

## Requirements

- macOS 13.5 or later.
- Jamf Setup Manager.
- Root for full data.

## Examples

A run where the framework download failed once and Jamf Pro resent it (names and addresses removed):

```
  Enrollment:     14m 36s.
  Getting Ready:  9m 22s (target: up to 3m, from the Setup Manager FAQ).
  Main problem:   Framework download. 1 of 2 attempt(s) failed. 4m 38s was
                  spent waiting for Jamf Pro to resend the package.
  Actions:        All 2 finished.
```

A run with no framework failure. The Getting Ready check still fails, because it took longer than the 3-minute target:

```
  Enrollment:     11m 04s.
  Getting Ready:  4m 48s (target: up to 3m, from the Setup Manager FAQ).
  Main problem:   Getting Ready duration. 4m 48s. The FAQ expects 1 to 3
                  minutes on a decent network; anything well beyond that
                  means the workflow can be improved.
  Actions:        All 3 finished.
```

## Test results

Checked against 13 test runs on test Macs. Nine had Jamf Connect off and four had it on. Twelve had Command Line Tools installed, and one had none.

| Run type | Runs | Script result |
|---|---|---|
| Framework download lost 4m 32s to 4m 58s (Getting Ready 8m 44s to 10m 16s) | 7 | `FAIL Framework download` on 7 of 7 |
| No framework failure (Getting Ready 4m 08s to 5m 00s) | 5 | No framework failure on 5 of 5 |
| Ended after 38 seconds | 1 | `WARN Enrollment may not have finished` on 1 of 1 |

The stalls happened with Jamf Connect on and off, so Jamf Connect is not the cause in these runs.

## Known limits

- A run with no `Setup Manager finished!` line gets only a generic incomplete note, not a check.
- The Getting Ready target is 3 minutes. Every run without a framework failure took longer (4m 08s to 5m 00s), so the duration check fails on those runs too. Read the framework check first.
- Some runs without a framework failure also showed other problems: a Recon warning, "Computer name did not apply", and in one run a blocked policy and a failed Xcode CLT install.
- Only one run had no Command Line Tools, so that case is thin.
- Only macOS 13.5 and later has been tested.

## License

MIT. See [LICENSE](LICENSE).
