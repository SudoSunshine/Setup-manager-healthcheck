# Release v8.6.1 (beta)

Mark this release as a pre-release on GitHub.

## GitHub fields

**Repository description:** Read-only health check for Macs enrolled with Jamf Setup Manager. Shows enrollment timings, failed actions, and FileVault, login window, and MDM state.

**Topics (optional):** jamf, jamf-pro, setup-manager, macos, bash, enrollment

**Tag:** `v8.6.1`

**Release title:** `v8.6.1 (beta): first public release`

## Release notes

First public release of `setup-manager-healthcheck.sh`. Beta: tested on 13 runs (see the README), not yet on every macOS version or Jamf Pro setup.

**What it checks**

- Enrollment timings and the Getting Ready phase.
- Failed Setup Manager actions, with the reason.
- FileVault, personal and institutional recovery keys, secure tokens.
- Login window and FileVault bypass settings.
- MDM profile and recent MDM identity errors.

**How to use it**

- Run `sudo ./setup-manager-healthcheck.sh` on the Mac.
- Or deploy as a Jamf Pro script (see the README for parameters 4 to 7).
- Open `Enrollment Summary.txt` first.

**Known limits**

- Needs root for full data.
- Network checks are read from the Mac's own logs and state. Nothing is sent.
- Works from the logged-in user's Desktop. Set `OUTPUT_DIR` for another folder.
