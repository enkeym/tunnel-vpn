# Updating the installed build

The setup stops the service and drops the tunnel, so the user's connection (and this session's API calls)
goes down. Update only silently, then put everything back in the same command. Elevation and paths:
[run.md](run.md). Exit codes and test hooks: README, «Установка».

Steps 1–5 in one command — `installer/dev/install.ps1` via Bash `run_in_background`; it copies itself and the setup
to `%TEMP%\tvpn-install`, asks UAC, prints its log and exits with the setup's code:
`powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$(wslpath -w installer/dev/install.ps1)" -Setup '<setup.exe>'`.
The service-missing path of step 3 and the DualVPN checks of step 5 stay manual.

1. Note `& "C:\Program Files\TunnelVPN\tunnelvpn.exe" status` first: was the tunnel `работает`? The first upgrade
   from DualVPN still has the old build: `& "C:\Program Files\DualVPN\dualvpn.exe" status`.
2. `$p = Start-Process '<setup.exe>' -ArgumentList '/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART' -Verb RunAs -PassThru; $p.WaitForExit()`,
   via Bash `run_in_background` with output to `/tmp/`. Not `-Wait`: it waits for the whole process tree, and the
   setup ends by starting the tray, so the command never returns. Never bare `/SILENT` — that run once ended with
   the service removed and not reinstalled.
3. `sc.exe query TunnelVPN` must be `RUNNING`; `$p.ExitCode` (details in `%TEMP%\Setup Log *.txt`):
   10 — the service failed; 11 — the tunnel was up and did not come back, go to step 4; 12 — no WebView2,
   window will not open, service and tunnel fine; 7/8 — setup did not start, nothing changed (8 — reboot
   needed: ask the user). Service missing → rerun the setup's own steps elevated:
   `tunnelvpn.exe service install`, `sc.exe config TunnelVPN start= auto`,
   `sc.exe failure TunnelVPN reset= 86400 actions= restart/5000/restart/10000/restart/30000`, `tunnelvpn.exe service start`.
4. Tunnel was up → `tunnelvpn.exe start` elevated; restart the tray (`TunnelVPN-Tray.exe`, RunAs) if it is gone.
5. Confirm with `tunnelvpn.exe status`: `работает`, routes present, exit через туннель. After the first upgrade
   from DualVPN also: no `DualVPN` service, task `DualVPN Tray` or `C:\ProgramData\DualVPN`, and
   `C:\ProgramData\TunnelVPN\conf\tunnels.json` in place.

Exit codes change → update step 3, the README table and `lib/tunnelvpn/update.py` (`EXIT_*`) together.

## Release

A `v*` tag makes CI publish the release, and every installed copy offers it as an update: the tag goes last.

Required before the tag:

1. Build locally in the background: `installer/dev/build-local.ps1` ([run.md](run.md)) — same code, built on
   `C:` with the fast local options; the portable exe comes from CI. `installer/build.ps1` for an exact
   release-shaped build. `VERSION` still holds the old number. Check the artifact and its SHA256.
2. Run the automated suite: `python.exe -m pytest tests -q -n auto` ([testing.md](testing.md)); red → fix, back to step 1.

Installation, live Windows checks and boot checks are optional. Run them only on the owner's explicit instruction,
and never install automatically after the release: installing the CI build from GitHub needs its own authorization.
When the owner does ask for a live check before the tag, install the local
`installer\Output\TunnelVPN-*-setup.exe` by the steps above and check every change of the release on that build;
something wrong → fix, back to step 1.

3. Gates green → commit `VERSION` as «Релиз X.Y.Z: …» (the body is what «Что нового» shows), tag `vX.Y.Z` on it,
   `git push origin main vX.Y.Z`.
4. CI green → the release is published; installing it from GitHub stays an explicit owner decision.

A problem found after the tag (skipped or failed optional live check) →
`gh release edit vX.Y.Z --repo enkeym/tunnel-vpn --draft=true` at once (a draft is
invisible to the update check); install its setup (`gh release download`, SHA256 against
`SHA256SUMS.txt`) only with the owner's authorization, check, then `--draft=false --latest`. Something wrong → fix
and ask: new number or the tag moved.
