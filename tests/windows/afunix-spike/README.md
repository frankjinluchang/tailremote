# Windows AF_UNIX admin-channel ACL proof (`tests/windows/afunix-spike`)

Self-contained Windows C++20/Winsock proof for the R2 property of the AF_UNIX
local-admin design: **other local users cannot reach the admin socket; the
authorized interactive user can.**

It is the CI/VM gate before the tracked Windows host implementation. There is
no local-key, HTTP product code, or `windows/**` dependency here.

## What it proves

The program creates a test tree (under `%ProgramData%` when elevated, else
`%TEMP%`) with protected DACLs mirroring `%ProgramData%\TailRemote\`:

- `run/` (private socket dir): `D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;<authorized SID>)`
- `open/` (control): same + `(A;OICI;0x1200a9;;;AU)` (Authenticated Users read/execute)
- `bin/` (AU RX child exe), `results/` (AU FA child result files)

Then it checks, printing `PASS`/`FAIL`/`SKIP`/`INFO` with exact Win32/Winsock
codes and OS build:

- directory DACL is protected, owner trusted, write only to
  SYSTEM/Administrators/authorized SID; authorized user has write;
- bound socket is a reparse point tagged `IO_REPARSE_TAG_AF_UNIX` (`0x80000023`);
- current user completes `GET /api/spike` over HTTP/1.1 on the socket;
- live socket: probe connect succeeds, duplicate `bind` fails, HTTP still works;
- stale socket: listener closed, file remains, probe connect fails, path still
  tagged AF_UNIX, `DeleteFileW` removes it, re-bind + HTTP works;
- regular file / directory / symlink at the path are not treated as sockets;
  `bind` over a regular file fails and leaves the file intact;
- `open/` socket (AU RX only): no untrusted write ACE; authorized user still
  gets HTTP;
- **two-account test** (elevated): an authorized standard user child connects
  and gets HTTP 200; a second standard user child is denied connect and bind
  (expected `WSAEACCES` = 10013), denied delete-socket, create file/dir,
  list dir, remove an empty subdir, and delete the RX-only socket (expected
  `ERROR_ACCESS_DENIED` = 5), and denied replace/remove-private-dir (any
  non-zero code); afterwards the private socket/dir still exist and serve HTTP.

Optional/informational (never a security boundary): `SIO_AF_UNIX_GETPEERPID`
feature detection, socket DACL query via `GetNamedSecurityInfoW`, post-bind
`SetNamedSecurityInfoW`, and delete-while-open behavior.

Exit code is 0 only when `fail == 0`. `--require-multi-user` turns a skipped
multi-user run into a FAIL.

## Files

- `afunix_acl_spike.cpp` — the proof program (MSVC C++20; links ws2_32,
  advapi32, netapi32, shell32, ole32, bcrypt via `#pragma comment`).
- `run-spike.ps1` — CI-ready build + run wrapper (vswhere/vcvars64 + `cl`).
- `inspect-acl.ps1` — OS build, identity, local users, `Get-Acl`/`icacls`,
  reparse-point dump.
- `artifacts/` (generated, git-ignored) — logs and dumps for CI upload.
- `build/` (generated, git-ignored) — exe and obj.

## CI command (GitHub `windows-latest`, elevated)

```powershell
./tests/windows/afunix-spike/run-spike.ps1 -Build -AutoUsers -RequireMultiUser -Keep
```

The workflow (`.github/workflows/afunix-acl.yml`) runs the script from the
repo root with `shell: pwsh`. It should upload the top-level
`tests/windows/afunix-spike/spike-*.log` and the
`tests/windows/afunix-spike/artifacts/` directory. `-AutoUsers` creates two temporary
standard local users (`TrSpike<random>`, random in-process passwords) and
removes them on exit; the wrapper also removes any newly created `TrSpike*`
account left behind on crash. No passwords are hardcoded, and manual
`-AuthorizedPassword`/`-SecondPassword` values are redacted from the printed
command line and `summary.txt`. The runner must be elevated; the script fails
with exit code 2 and a clear message if not.

### Predictable artifact paths

| Path | Contents |
| --- | --- |
| `tests/windows/afunix-spike/spike-<timestamp>.log` | primary log: program stdout + stderr (+ `ERROR:` lines) |
| `tests/windows/afunix-spike/artifacts/spike.log` | mirror of the primary log (fixed path) |
| `tests/windows/afunix-spike/artifacts/build.log` | `cl` build output (when `-Build`) |
| `tests/windows/afunix-spike/artifacts/build.cmd` | generated vcvars+cl batch used by `-Build` |
| `tests/windows/afunix-spike/artifacts/inspect-acl.txt` | ACL/reparse dump of the kept work dir (when `-Keep`) |
| `tests/windows/afunix-spike/artifacts/summary.txt` | timestamp, OS, elevation, args, exit code, kept path, error |
| `tests/windows/afunix-spike/build/afunix_acl_spike.exe` | built executable |
| `C:\ProgramData\TailRemoteAfunixSpike-<pid>` | kept work dir when elevated and `-Keep` (path also in `spike.log`/`summary.txt`; `%TEMP%\...` if not elevated) |

The script prints `ARTIFACTS_DIR=`, `LOG_PATH=`, `ARTIFACTS_LOG_PATH=`,
`BUILD_LOG_PATH=`, `INSPECT_PATH=`, `SUMMARY_PATH=`, `KEPT_PATH=`,
`EXIT_CODE=` at the end.

## Local two-account VM

Run from an **elevated** PowerShell; the second account must be a standard
non-admin local user (use a throwaway VM, not a production machine):

```powershell
cd tests\windows\afunix-spike
.\run-spike.ps1 -Build -AuthorizedUser truser1 -AuthorizedPassword '<pw1>' `
                -SecondUser truser2 -SecondPassword '<pw2>' -RequireMultiUser -Keep
```

Or build manually and run:

```bat
cl /nologo /std:c++20 /EHsc /W4 /DUNICODE /D_UNICODE afunix_acl_spike.cpp /Fe:afunix_acl_spike.exe
afunix_acl_spike.exe --authorized-user truser1 --authorized-password "<pw1>" ^
                     --second-user truser2 --second-password "<pw2>" --require-multi-user --keep
```

Without `-AutoUsers`/`-RequireMultiUser`, a non-elevated run performs the
single-user checks and skips the two-account tests (`SKIP`).

Inspect a kept run:

```powershell
.\inspect-acl.ps1 -BaseDir 'C:\ProgramData\TailRemoteAfunixSpike-<pid>'
```

Client demo against a running listener:

```powershell
.\run-spike.ps1 -ExePath .\build\afunix_acl_spike.exe -ClientGet 'C:\ProgramData\TailRemoteAfunixSpike-<pid>\run\admin-17581.sock'
```

## Flags

`run-spike.ps1`: `-Build`, `-ExePath`, `-AutoUsers`, `-RequireMultiUser`,
`-SkipMultiUser`, `-Keep`, `-Dir <base>`, `-AuthorizedUser/-AuthorizedPassword`,
`-SecondUser/-SecondPassword`, `-ClientGet <socket>`, `-LogPath`,
`-ArtifactsDir`, `-TimeoutSeconds` (default 900; timeout exit code 124).

`afunix_acl_spike.exe`: `--auto-users`, `--require-multi-user`,
`--skip-multi-user`, `--authorized-user/--authorized-password`,
`--second-user/--second-password`, `--dir`, `--keep`, `--client-get`,
`--child http|probe ...` (internal).

## Notes and caveats

- Requires Windows 10 1803+ (build 17134) or Windows Server 2019+; AF_UNIX is
  unavailable on older builds (the program fails early with a clear error).
- The spike does **not** require `SIO_AF_UNIX_GETPEERPID`, socket DACL query,
  or delete-while-open to succeed: unavailable/optional results are INFO/SKIP
  and cannot fail the gate. If the socket DACL query succeeds and shows an
  untrusted write ACE or no authorized-user write, that is a real FAIL; the
  two-account test is authoritative.
- Temporary-user profiles under `C:\Users\TrSpike*` are not deleted (accounts
  are); CI runners are ephemeral. Use a throwaway VM for manual runs.
- `--dir` re-applies the protected base DACL to that directory and removes it
  at the end unless `--keep`; pass a new/empty directory.
- No MSVC is available in the Linux development workspace; this directory is
  compiled and run by the Windows CI job / a Windows VM.
