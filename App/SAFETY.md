# ReconSpace Safety Model — 1.8

## Two separate parts

**The audit only reads.** Scanning, hashing, reports and benchmark checks never change the PC. The safety tests enforce this for every module except the ones named below.

**Changes are separate and opt-in.** They happen only after you select items and confirm, one change at a time:

| Module | What it may change |
|---|---|
| `runner.py` | Move files to the Recycle Bin. Empty the Recycle Bin, with its own confirmation |
| `debloat.py` | The privacy and ads registry values listed in that file |
| `maintenance.py` | Flush DNS, trim memory, restart Explorer or Search, TRIM the system SSD |
| `startup.py` | Task Manager's on/off switch for startup items. Entries are never deleted |
| `apps.py` | Start an app's own uninstaller, or remove a Store app for your account |
| `history.py` | Add a line to ReconSpace's own history file, and a record of what each cleanup moved |
| `restore.py` | Move items of one cleanup from the Recycle Bin back to where they were |
| `closeapps.py` | Ask an open app from the scan to close, as its X button does. It never ends an app by force |
| `localstore.py` | Write ReconSpace's own small files: the items you keep, and the apps it has seen installed |
| `carehost.py` | Start a Defender scan or update, update one app with winget, open a Windows Settings page |
| `actions/` | The registry values, services, hibernation and cleanup listed in the Optimizer |

ReconSpace never prunes Docker, unregisters WSL, deletes restore points, or changes partitions, drivers, permissions or BitLocker.

## What the cleaner refuses

Every cleanup in the app goes through `runner.clean_path`, which refuses:

- Windows, Program Files, boot and recovery folders, and any folder that contains one of them;
- Desktop, Documents, Pictures, Music, Videos and OneDrive, including when moved to another drive;
- credential folders, whole browser profiles, other people's profiles, and the AppData root folders;
- links and junctions, and anything reached through one that leads somewhere protected;
- Git repositories, and anything containing a virtual disk, mailbox or password vault;
- ReconSpace itself and its undo records;
- caches of apps that are running;
- anything on your list of kept items, anything inside it, and any folder around it;
- files Windows would delete permanently: network and removable drives, a disabled Recycle Bin, or files larger than it can hold.

At least one copy of every duplicated file always stays. TEMP and Windows' own temporary folders are emptied, never removed. An item in them is kept when anything inside it, at any depth, was used in the last day.

## Smart Care

Smart Care cleans through the same code. The page sends only item IDs from the scan the server holds, and only cache and temporary folders are selected for you. These rules differ from the list above, or add to it:

- Large, old and duplicate files you tick yourself can be moved out of Downloads, Desktop, Documents, Videos, Pictures and Music. Each file must be unchanged since the scan and still be inside those folders.
- Clearing cookies, browsing history or recent files moves only those named files. Bookmarks and passwords are never touched.
- Nothing is cleaned from Smart Care that Windows could not put in the Recycle Bin.
- App folders come from a fixed list (`data/app-caches.json`). It names caches only, never sign-ins, settings, saved games or databases.
- Leftovers of removed apps and broken shortcuts are never selected for you, and both are checked again right before they move. A shortcut counts as broken only when its drive is a fixed one that is present and Windows clearly answers that the target does not exist.
- Only apps that hold back something in the current scan can be asked to close, and only after you confirm. An app can still ask you to save, or stay open.

## Apps

Removing an app needs its own confirmation. The page sends only an ID; the command always comes from Windows' uninstall list. Windows components and the Store itself are locked. Leftover folders are offered only when they are named exactly after the app, the app is really gone, and no other installed app has a similar name. They go to the Recycle Bin through the same checks as everything else. An uninstall itself cannot be undone.

## Undo

A cleanup can be put back from My Activity until the Recycle Bin is emptied. ReconSpace looks only in your own Recycle Bin, for the items and the minutes that cleanup recorded. It never replaces something that is there now and does not follow a folder that has since become a link. The records name the files that were moved, stay in `%LOCALAPPDATA%\ReconSpace\receipts`, and are dropped once the Recycle Bin is empty. Only the newest 60 are kept.

Each setting change is saved to an undo record before the next one runs. Undo restores the original value and type, or removes a value that did not exist. It refuses records that were edited, and targets ReconSpace does not manage. Windows update cleanup (DISM) and emptying the Recycle Bin cannot be undone.

## Dashboard

The dashboard listens on this PC only, needs a random session token, refuses other host names, and limits changes to the routes listed in `tests/test_safety_v03.py`.

## Observation can still have side effects

A nominally read-only scanner can still create I/O, hydrate cloud files, lock stateful files, or overload a live system. ReconSpace therefore:

- never follows directory junctions/reparse points;
- metadata-counts cloud/offline/reparse regular files but does not content-hash them;
- skips VM/forensic/dump formats during duplicate hashing by default;
- allows stateful hashing only through explicit expert opt-in;
- uses bounded candidate pools and retained top-N tables;
- checks cancellation during large directory enumeration and duplicate hashing;
- never changes ACLs to bypass access denial, and asks for administrator rights only when you press the button for it;
- reports access and collector coverage gaps.

## Rule-pack boundary

Rule packs are validated JSON metadata. They may describe match conditions and explanatory recommendations, but cannot contain commands, scripts, action types, executables, Registry operations, deletion paths, or dynamic code.

The rule engine does not use `eval`, `exec`, compilation, imports, subprocesses, PowerShell, or shell commands. Rule files can only create findings.

A 1 MiB file-candidate retention floor prevents a custom rule from forcing millions of tiny-file records into memory. If the 10,000-candidate bound is reached, omissions are reported.

## Protected/keep paths

`--keep` does not hide a path or skip analysis. It:

- leaves findings visible;
- records which keep path matched;
- preserves the pre-policy reclaim estimate as evidence;
- sets counted reclaimable bytes to zero;
- downgrades `probably_safe_cleanup` to `manual_review`;
- raises low risk to medium.

This prevents an intentional lab, evidence store, backup, or project area from inflating cleanup totals while preserving audit visibility.

## Windows collector boundary

Outside `actions/`, `windows_collectors.py` is the only module that launches other programs. Calls use fixed argument arrays and `shell=False`.

Permitted operations are inventory/query forms such as:

- Registry reads;
- CIM/Get-* queries;
- Authenticode and ACL reads;
- Docker disk-usage/list queries;
- WSL distribution listing;
- VSS shadow-storage listing;
- DISM component-store analysis;
- NTFS/USN status queries;
- Hyper-V/VirtualBox inventory;
- physical disk/storage reliability queries.

`mft.py` opens a hard disk read-only to read its file table. It needs administrator rights and never writes.

Mutating forms are rejected by regression tests.

## Dashboard boundary

- listens on `127.0.0.1` only;
- generates a random per-process token;
- requires the token on API calls;
- removes the token from the visible URL after initialization;
- uses no-store, no-referrer, no-sniff, and Content Security Policy headers;
- validates root/exclusion options;
- changes the PC only through the routes listed in `tests/test_safety_v03.py`.

Cancellation changes only in-memory scan control state.

## Static HTML boundary

Static HTML export:

- is generated only to an explicitly supplied path;
- contains no active scripts or network calls;
- HTML-escapes report content;
- declares a restrictive CSP;
- contains no action controls.

## Export and privacy boundary

ReconSpace writes reports only when the user explicitly supplies a destination. It keeps undo records and a history of its own changes in `%LOCALAPPDATA%\ReconSpace`, and creates no telemetry, scheduled task, service, startup entry, or cloud upload.

Redaction is best-effort. It does not prove anonymity. Filenames, project names, hashes, free-form evidence, and uncommon secret formats can remain sensitive. Review redacted copies manually.

## Approval plan boundary

Plans contain explanation, evidence, risk, estimated impact, and supported management guidance. Every item remains `PENDING_REVIEW`; execution remains `NONE`. Plans are not scripts and contain no cleanup commands.

## Elevation

ReconSpace asks Windows for administrator rights only when you press the button for it. Elevation improves read coverage and unlocks changes that need it. Compare normal-user and elevated reports rather than treating one as automatically authoritative.

## Adding new actions

A new action belongs in one of the modules above, behind a listed route, with its own confirmation, a fixed list of targets, and an undo or the Recycle Bin. It must not weaken the audit's read-only rule.
