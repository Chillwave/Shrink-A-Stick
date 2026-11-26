# Shrink-a-Stick

A single-purpose Windows PowerShell GUI utility that shrinks a **FAT32 or NTFS USB drive in place** — down to its used data plus a chosen amount of headroom — so a master imaging stick will fit onto smaller-capacity duplication media.

The shrink runs entirely at the **block (sector) level** and never opens a file on the target media. On endpoints where Microsoft Defender's ASR rule *"Block abuse of exploited vulnerable signed drivers"* is enabled, this lets you resize imaging media that happens to contain a blocklisted signed driver without the rule firing on file access.

> ⚠️ **No backup is made.** The in-place shrink rewrites the file system and partition table on the stick directly. If the master is irreplaceable, make a hardware-duplicated copy **before** running this.

---

## Features

- In-place FAT32 shrink implemented from scratch (move clusters out of the tail, rewrite FAT chains, directory entries, FSInfo, boot sector + backup, then the partition entry) — no third-party tools.
- NTFS shrink via Windows' own `Resize-Partition`.
- Read-only `chkdsk` validation after every shrink.
- Only lists disks on the USB bus; internal/system disks are never shown or selectable.
- Self-elevating: relaunches as administrator and retries if the UAC prompt is cancelled.
- Windows AutoPlay is paused during a run and restored on exit.
- Per-day logging.

## Requirements

- Windows 10/11 with Windows PowerShell 5.1 (uses WinForms + Storage cmdlets).
- Administrator (or LAPS) credentials on the workstation.
- A USB stick formatted FAT32 or NTFS, on a native USB port.

## Usage

1. Save `Shrink-a-Stick_v2.1.1.ps1` locally (it must run from a saved `.ps1` so it can relaunch elevated).
2. Right-click → **Run with PowerShell**, and approve the elevation prompt.
3. Select the USB stick from the drop-down (**Refresh** if it isn't listed).
4. Click **Scan** to read its layout — disk, model, serial, partition style, file system, size, used, and free.
5. Set **Headroom (GB)** (default `2`). The new size is `used + ~256 MB overhead + headroom`, rounded up to the next whole GB.
6. Click **Shrink this stick (in place)** and confirm.

On success the banner turns green and the status reads `DONE - shrunk to X GB and chkdsk-clean`.

> If a drive never appears even after **Refresh**, it may be behind a USB-SATA adapter that reports as SATA/SCSI rather than USB. Only disks on the USB bus are listed.

## Logs

```text
%ProgramData%\Shrink-a-Stick\Logs\Shrink-a-Stick_yyyyMMdd.log
```

Captures scan activity, the shrink steps, `chkdsk` results, and errors. The **Open log folder** button opens this folder.

## Limitations

- FAT32 and NTFS only.
- USB-bus disks only; no internal or system disks.
- No software backup is made, and the tool cannot protect against hardware failure.
- Administrator rights required; must run from a saved `.ps1`.

## How the FAT32 shrink works

The partition is locked and dismounted, then:

1. Every used cluster sitting past the new end is copied down into free clusters below it (writes only into free space, so the old layout stays valid until the metadata is rewritten).
2. The FAT is rebuilt — moved entries land at their new indices and chains are remapped — and written to all FAT copies.
3. Directory entries whose starting cluster moved are repointed (the directory tree is walked from the root).
4. FSInfo (main + backup) and the boot sector (main + backup) are updated with the new totals.
5. The partition entry is shrunk via `IOCTL_DISK_SET_DRIVE_LAYOUT_EX` (MBR and GPT).

The FAT itself keeps its original size (a slightly oversized FAT is valid), so the data area never shifts.

## Disclaimer

Repartitioning tools can destroy data. This utility modifies partition tables and file-system structures on the selected device. Use at your own risk, confirm the target carefully, and keep a backup of anything you can't afford to lose.

## License

MIT (see `LICENSE`).
