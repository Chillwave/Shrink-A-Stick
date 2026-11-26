<#
    Shrink-a-Stick  -  Shrink-a-Stick_v2.1.1.ps1
    Version 2.1.1  (2026-11-19)

    SHRINK A STICK (in place)
        Pick / plug in the good imaging stick, scan it, shrink the FAT32 volume and
        partition down to data + headroom. Clusters past the new end are moved down;
        the FAT, directory entries and boot sector are rewritten; the partition is
        shrunk. Verified with a read-only chkdsk. Nothing is copied off the stick.

    Needs admin. If started without it, it asks for elevation and lets you retry.
    Logs: %ProgramData%\Shrink-a-Stick\Logs

#>

$Version = '2.1.1'
$AppName = 'Shrink-a-Stick'

Add-Type -AssemblyName System.Windows.Forms, System.Drawing
[Windows.Forms.Application]::EnableVisualStyles()

# ======================================================================
#  Permissions: relaunch elevated, retry if the UAC prompt is cancelled
# ======================================================================
function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    (New-Object Security.Principal.WindowsPrincipal $id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}
if (-not (Test-Admin)) {
    if (-not $PSCommandPath) {
        [void][Windows.Forms.MessageBox]::Show("Run this from a saved .ps1 file - it has to relaunch itself as administrator.", $AppName, 'OK', 'Error')
        exit 1
    }
    $exe = (Get-Process -Id $PID).Path
    while ($true) {
        try {
            Start-Process -FilePath $exe -Verb RunAs -ErrorAction Stop -ArgumentList @(
                '-NoProfile', '-ExecutionPolicy', 'Bypass', '-STA', '-File', "`"$PSCommandPath`"")
            exit 0
        } catch {
            $msg = "Administrator rights are needed to repartition, shrink and verify USB drives.`n`n" +
                   "The permission prompt was cancelled or failed:`n$($_.Exception.Message)`n`n" +
                   "Retry  = show the prompt again (use admin / LAPS credentials)`nCancel = quit"
            $r = [Windows.Forms.MessageBox]::Show($msg, "$AppName - permissions", 'RetryCancel', 'Warning')
            if ($r -ne [Windows.Forms.DialogResult]::Retry) { exit 1 }
        }
    }
}

# ======================================================================
#  Settings
# ======================================================================
$Base        = Join-Path $env:ProgramData 'Shrink-a-Stick'
$LogDir      = Join-Path $Base 'Logs'
[void][IO.Directory]::CreateDirectory($Base)
[void][IO.Directory]::CreateDirectory($LogDir)
$LogFile = Join-Path $LogDir ('Shrink-a-Stick_{0:yyyyMMdd}.log' -f (Get-Date))

if (-not ('VezdFat' -as [type])) {
Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Threading;
using System.Text;
using System.Collections.Generic;
using System.Collections.Concurrent;
using Microsoft.Win32.SafeHandles;

public static class VezdIO
{
    public static long Done;
    public static long Total;
    public static volatile bool Cancel;
    const int BUF = 4 * 1024 * 1024;

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr sa, uint disposition, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool ReadFile(SafeFileHandle h, IntPtr buffer, uint toRead, out uint read, IntPtr overlapped);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr VirtualAlloc(IntPtr addr, UIntPtr size, uint type, uint protect);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool VirtualFree(IntPtr addr, UIntPtr size, uint type);

    static string Hex(byte[] h) { return BitConverter.ToString(h).Replace("-", ""); }

    // Copies src -> dst (write-through) and returns the SHA-256 of what was read.
    public static string CopyHash(string src, string dst)
    {
        byte[] b = new byte[BUF];
        using (SHA256 sha = SHA256.Create())
        using (FileStream i = new FileStream(src, FileMode.Open, FileAccess.Read, FileShare.Read, BUF, FileOptions.SequentialScan))
        using (FileStream o = new FileStream(dst, FileMode.Create, FileAccess.Write, FileShare.None, BUF, FileOptions.WriteThrough))
        {
            int n;
            while ((n = i.Read(b, 0, BUF)) > 0)
            {
                if (Cancel) throw new OperationCanceledException("Cancelled by user.");
                sha.TransformBlock(b, 0, n, null, 0);
                o.Write(b, 0, n);
                Interlocked.Add(ref Done, (long)n);
            }
            sha.TransformFinalBlock(b, 0, 0);
            o.Flush(true);
            return Hex(sha.Hash);
        }
    }

    // SHA-256 of a file read with FILE_FLAG_NO_BUFFERING, so the data comes from the device, not RAM.
    public static string HashUnbuffered(string path)
    {
        string p = path.StartsWith(@"\\?\") ? path : @"\\?\" + path;
        using (SafeFileHandle h = CreateFileW(p, 0x80000000, 0x3, IntPtr.Zero, 3, 0x20000000 | 0x08000000, IntPtr.Zero))
        {
            if (h.IsInvalid) throw new IOException("Cannot open (error " + Marshal.GetLastWin32Error() + "): " + path);
            IntPtr buf = VirtualAlloc(IntPtr.Zero, new UIntPtr((uint)BUF), 0x3000, 0x04);
            if (buf == IntPtr.Zero) throw new OutOfMemoryException("VirtualAlloc failed");
            try
            {
                byte[] mb = new byte[BUF];
                using (SHA256 sha = SHA256.Create())
                {
                    while (true)
                    {
                        if (Cancel) throw new OperationCanceledException("Cancelled by user.");
                        uint n;
                        if (!ReadFile(h, buf, (uint)BUF, out n, IntPtr.Zero))
                            throw new IOException("Read error " + Marshal.GetLastWin32Error() + " on " + path + " (bad or failing flash?)");
                        if (n == 0) break;
                        Marshal.Copy(buf, mb, 0, (int)n);
                        sha.TransformBlock(mb, 0, (int)n, null, 0);
                        Interlocked.Add(ref Done, (long)n);
                        if (n < BUF) break;   // short read = end of file
                    }
                    sha.TransformFinalBlock(mb, 0, 0);
                    return Hex(sha.Hash);
                }
            }
            finally { VirtualFree(buf, UIntPtr.Zero, 0x8000); }
        }
    }
}

// In-place FAT32 shrink (what AOMEI / GParted do): lock + dismount the volume, move every
// used cluster that sits past the new end into free clusters below it, rewrite the FAT
// chains and directory entries that point at moved clusters, update FSInfo + the boot
// sector (and its backup), then shrink the partition entry with IOCTL_DISK_SET_DRIVE_LAYOUT_EX.
// The FAT itself keeps its size (a slightly oversized FAT is valid), so the data area never shifts.
public static class VezdFat
{
    public static ConcurrentQueue<string> Msgs = new ConcurrentQueue<string>();
    static void Say(string s) { Msgs.Enqueue(s); }
    const int BUF = 4 * 1024 * 1024;
    const uint M = 0x0FFFFFFF;

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern SafeFileHandle CreateFileW(string n, uint a, uint s, IntPtr sa, uint d, uint f, IntPtr t);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool ReadFile(SafeFileHandle h, IntPtr b, uint n, out uint r, IntPtr o);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool WriteFile(SafeFileHandle h, IntPtr b, uint n, out uint w, IntPtr o);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool SetFilePointerEx(SafeFileHandle h, long dist, out long np, uint method);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool DeviceIoControl(SafeFileHandle h, uint code, IntPtr inb, uint ins, IntPtr outb, uint outs, out uint ret, IntPtr o);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr VirtualAlloc(IntPtr addr, UIntPtr size, uint type, uint protect);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool VirtualFree(IntPtr addr, UIntPtr size, uint type);

    static SafeFileHandle H;
    static IntPtr B;

    static IOException W(string what) { return new IOException(what + " failed (Win32 error " + Marshal.GetLastWin32Error() + ")"); }
    static void ReadAt(long off, int len)
    {
        long np; uint n;
        if (!SetFilePointerEx(H, off, out np, 0)) throw W("Seek to " + off);
        if (!ReadFile(H, B, (uint)len, out n, IntPtr.Zero) || n != (uint)len) throw W("Read at " + off);
    }
    static void WriteAt(long off, int len)
    {
        long np; uint n;
        if (!SetFilePointerEx(H, off, out np, 0)) throw W("Seek to " + off);
        if (!WriteFile(H, B, (uint)len, out n, IntPtr.Zero) || n != (uint)len) throw W("Write at " + off);
    }
    static byte[] Get(long off, long len)
    {
        byte[] r = new byte[len]; long done = 0;
        while (done < len) { int c = (int)Math.Min(BUF, len - done); ReadAt(off + done, c); Marshal.Copy(B, r, (int)done, c); done += c; }
        return r;
    }
    static void Put(long off, byte[] data)
    {
        long done = 0;
        while (done < data.Length) { int c = (int)Math.Min(BUF, data.Length - done); Marshal.Copy(data, (int)done, B, c); WriteAt(off + done, c); done += c; }
    }
    static uint U32(byte[] b, int o) { return BitConverter.ToUInt32(b, o); }
    static void P32(byte[] b, int o, uint v) { Buffer.BlockCopy(BitConverter.GetBytes(v), 0, b, o, 4); }
    static void P16(byte[] b, int o, ushort v) { Buffer.BlockCopy(BitConverter.GetBytes(v), 0, b, o, 2); }

    public static string Shrink(string letter, int disk, long partOffset, long newBytes)
    {
        string vpath = @"\\.\" + letter.Substring(0, 1) + ":";
        B = VirtualAlloc(IntPtr.Zero, new UIntPtr((uint)BUF), 0x3000, 0x04);
        if (B == IntPtr.Zero) throw new OutOfMemoryException("VirtualAlloc failed");
        H = CreateFileW(vpath, 0xC0000000, 0x3, IntPtr.Zero, 3, 0x20000000 | 0x80000000, IntPtr.Zero);
        try
        {
            if (H.IsInvalid) throw W("Open " + vpath);
            uint ret; bool locked = false;
            for (int i = 0; i < 20 && !locked; i++)
            {
                locked = DeviceIoControl(H, 0x00090018, IntPtr.Zero, 0, IntPtr.Zero, 0, out ret, IntPtr.Zero);
                if (!locked) Thread.Sleep(500);
            }
            if (!locked) throw new IOException("Could not lock " + letter + ": - something has files open on it (Explorer window, command prompt, antivirus scan). Close it and retry.");
            if (!DeviceIoControl(H, 0x00090020, IntPtr.Zero, 0, IntPtr.Zero, 0, out ret, IntPtr.Zero)) throw W("Dismount");
            Say("  Volume " + letter + ": locked and dismounted");
            try
            {
                // ---- boot sector / BPB
                byte[] bs = Get(0, 4096);
                int bps = BitConverter.ToUInt16(bs, 11), spc = bs[13], rsvd = BitConverter.ToUInt16(bs, 14), nfats = bs[16];
                uint tot16 = BitConverter.ToUInt16(bs, 19), fsz16 = BitConverter.ToUInt16(bs, 22);
                uint tot = U32(bs, 32), fatsz = U32(bs, 36), root = U32(bs, 44);
                int fsinfo = BitConverter.ToUInt16(bs, 48), bk = BitConverter.ToUInt16(bs, 50);
                if (bs[510] != 0x55 || bs[511] != 0xAA || tot16 != 0 || fsz16 != 0 || Encoding.ASCII.GetString(bs, 82, 8) != "FAT32   ")
                    throw new InvalidDataException("Not a FAT32 boot sector - nothing was changed.");
                if (bps < 512 || bps > 4096 || spc == 0 || nfats < 1 || fatsz == 0) throw new InvalidDataException("Odd BPB values - nothing was changed.");
                long cb = (long)bps * spc;
                long fds = rsvd + (long)nfats * fatsz;
                uint count = (uint)((tot - fds) / spc), max = count + 1;
                if (newBytes % bps != 0) throw new ArgumentException("New size is not a multiple of the sector size.");
                long newTotL = newBytes / bps;
                if (newTotL >= tot) throw new ArgumentException("New size is not smaller than the current file system - nothing to do.");
                uint newTot = (uint)newTotL;
                uint newCount = (uint)((newTot - fds) / spc), newMax = newCount + 1;
                if (newTot <= fds || newCount < 65525) throw new ArgumentException("New size is too small for FAT32.");
                Func<uint, long> Off = c => (fds + (long)(c - 2) * spc) * bps;

                // ---- FAT (read the active copy)
                long fatOff = (long)rsvd * bps;
                int active = ((bs[40] & 0x80) != 0) ? (bs[40] & 0x0F) : 0;
                byte[] fb = Get(fatOff + (long)active * fatsz * bps, (long)fatsz * bps);
                long entries = fb.Length / 4;
                if (entries < (long)max + 1) throw new InvalidDataException("FAT is smaller than the cluster count - nothing was changed.");
                uint[] fat = new uint[entries];
                Buffer.BlockCopy(fb, 0, fat, 0, fb.Length);

                uint used = 0, high = 0;
                for (uint c = 2; c <= max; c++) { uint x = fat[c] & M; if (x != 0 && x != 0x0FFFFFF7) { used++; if (c > newMax) high++; } }
                Say(string.Format("  FAT32: {0:N0} clusters of {1} KB, {2:N0} used ({3:N2} GB)", count, cb / 1024, used, used * (double)cb / 1073741824));
                Say(string.Format("  New end: cluster {0:N0}. {1:N0} used clusters ({2:N2} GB) sit past it and will be moved", newMax, high, high * (double)cb / 1073741824));
                if (used > newCount) throw new IOException("Not enough room: the data needs more clusters than the new size has. Nothing was changed.");

                // ---- plan moves: each used cluster past newMax -> lowest free cluster
                uint[] map = new uint[(long)max + 1];
                uint[] nf = (uint[])fat.Clone();
                uint fr = 2;
                for (uint c = newMax + 1; c <= max; c++)
                {
                    uint x = fat[c] & M;
                    if (x == 0 || x == 0x0FFFFFF7) continue;
                    while (fr <= newMax && (nf[fr] & M) != 0) fr++;
                    if (fr > newMax) throw new IOException("Ran out of free clusters while planning. Nothing was changed.");
                    map[c] = fr; nf[fr] = M; fr++;
                }

                // ---- 1. copy data (only writes into free clusters, so the old layout stays valid)
                VezdIO.Total = (long)high * cb; VezdIO.Done = 0;
                int maxRun = (int)Math.Max(1, BUF / cb);
                uint cc = newMax + 1;
                while (cc <= max)
                {
                    if (map[cc] == 0) { cc++; continue; }
                    if (VezdIO.Cancel) throw new OperationCanceledException("Cancelled by user (stick unchanged - only free space was written).");
                    uint s = cc, t = map[cc]; int run = 1;
                    while (run < maxRun && (long)s + run <= max && map[s + run] == t + run) run++;
                    int len = (int)(run * cb);
                    ReadAt(Off(s), len); WriteAt(Off(t), len);
                    Interlocked.Add(ref VezdIO.Done, len);
                    cc = s + (uint)run;
                }
                Say("  Data moved");

                // ---- 2. new FAT: moved entries land at their new index, links into moved clusters are remapped
                for (uint i = 2; i <= max; i++)
                {
                    uint raw = fat[i], x = raw & M;
                    if (x == 0) continue;
                    uint tg = i;
                    if (i > newMax) { if (map[i] == 0) continue; tg = map[i]; }
                    uint nx = x;
                    if (x >= 2 && x <= max && map[x] != 0) nx = map[x];
                    nf[tg] = (raw & 0xF0000000) | nx;
                }
                for (long i = (long)newMax + 1; i < entries; i++) nf[i] = 0;
                byte[] nfb = new byte[fb.Length];
                Buffer.BlockCopy(nf, 0, nfb, 0, nfb.Length);
                for (int k = 0; k < nfats; k++) Put(fatOff + (long)k * fatsz * bps, nfb);
                Say("  FAT rewritten (" + nfats + " copies)");

                // ---- 3. directory entries that start in a moved cluster
                uint newRoot = (root >= 2 && root <= max && map[root] != 0) ? map[root] : root;
                int fixedN = 0, dirsN = 0;
                Dictionary<uint, bool> seen = new Dictionary<uint, bool>();   // mscorlib only (no System.Core needed)
                Stack<uint> todo = new Stack<uint>();
                todo.Push(newRoot);
                while (todo.Count > 0)
                {
                    uint c = todo.Pop(); dirsN++;
                    while (c >= 2 && c <= newMax && !seen.ContainsKey(c))
                    {
                        seen[c] = true;
                        byte[] cl = Get(Off(c), cb);
                        bool dirty = false, end = false;
                        for (int o = 0; o < cl.Length; o += 32)
                        {
                            byte b0 = cl[o];
                            if (b0 == 0) { end = true; break; }
                            if (b0 == 0xE5) continue;
                            byte at = cl[o + 11];
                            if ((at & 0x0F) == 0x0F) continue;              // long-name entry
                            uint ec = ((uint)BitConverter.ToUInt16(cl, o + 20) << 16) | BitConverter.ToUInt16(cl, o + 26);
                            uint nec = ec;
                            if (ec >= 2 && ec <= max && map[ec] != 0)
                            {
                                nec = map[ec];
                                P16(cl, o + 20, (ushort)(nec >> 16)); P16(cl, o + 26, (ushort)(nec & 0xFFFF));
                                dirty = true; fixedN++;
                            }
                            if ((at & 0x10) != 0 && (at & 0x08) == 0 && b0 != 0x2E && nec >= 2) todo.Push(nec);
                        }
                        if (dirty) Put(Off(c), cl);
                        if (end) break;
                        uint nx = nf[c] & M;
                        if (nx >= 0x0FFFFFF8) break;
                        c = nx;
                    }
                }
                Say(string.Format("  Directories walked: {0:N0}, entries repointed: {1:N0}", dirsN, fixedN));

                // ---- 4. FSInfo (main + backup)
                uint free = newCount - used;
                foreach (int sec in new int[] { fsinfo, bk > 0 ? bk + fsinfo : -1 })
                {
                    if (sec <= 0 || sec >= rsvd) continue;
                    byte[] fi = Get((long)sec * bps, bps);
                    if (U32(fi, 0) == 0x41615252 && U32(fi, 484) == 0x61417272)
                    { P32(fi, 488, free); P32(fi, 492, 0xFFFFFFFF); Put((long)sec * bps, fi); }
                }

                // ---- 5. boot sector + backup: new total sectors, maybe new root cluster
                List<int> bsecs = new List<int>(); bsecs.Add(0);
                if (bk > 0 && bk < rsvd) bsecs.Add(bk);
                foreach (int sec in bsecs)
                {
                    byte[] b = Get((long)sec * bps, bps);
                    if (b[510] != 0x55 || b[511] != 0xAA) continue;
                    P32(b, 32, newTot); P32(b, 44, newRoot);
                    Put((long)sec * bps, b);
                }
                Say(string.Format("  Boot sector updated: {0:N0} sectors ({1:N2} GB), free {2:N2} GB", newTot, newTot * (double)bps / 1073741824, free * (double)cb / 1073741824));

                // ---- 6. partition entry
                SetPartitionLength(disk, partOffset, (long)newTot * bps);
                Say("  Partition table updated");
                return string.Format("Shrunk in place: moved {0:N0} clusters, {1:N0} entries repointed, file system now {2:N2} GB", high, fixedN, newTot * (double)bps / 1073741824);
            }
            finally
            {
                DeviceIoControl(H, 0x0009001C, IntPtr.Zero, 0, IntPtr.Zero, 0, out ret, IntPtr.Zero);
            }
        }
        finally
        {
            if (H != null) H.Dispose();
            VirtualFree(B, UIntPtr.Zero, 0x8000);
        }
    }

    // DRIVE_LAYOUT_INFORMATION_EX: 48-byte header, then PARTITION_INFORMATION_EX entries of 144 bytes
    // (StartingOffset @8, PartitionLength @16, RewritePartition @28). Works for MBR and GPT.
    static void SetPartitionLength(int disk, long partOffset, long newLen)
    {
        using (SafeFileHandle d = CreateFileW(@"\\.\PhysicalDrive" + disk, 0xC0000000, 0x3, IntPtr.Zero, 3, 0, IntPtr.Zero))
        {
            if (d.IsInvalid) throw W("Open PhysicalDrive" + disk);
            int size = 48 + 144 * 128;
            IntPtr p = Marshal.AllocHGlobal(size);
            try
            {
                uint ret;
                if (!DeviceIoControl(d, 0x00070050, IntPtr.Zero, 0, p, (uint)size, out ret, IntPtr.Zero)) throw W("Get drive layout");
                int count = Marshal.ReadInt32(p, 4); bool found = false;
                for (int i = 0; i < count; i++)
                {
                    int e = 48 + i * 144;
                    if (Marshal.ReadInt64(p, e + 8) == partOffset)
                    {
                        long cur = Marshal.ReadInt64(p, e + 16);
                        if (newLen > cur) throw new ArgumentException("New partition length is larger than the current one.");
                        Marshal.WriteInt64(p, e + 16, newLen);
                        Marshal.WriteByte(p, e + 28, 1);
                        found = true;
                    }
                }
                if (!found) throw new IOException("Partition at offset " + partOffset + " not found in the drive layout. The FILE SYSTEM is already shrunk and valid; only the partition entry is still the old size.");
                if (!DeviceIoControl(d, 0x0007C054, p, (uint)(48 + count * 144), IntPtr.Zero, 0, out ret, IntPtr.Zero))
                    throw W("Set drive layout (the FILE SYSTEM is already shrunk and valid; only the partition entry is still the old size)");
                DeviceIoControl(d, 0x00070140, IntPtr.Zero, 0, IntPtr.Zero, 0, out ret, IntPtr.Zero);
            }
            finally { Marshal.FreeHGlobal(p); }
        }
    }
}

'@
}

# ======================================================================
#  Worker (own runspace, so the window never freezes)
# ======================================================================
$WorkerCode = {
    param($Sync, $P)
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'

    function Log([string]$m) { $Sync.Log.Enqueue(('[{0:HH:mm:ss}] {1}' -f (Get-Date), $m)) }
    function Fmt([double]$b) { '{0:N2} GB' -f ($b / 1GB) }
    function Check-Cancel { if ([VezdIO]::Cancel) { throw 'Cancelled by user.' } }
    function DL($part) { $c = [int][char]$part.DriveLetter; if ($c -ge 65) { [char]$c } else { $null } }
    function Phase([string]$name, [long]$total = 0) {
        $Sync.PhaseNum = [int]$Sync.PhaseNum + 1
        [VezdIO]::Done = 0
        $Sync.PhaseTotal = $total; $Sync.Phase = $name; $Sync.Detail = ''
        $sz = if ($total) { " ($(Fmt $total))" } else { '' }
        Log ('== Step {0}/{1}: {2}{3}' -f $Sync.PhaseNum, $Sync.PhaseCount, $name, $sz)
    }
    function Get-SafeDisk([int]$n) {
        $d = Get-Disk -Number $n
        if ("$($d.BusType)" -ne 'USB') { throw "Disk $n is not a USB disk ($($d.BusType)). Refusing." }
        if ($d.IsBoot -or $d.IsSystem) { throw "Disk $n is a boot/system disk. Refusing." }
        $d
    }
    function Get-DataPart([int]$num) {
        $best = $null
        for ($try = 0; $try -lt 12; $try++) {
            foreach ($pt in @(Get-Partition -DiskNumber $num -ErrorAction SilentlyContinue)) {
                $v = $null; try { $v = $pt | Get-Volume -ErrorAction Stop } catch {}
                if ($v -and $v.FileSystem -and (-not $best -or $pt.Size -gt $best.Size)) { $best = $pt }
            }
            if ($best) { break }
            Start-Sleep -Seconds 1
        }
        if (-not $best) { throw "Disk $num has no readable volume (blank, unformatted, or not ready yet)." }
        if (-not (DL $best)) {
            $best | Add-PartitionAccessPath -AssignDriveLetter
            Start-Sleep -Seconds 2
            $best = Get-Partition -DiskNumber $num -PartitionNumber $best.PartitionNumber
            if (-not (DL $best)) { throw "Could not assign a drive letter to disk $num." }
        }
        $best
    }

    # ---------------- scan a stick ----------------
    function Do-Scan {
        $Sync.PhaseCount = 1
        Phase 'Scanning drive'
        $d = Get-SafeDisk $P.Disk
        $pt = Get-DataPart $d.Number
        $L = DL $pt; $v = Get-Volume -DriveLetter $L
        $used = [long]$v.Size - [long]$v.SizeRemaining
        $lines = @(
            ('Disk {0}  {1}  {2}  {3}  serial {4}' -f $d.Number, $d.FriendlyName, (Fmt $d.Size), $d.PartitionStyle, "$($d.SerialNumber)".Trim())
            ('Partition {0}  {1}  {2}:  size {3}  used {4}  free {5}  label ''{6}''{7}' -f `
                $pt.PartitionNumber, $v.FileSystem, $L, (Fmt $pt.Size), (Fmt $used), (Fmt $v.SizeRemaining), $v.FileSystemLabel, $(if ($pt.IsActive) { '  ACTIVE' } else { '' }))
        )
        foreach ($x in @(Get-Partition -DiskNumber $d.Number -ErrorAction SilentlyContinue | Where-Object { $_.PartitionNumber -ne $pt.PartitionNumber })) {
            $lines += ('  (other partition {0}: {1})' -f $x.PartitionNumber, (Fmt $x.Size))
        }
        foreach ($l in $lines) { Log "  $l" }
        $Sync.Result = @{
            Disk = [int]$d.Number; Serial = "$($d.SerialNumber)"; Model = "$($d.FriendlyName)"; DiskBytes = [long]$d.Size
            Style = "$($d.PartitionStyle)"; FS = "$($v.FileSystem)"; Label = "$($v.FileSystemLabel)"
            PartBytes = [long]$pt.Size; UsedBytes = $used; Letter = "$L"; SectorSize = [int]$d.LogicalSectorSize
            Active = [bool]$pt.IsActive; Offset = [long]$pt.Offset; Text = ($lines -join "`r`n")
        }
    }

    # ---------------- in-place shrink ----------------
    function Do-Shrink {
        $Sync.PhaseCount = 3
        $partBytes = [long]$P.PartBytes
        $d = Get-SafeDisk $P.Disk
        if ($P.Serial -and "$($d.SerialNumber)" -ne $P.Serial) { throw "Disk $($P.Disk) serial changed - scan again." }
        $pt = Get-DataPart $d.Number; $L = DL $pt
        $fs = "$((Get-Volume -DriveLetter $L).FileSystem)"
        if ($partBytes -ge [long]$pt.Size) { throw "New size $(Fmt $partBytes) is not smaller than the partition ($(Fmt $pt.Size))." }

        Phase "Shrinking $fs on $($L): in place to $(Fmt $partBytes) (moving data out of the tail)"
        if ($fs -eq 'FAT32') { Log "  $([VezdFat]::Shrink("$L", [int]$d.Number, [long]$pt.Offset, $partBytes))" }
        elseif ($fs -eq 'NTFS') { Resize-Partition -DiskNumber $d.Number -PartitionNumber $pt.PartitionNumber -Size $partBytes; Log '  Resize-Partition OK' }
        else { throw "In-place shrink handles FAT32 and NTFS, not $fs." }

        Phase 'Re-reading the drive'
        try { Update-HostStorageCache } catch {}
        Start-Sleep -Seconds 3
        $pt2 = Get-DataPart $d.Number; $L = DL $pt2
        Log "  Partition is now $(Fmt $pt2.Size), mounted as $($L):"

        Phase "Checking the file system (chkdsk $($L): read-only)"
        $out = & chkdsk.exe "$($L):" 2>&1 | Out-String
        $rc = $LASTEXITCODE
        foreach ($ln in @($out -split "`r?`n" | Where-Object { $_.Trim() } | Select-Object -Last 6)) { Log "  $($ln.Trim())" }
        if ($rc -ne 0) { throw "chkdsk reported problems (exit code $rc)." }
        Log "DONE: disk $($d.Number) shrunk in place to $(Fmt $pt2.Size) and chkdsk-clean. Safe to remove."
        $Sync.Result = @{ Disk = [int]$d.Number; PartBytes = [long]$pt2.Size }
    }

    # ---------------- dispatch ----------------
    try {
        $Sync.PhaseNum = 0
        switch ($P.Kind) {
            'Scan'      { Do-Scan }
            'Shrink'    { Do-Shrink }
        }
        $Sync.Ok = $true
    } catch {
        $ex = $_.Exception; while ($ex.InnerException) { $ex = $ex.InnerException }
        $Sync.Ok = $false; $Sync.Error = $ex.Message
        Log "ERROR: $($ex.Message)"
    } finally {
        $Sync.Running = $false
    }
}

# ======================================================================
#  UI helpers (Familiar look: Segoe UI, dark-blue group headers)
# ======================================================================
$g0 = [Drawing.Graphics]::FromHwnd([IntPtr]::Zero); $Dpi = $g0.DpiX / 96; $g0.Dispose()
function S([double]$n) { [int][Math]::Round($n * $Dpi) }
$fReg   = New-Object Drawing.Font('Segoe UI', 9)
$fBold  = New-Object Drawing.Font('Segoe UI', 9, [Drawing.FontStyle]::Bold)
$fSec   = New-Object Drawing.Font('Segoe UI', 10, [Drawing.FontStyle]::Bold)
$fStage = New-Object Drawing.Font('Segoe UI', 10, [Drawing.FontStyle]::Bold)
$fBan   = New-Object Drawing.Font('Segoe UI', 14, [Drawing.FontStyle]::Bold)
$fMono  = New-Object Drawing.Font('Consolas', 9)
function New-Group([string]$t) {
    $g = New-Object Windows.Forms.GroupBox
    $g.Text = $t; $g.Font = $fSec; $g.ForeColor = [Drawing.Color]::DarkBlue
    $g.AutoSize = $true; $g.AutoSizeMode = 'GrowAndShrink'; $g.Anchor = 'Left,Right,Top'
    $g.Padding = New-Object Windows.Forms.Padding (S 8); $g.Margin = New-Object Windows.Forms.Padding (S 3), (S 4), (S 3), (S 8)
    $g
}
function New-Inner {
    $t = New-Object Windows.Forms.TableLayoutPanel
    $t.Dock = 'Fill'; $t.AutoSize = $true; $t.AutoSizeMode = 'GrowAndShrink'; $t.ColumnCount = 1
    $t.Font = $fReg; $t.ForeColor = [Drawing.Color]::Black
    [void]$t.ColumnStyles.Add((New-Object Windows.Forms.ColumnStyle 'Percent', 100)); $t
}
function New-Flow {
    $p = New-Object Windows.Forms.FlowLayoutPanel
    $p.AutoSize = $true; $p.AutoSizeMode = 'GrowAndShrink'; $p.WrapContents = $true; $p.Dock = 'Fill'
    $p.Margin = New-Object Windows.Forms.Padding 0; $p
}
function Add-To($panel, [object[]]$c) { foreach ($x in $c) { [void]$panel.Controls.Add($x) } }
function New-Label([string]$t, [switch]$Bold, $color) {
    $l = New-Object Windows.Forms.Label
    $l.Text = $t; $l.AutoSize = $true; $l.MaximumSize = New-Object Drawing.Size (S 940), 0
    $l.Margin = New-Object Windows.Forms.Padding (S 3), (S 7), (S 8), (S 3)
    if ($Bold) { $l.Font = $fBold }; if ($color) { $l.ForeColor = $color }; $l
}
function New-Button([string]$t, [int]$w, [switch]$Bold) {
    $b = New-Object Windows.Forms.Button
    $b.Text = $t; $b.Size = New-Object Drawing.Size (S $w), (S 30); $b.UseVisualStyleBackColor = $true
    if ($Bold) { $b.Font = $fBold }; $b
}
function New-Check([string]$t, [bool]$on) {
    $c = New-Object Windows.Forms.CheckBox
    $c.Text = $t; $c.AutoSize = $true; $c.Checked = $on
    $c.Margin = New-Object Windows.Forms.Padding (S 3), (S 6), (S 14), (S 3); $c
}

# ======================================================================
#  Form
# ======================================================================
$f = New-Object Windows.Forms.Form
$f.Text = "$AppName v$Version"; $f.Font = $fReg; $f.AutoScaleMode = 'None'; $f.StartPosition = 'CenterScreen'
$wa = [Windows.Forms.Screen]::PrimaryScreen.WorkingArea
$f.Size = New-Object Drawing.Size ([Math]::Min((S 1000), $wa.Width - 40)), ([Math]::Min((S 840), $wa.Height - 40))
$f.MinimumSize = New-Object Drawing.Size ([Math]::Min((S 760), $wa.Width - 40)), ([Math]::Min((S 600), $wa.Height - 40))

$root = New-Object Windows.Forms.TableLayoutPanel
$root.Dock = 'Fill'; $root.ColumnCount = 1; $root.RowCount = 3; $root.Padding = New-Object Windows.Forms.Padding (S 6)
[void]$root.ColumnStyles.Add((New-Object Windows.Forms.ColumnStyle 'Percent', 100))
[void]$root.RowStyles.Add((New-Object Windows.Forms.RowStyle 'Percent', 66))
[void]$root.RowStyles.Add((New-Object Windows.Forms.RowStyle 'AutoSize'))
[void]$root.RowStyles.Add((New-Object Windows.Forms.RowStyle 'Percent', 34))
$f.Controls.Add($root)

$tabs = New-Object Windows.Forms.TabControl; $tabs.Dock = 'Fill'
$tp1 = New-Object Windows.Forms.TabPage; $tp1.Text = 'Shrink a stick'; $tp1.AutoScroll = $true
[void]$tabs.TabPages.Add($tp1)
$root.Controls.Add($tabs, 0, 0)

# ---------------- Shrink tab ----------------
$t1 = New-Inner; $t1.Dock = 'Top'; $t1.Padding = New-Object Windows.Forms.Padding (S 4); $tp1.Controls.Add($t1)
$g1 = New-Group 'Stick to shrink (the good imaging master - only read and resized, nothing is copied off it)'
$i1 = New-Inner; $g1.Controls.Add($i1)
$fl1 = New-Flow
$cb1 = New-Object Windows.Forms.ComboBox; $cb1.DropDownStyle = 'DropDownList'; $cb1.Width = S 520
$cb1.Margin = New-Object Windows.Forms.Padding (S 3), (S 4), (S 6), (S 3)
$b1Ref = New-Button 'Refresh' 90
$b1Scan = New-Button 'Scan' 90 -Bold
Add-To $fl1 @($cb1, $b1Ref, $b1Scan)
$t1Scan = New-Object Windows.Forms.TextBox
$t1Scan.Multiline = $true; $t1Scan.ReadOnly = $true; $t1Scan.ScrollBars = 'Vertical'; $t1Scan.Font = $fMono
$t1Scan.Height = S 180; $t1Scan.Anchor = 'Left,Right'; $t1Scan.BackColor = [Drawing.Color]::White
Add-To $i1 @($fl1, $t1Scan)

$g1b = New-Group 'Shrink'
$i1b = New-Inner; $g1b.Controls.Add($i1b)
$fl1b = New-Flow
$nud = New-Object Windows.Forms.NumericUpDown
$nud.Minimum = 0; $nud.Maximum = 50; $nud.Value = 2; $nud.Width = S 60
$nud.Margin = New-Object Windows.Forms.Padding (S 3), (S 4), (S 12), (S 3)
$lNew = New-Label 'New size: scan first' -Bold
Add-To $fl1b @((New-Label 'Headroom (GB):'), $nud, $lNew)
$b1Go = New-Button 'Shrink this stick (in place)' 240 -Bold; $b1Go.Enabled = $false
$l1Note = New-Label ("In-place block-level shrink - does not open any file. No software backup is made " +
    "Shrink a hardware-made copy if you want a fallback. Verified with chkdsk.") -color ([Drawing.Color]::DimGray)
Add-To $i1b @($fl1b, $b1Go, $l1Note)
Add-To $t1 @($g1, $g1b)

# ---------------- shared status ----------------
$st = New-Object Windows.Forms.TableLayoutPanel
$st.Dock = 'Fill'; $st.AutoSize = $true; $st.AutoSizeMode = 'GrowAndShrink'; $st.ColumnCount = 1; $st.RowCount = 6
[void]$st.ColumnStyles.Add((New-Object Windows.Forms.ColumnStyle 'Percent', 100))
[void]$st.RowStyles.Add((New-Object Windows.Forms.RowStyle 'Absolute', (S 50)))
[void]$st.RowStyles.Add((New-Object Windows.Forms.RowStyle 'AutoSize'))
[void]$st.RowStyles.Add((New-Object Windows.Forms.RowStyle 'Absolute', (S 28)))
[void]$st.RowStyles.Add((New-Object Windows.Forms.RowStyle 'AutoSize'))
[void]$st.RowStyles.Add((New-Object Windows.Forms.RowStyle 'AutoSize'))
[void]$st.RowStyles.Add((New-Object Windows.Forms.RowStyle 'AutoSize'))
$lBan = New-Object Windows.Forms.Label
$lBan.AutoSize = $false; $lBan.Dock = 'Fill'; $lBan.TextAlign = 'MiddleCenter'; $lBan.Font = $fBan
$lBan.Margin = New-Object Windows.Forms.Padding (S 3)
$lStage = New-Label 'Ready.'; $lStage.Font = $fStage
$pb = New-Object Windows.Forms.ProgressBar; $pb.Dock = 'Fill'; $pb.Maximum = 1000; $pb.Style = 'Continuous'
$lProg = New-Label ' '
$lFile = New-Label ' ' -color ([Drawing.Color]::DimGray)
$flS = New-Flow
$bCancel = New-Button 'Cancel job' 110; $bCancel.Enabled = $false
$bLogs = New-Button 'View logs' 110
Add-To $flS @($bCancel, $bLogs, (New-Label "v$Version   $Base" -color ([Drawing.Color]::Gray)))
Add-To $st @($lBan, $lStage, $pb, $lProg, $lFile, $flS)
$root.Controls.Add($st, 0, 1)

$tLog = New-Object Windows.Forms.TextBox
$tLog.Multiline = $true; $tLog.ReadOnly = $true; $tLog.ScrollBars = 'Vertical'; $tLog.Font = $fMono
$tLog.Dock = 'Fill'; $tLog.BackColor = [Drawing.Color]::White
$root.Controls.Add($tLog, 0, 2)

# ======================================================================
#  Logic
# ======================================================================
$Sync = [hashtable]::Synchronized(@{ Log = (New-Object 'System.Collections.Concurrent.ConcurrentQueue[string]'); Running = $false })
$script:Job = $null; $script:Scan = $null; $script:List1 = @()
$script:TickN = 0; $script:LastPhase = -1; $script:Rate = 0; $script:LastDone = 0; $script:LastT = Get-Date
$script:PhaseT0 = Get-Date; $script:JobT0 = Get-Date; $script:HwStopped = $false; $script:BanState = 'Idle'

function UiLog([string]$m) { $Sync.Log.Enqueue(('[{0:HH:mm:ss}] {1}' -f (Get-Date), $m)) }
function Fmt([double]$b) { '{0:N2} GB' -f ($b / 1GB) }
function Fmt-Time([double]$s) {
    if ($s -lt 0 -or [double]::IsNaN($s) -or [double]::IsInfinity($s)) { $s = 0 }
    $ts = [TimeSpan]::FromSeconds([Math]::Round($s))
    if ($ts.TotalHours -ge 1) { '{0}h {1:00}m' -f [int][Math]::Floor($ts.TotalHours), $ts.Minutes } else { '{0}m {1:00}s' -f $ts.Minutes, $ts.Seconds }
}
function CL($c) { $i = [int][char]$c; if ($i -ge 65) { "$([char]$i):" } else { '--' } }
function Get-UsbDisks {
    # Windows can lag behind a USB hot-plug. Refresh its storage cache before
    # enumerating, then return only physical USB disks (never boot/system disks).
    try { Update-HostStorageCache -ErrorAction SilentlyContinue } catch {}
    @(Get-Disk -ErrorAction SilentlyContinue |
      Where-Object { "$($_.BusType)" -eq 'USB' -and -not $_.IsBoot -and -not $_.IsSystem -and $_.Size -gt 0 } |
      Sort-Object Number)
}
function Disk-Text($d) {
    $sn = "$($d.SerialNumber)".Trim(); if (-not $sn) { $sn = 'n/a' }
    'Disk {0} - {1} ({2})  SN {3}' -f $d.Number, $d.FriendlyName, (Fmt $d.Size), $sn
}
$BanStyles = @{
    Idle = @([Drawing.Color]::Gainsboro, [Drawing.Color]::Black); Info = @([Drawing.Color]::SteelBlue, [Drawing.Color]::White)
    Work = @([Drawing.Color]::Firebrick, [Drawing.Color]::White)
    Done = @([Drawing.Color]::ForestGreen, [Drawing.Color]::White); Fail = @([Drawing.Color]::DarkRed, [Drawing.Color]::Yellow)
}
function Banner([string]$state, [string]$text) { $c = $BanStyles[$state]; $lBan.BackColor = $c[0]; $lBan.ForeColor = $c[1]; $lBan.Text = $text; $script:BanState = $state }
function MsgInfo([string]$t) { [void][Windows.Forms.MessageBox]::Show($f, $t, $AppName, 'OK', 'Information') }
function Ask([string]$t, [string]$title) { $f.Activate(); [Windows.Forms.MessageBox]::Show($f, $t, "$AppName - $title", 'YesNo', 'Warning') -eq [Windows.Forms.DialogResult]::Yes }

function Suppress-Autoplay {
    if ($script:HwStopped) { return }
    try {
        $s = Get-Service ShellHWDetection -ErrorAction Stop
        if ($s.Status -eq 'Running') { Stop-Service ShellHWDetection -Force -ErrorAction Stop; $script:HwStopped = $true
            UiLog 'Paused Windows AutoPlay so "format the disk" popups stay away. Restored on exit.' }
    } catch { UiLog "Could not pause AutoPlay ($($_.Exception.Message)). If Windows asks to format a drive, click Cancel." }
}
function Restore-Autoplay { if ($script:HwStopped) { try { Start-Service ShellHWDetection -ErrorAction Stop } catch {}; $script:HwStopped = $false } }

function Set-Busy([bool]$b) {
    foreach ($c in @($cb1, $b1Ref, $b1Scan, $b1Go, $nud)) { $c.Enabled = -not $b }
    $bCancel.Enabled = $b
    if (-not $b) { Update-NewSize }
}
function Start-Work([hashtable]$P, [scriptblock]$OnDone) {
    if ($script:Job) { UiLog 'Busy - wait for the current job.'; return }
    [VezdIO]::Cancel = $false; [VezdIO]::Done = 0
    $Sync.Ok = $false; $Sync.Error = $null; $Sync.Result = $null
    $Sync.Phase = 'Starting'; $Sync.PhaseNum = 0; $Sync.PhaseCount = 1; $Sync.PhaseTotal = 0; $Sync.Detail = ''
    $Sync.Running = $true; $script:LastPhase = -1; $script:JobT0 = Get-Date
    $ps = [powershell]::Create()
    [void]$ps.AddScript($WorkerCode.ToString()).AddArgument($Sync).AddArgument($P)
    $h = $ps.BeginInvoke()
    $script:Job = @{ PS = $ps; H = $h; OnDone = $OnDone }
    if ($P.Danger) { Banner Work 'WORKING  -  DO NOT UNPLUG THE USB DRIVES' } elseif ($P.BannerText) { Banner Info $P.BannerText } else { Banner Info 'Working...' }
    Set-Busy $true
}

function Sel1 { $i = $cb1.SelectedIndex; if ($i -ge 0 -and $i -lt $script:List1.Count) { $script:List1[$i] } else { $null } }
function Refresh1([int]$sel = -1) {
    $cur = if ($sel -ge 0) { $sel } else { $d = Sel1; if ($d) { [int]$d.Number } else { -1 } }
    $script:List1 = @(Get-UsbDisks); $cb1.Items.Clear()
    foreach ($d in $script:List1) { [void]$cb1.Items.Add((Disk-Text $d)) }
    for ($i = 0; $i -lt $script:List1.Count; $i++) { if ([int]$script:List1[$i].Number -eq $cur) { $cb1.SelectedIndex = $i } }
    if ($cb1.SelectedIndex -lt 0 -and $cb1.Items.Count -eq 1) { $cb1.SelectedIndex = 0 }
}
function Get-NewBytes {
    if (-not $script:Scan) { return [long]0 }
    $need = [long]$script:Scan.UsedBytes + 256MB + [long]([double]$nud.Value * 1GB)
    [long]([Math]::Ceiling($need / 1GB)) * 1GB
}
function Update-NewSize {
    if ($script:Job) { return }
    if (-not $script:Scan) { $lNew.Text = 'New size: scan first'; $lNew.ForeColor = [Drawing.Color]::Black; $b1Go.Enabled = $false; return }
    $nb = Get-NewBytes; $ok = $true; $why = ''
    if ($script:Scan.FS -notin 'FAT32', 'NTFS') { $ok = $false; $why = "  - $($script:Scan.FS) is not supported for in-place shrink" }
    elseif ($nb -ge [long]$script:Scan.PartBytes) { $ok = $false; $why = '  - not smaller than the current partition; lower the headroom' }
    $lNew.Text = "New size: $(Fmt $nb)  (now $(Fmt $script:Scan.PartBytes), used $(Fmt $script:Scan.UsedBytes))$why"
    $lNew.ForeColor = if ($ok) { [Drawing.Color]::DarkGreen } else { [Drawing.Color]::Firebrick }
    $b1Go.Enabled = $ok
}
$cb1.Add_SelectedIndexChanged({ $script:Scan = $null; $t1Scan.Text = ''; Update-NewSize })
$b1Ref.Add_Click({ Refresh1 })
$nud.Add_ValueChanged({ Update-NewSize })
function Run-Scan {
    $d = Sel1; if (-not $d) { MsgInfo 'Pick a stick first.'; return }
    $t1Scan.Text = 'Scanning...'
    Start-Work @{ Kind = 'Scan'; Disk = [int]$d.Number; Danger = $false; BannerText = 'Scanning...' } {
        param($ok)
        if ($ok) { $script:Scan = $Sync.Result; $t1Scan.Text = $Sync.Result.Text; Banner Idle 'Scan done - set headroom and shrink.' }
        else { $t1Scan.Text = "Scan failed: $($Sync.Error)"; Banner Fail 'SCAN FAILED - see log' }
        Update-NewSize
    }
}
$b1Scan.Add_Click({ Run-Scan })
$b1Go.Add_Click({
    $d = Sel1; $s = $script:Scan
    if (-not $d -or -not $s) { return }
    if ([int]$d.Number -ne [int]$s.Disk -or "$($d.SerialNumber)" -ne $s.Serial) { MsgInfo 'The stick changed since the scan - scan again.'; return }
    $nb = Get-NewBytes
    $txt = "Shrink this stick in place?`n`n  $(Disk-Text $d)`n  $($s.FS)  $(Fmt $s.PartBytes)  ->  $(Fmt $nb)  (used $(Fmt $s.UsedBytes))`n`n" +
           "Data past the new end is moved down, then the FAT, boot sector and partition table are updated, then chkdsk.`n`n" +
           "There is NO software backup. If this is your only good master, make a hardware copy first.`n`nContinue?"
    if (-not (Ask $txt 'Confirm shrink')) { return }
    Suppress-Autoplay
    Start-Work @{ Kind = 'Shrink'; Disk = [int]$d.Number; Serial = $s.Serial; PartBytes = $nb; Danger = $true } {
        param($ok)
        if ($ok) { Banner Done "DONE - shrunk to $(Fmt $Sync.Result.PartBytes) and chkdsk-clean."; $script:Scan = $null; $t1Scan.Text = 'Shrunk - scan again to see the new layout.' }
        else { Banner Fail 'FAILED - see the log.' }
        Update-NewSize
    }
})

# ---------------- timer ----------------
$timer = New-Object Windows.Forms.Timer; $timer.Interval = 250
$timer.Add_Tick({
    $script:TickN++
    $sb = New-Object Text.StringBuilder; $line = $null
    while ($Sync.Log.TryDequeue([ref]$line)) { [void]$sb.AppendLine($line) }
    while ([VezdFat]::Msgs.TryDequeue([ref]$line)) { [void]$sb.AppendLine(('[{0:HH:mm:ss}] {1}' -f (Get-Date), $line)) }
    if ($sb.Length) { $s = $sb.ToString(); $tLog.AppendText($s); try { [IO.File]::AppendAllText($LogFile, $s) } catch {} }

    if ($script:Job) {
        $tot = [long]$Sync.PhaseTotal; $done = [long][VezdIO]::Done; $now = Get-Date
        if ($Sync.PhaseNum -ne $script:LastPhase) { $script:LastPhase = $Sync.PhaseNum; $script:Rate = 0; $script:LastDone = 0; $script:LastT = $now; $script:PhaseT0 = $now }
        $lStage.Text = "Step $($Sync.PhaseNum) of $($Sync.PhaseCount):  $($Sync.Phase)"
        $el = ($now - $script:PhaseT0).TotalSeconds
        if ($tot -gt 0) {
            if ($pb.Style -ne 'Continuous') { $pb.Style = 'Continuous' }
            $pct = [Math]::Min(100.0, 100.0 * $done / $tot); $pb.Value = [int]($pct * 10)
            $dt = ($now - $script:LastT).TotalSeconds
            if ($dt -ge 1) { $inst = ($done - $script:LastDone) / $dt; if ($script:Rate -le 0) { $script:Rate = $inst } else { $script:Rate = 0.7 * $script:Rate + 0.3 * $inst }; $script:LastDone = $done; $script:LastT = $now }
            $avg = if ($el -gt 0) { $done / $el } else { 0 }
            $r = if ($script:Rate -gt 0 -and $avg -gt 0) { ($script:Rate + $avg) / 2 } else { [Math]::Max($script:Rate, $avg) }
            $eta = if ($r -gt 0 -and $done -gt 0 -and $el -ge 2) { (Fmt-Time (($tot - $done) / $r)) + ' remaining' } else { 'estimating...' }
            $lProg.Text = '{0:N1}%    {1} of {2}    {3:N1} MB/s    {4}    (elapsed {5})' -f $pct, (Fmt $done), (Fmt $tot), ($script:Rate / 1MB), $eta, (Fmt-Time $el)
            $f.Text = ('[{0:N0}%] ' -f $pct) + "$AppName v$Version"
        } else {
            if ($pb.Style -ne 'Marquee') { $pb.Style = 'Marquee'; $pb.MarqueeAnimationSpeed = 30 }
            $lProg.Text = "Working... elapsed $(Fmt-Time $el). This step has no byte count - it is NOT stuck."
        }
        $lFile.Text = "$($Sync.Detail) "
        if ($script:BanState -eq 'Work' -and ($script:TickN % 4) -eq 0) { $lBan.BackColor = if ($lBan.BackColor -eq [Drawing.Color]::Firebrick) { [Drawing.Color]::DarkRed } else { [Drawing.Color]::Firebrick } }

        if ($script:Job.H.IsCompleted) {
            $j = $script:Job; $script:Job = $null
            try { [void]$j.PS.EndInvoke($j.H) } catch { if (-not $Sync.Error) { $Sync.Error = $_.Exception.Message }; $Sync.Ok = $false }
            foreach ($e in $j.PS.Streams.Error) { UiLog "  (worker) $e" }
            $j.PS.Dispose()
            $okv = [bool]$Sync.Ok
            $pb.Style = 'Continuous'; $pb.Value = if ($okv) { 1000 } else { 0 }
            $lFile.Text = ' '; $f.Text = "$AppName v$Version"
            if ($okv) { $lStage.Text = 'Finished.'; $lProg.Text = "Completed in $(Fmt-Time ((Get-Date) - $script:JobT0).TotalSeconds)." } else { $lStage.Text = "Stopped: $($Sync.Error)"; $lProg.Text = ' ' }
            Set-Busy $false
            try { & $j.OnDone $okv } catch { UiLog "UI error: $($_.Exception.Message)" }
        }
    }
})

$f.Add_FormClosing({
    param($sender, $e)
    if ($script:Job) { [void][Windows.Forms.MessageBox]::Show($f, "A job is still running.`n`nClick 'Cancel job', wait for it to stop, then close.", $AppName, 'OK', 'Warning'); $e.Cancel = $true; return }
    $timer.Stop(); Restore-Autoplay
})
$bCancel.Add_Click({ [VezdIO]::Cancel = $true; UiLog 'Cancel requested...' })
$bLogs.Add_Click({
    # Open the log folder in Explorer, with today's log selected if it exists yet.
    try {
        if (Test-Path -LiteralPath $LogFile) { Start-Process explorer.exe -ArgumentList "/select,`"$LogFile`"" }
        else { Start-Process explorer.exe -ArgumentList "`"$LogDir`"" }
    } catch { UiLog "Could not open the log folder: $($_.Exception.Message)" }
})

# ======================================================================
#  Go
# ======================================================================
Banner Idle 'Idle'
Refresh1
UiLog "$AppName v$Version started (admin).   Log: $LogFile"
$timer.Start()
[void]$f.ShowDialog()
Restore-Autoplay
