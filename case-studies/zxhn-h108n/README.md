# Firmware Extraction, Partition Mapping & Boot-to-Daemon Chain
## Analysis Scope

Covered items in this analysis

* Identifying hardware/software metadata, kernel/toolchain strings, and root filesystem parameters from extracted flash and MTD logs.
* Mapping MTD flash partitions and recording initial `binwalk` and format observations for `userconfig` files.
* Tracing the startup path from `/etc/inittab` and `/etc/rc` through `/etc/init.norm` into `/bin/pc` and `cspd` in Ghidra.

---

## Hardware Reconnaissance & Interface Discovery
### PCB Inspection & Components Identification

After disassembly of router's case the following can be identified

* Realtek main microprocessor
* 8-pin MXIC ROM
* 4-pin UART header

![Router PCB](images/router_pcb.jpg)
*Figure 1: Top-side PCB layout highlighting the SoC, SPI flash chip, and unpopulated 4-pin UART header.*

### UART Pinout Verification

Pinout Mapping (`JP1` Header)

  * Pin 1: `VCC` (3.3V - verified via multimeter)
  * Pin 2: `TX` (Observed boot; baud rate measured at 115200 bps)
  * Pin 3: `RX` (Verified via 3.3V pull-up behavior)
  * Pin 4: `GND` (Continuity verified against RF shield)

![Logic Analyzer Capture](images/uart_baud_capture.jpg)
*Figure 2: Logic analyzer capture .*

---

## Firmware Extraction

There are multiple ways here to dump the ROM and later carving it using a tool like `dd`.

> Note, it is always a good idea to dump the FW more than once in the same session and compare it's hashing to verify FW integrity during transfer.

### Dump through console

This is how I did it and it toke ~15 minutes per dump.

Use `d` command to dump the ROM and log it to a file and use a script to put together the binary dump

```bash
# From case-studies/zxhn-h108n as terminal current working directory
$ picocom -b 115200 -g ./uart.log /dev/ttyUSB0
$ d 0x80000000 0x400000
$ python3 scripts/extractFirmWareFromHexDump.py # Use script to assemble FW from hex dump
$ sha256sum firmware_dump.bin # Hash the output to compare it with other dumps
```

### Using XMODEM Protocol

Connecting through serial and using XMODEM protocol (`rx` tool from *lrzsz* package) for transferring ROM content

```bash
$ picocom -b 115200 --receive-cmd "rx -vv" /dev/ttyUSB0
$ xmodem 0x80000000 # Then press [Ctrl-a] [Ctrl-r] to receive file
$ sha256sum firmware_dump.bin # Hash the output to compare it with other dumps
```

### Using ROM programmer

Using `CH341A` flashrom SPI dump or any other matching programmers is the cleanest way but that is not the case here.

---

## Target Discovered Data

From router's gateway webpage interface `http://192.168.1.1/` and bootloader log, verified by pcb inspection and binary analysis tools

| Field | Value |
| :--- | :--- |
| Model | ZXHN H108N V2.5 |
| Hardware / Software | HW `V1.0` / SW `V2.5.0_EG1T3_TED` |
| Bootloader / FW | Boot Loader `V1.0.2` / DSL FW `4926d722` |
| Flash Chip | MXIC SPI NOR, size `0x800000` (8 MiB) |
| Kernel & Toolchain | Linux `2.6.30.9` (`xialei@A10184242`), `gcc 4.4.7` (`Realtek RSDK-1.5.8p1 Build 1050`), `#2 Thu May 18 10:29:46 CST 2017` |
| Root Filesystem | SquashFS v4.0, little endian, `lzma`, `2809496` bytes, `653` inodes, blocksize `131072` bytes, created `2017-05-18 02:29:55` |


### MTD Flash Layout

Extracted from booting logs and verified by `binwalk`

| Partition | Start–End Offset | Size | Extracted Artifact / Role |
| :--- | :--- | :--- | :--- |
| `whole_flash` | `0x000000000000` - `0x000000800000` | `0x800000` | Full 8 MiB flash dump |
| `bootloader` | `0x000000000000` - `0x000000020000` | `0x020000` | Boot Loader `V1.0.2` |
| `userconfig` | `0x000000020000` - `0x000000080000` | `0x060000` | `2_userconfig` (mixed XML, binary blobs, ASCII commands) |
| `kernel1` | `0x000000080000` - `0x0000002c0000` | `0x240000` | Linux `2.6.30.9` kernel image |
| `filesystem1` | `0x0000002c0000` - `0x000000800000` | `0x540000` | SquashFS v4.0 root filesystem (26 dirs, 627 files) |

```bash
$ binwalk firmware_dump.bin

DECIMAL       HEXADECIMAL     DESCRIPTION
--------------------------------------------------------------------------------
24608         0x6020          LZMA compressed data, properties: 0x5D, dictionary size: 8388608 bytes, uncompressed size: 115352 bytes # Compressed second bootloader
197244        0x3027C         Zlib compressed data, compressed          # part of userconfig partition
230084        0x382C4         Zlib compressed data, best compression    # part of userconfig partition
231367        0x387C7         Zlib compressed data, best compression    # part of userconfig partition
231856        0x389B0         Zlib compressed data, best compression    # part of userconfig partition
232579        0x38C83         Zlib compressed data, best compression    # part of userconfig partition
233412        0x38FC4         Zlib compressed data, best compression    # part of userconfig partition
234320        0x39350         Zlib compressed data, best compression    # part of userconfig partition
235510        0x397F6         Zlib compressed data, best compression    # part of userconfig partition
236561        0x39C11         Zlib compressed data, best compression    # part of userconfig partition
250492        0x3D27C         PEM RSA private key                       # part of userconfig partition
251455        0x3D63F         PEM certificate                           # part of userconfig partition
262780        0x4027C         Zlib compressed data, compressed          # part of userconfig partition
267796        0x41614         Zlib compressed data, compressed          # part of userconfig partition
268468        0x418B4         Zlib compressed data, compressed          # part of userconfig partition
524544        0x80100         LZMA compressed data, properties: 0x5D, dictionary size: 33554432 bytes, uncompressed size: 4255512 bytes # Compressed Linux kernel
2883584       0x2C0000        Squashfs filesystem, little endian, version 4.0, compression:lzma, size: 2809496 bytes, 653 inodes, blocksize: 131072 bytes, created: 2017-05-18 02:29:55 # Compressed filesystem partition
```

---

## Filesystem & `userconfig` Analysis

* Unpacking `filesystem` using `sasquatch` tool produced a `2,809,496`-byte little-endian LZMA SquashFS v4.0 image.
* Interesting executables in `/bin`: (`pc`, `cspd`, `httpd`, `telnetd`, `sendcmd`, `cpeserver`, `dipc`) which are linked against `uClibc-0.9.30.3`.
* Interesting scripts & configs in `/etc` (`rc`, `inittab`, `init.norm`, `init.debug`, XML config defaults)
* Webserver home directory `/home/httpd` and `.gch` templates
* Shared libraries directory `/lib` (custom ZTE libraries alongside `libcrypto.so.0.9.8` and `libcmexpat.so`).
* In `userconfig` partition, data mixes XML with binary structures containing ASCII commands. Running `binwalk` flagged Zlib compressed streams as well as PEM RSA private key and PEM certificate signatures.

---

## Boot To `cspd` Startup Chain
### Stage 1 (Early Boot & LZMA Unpack)

From the reset vector, early initialization configures CP0, clocks/PLLs, and SDRAM/DMA timing calibration, then LZMA-decompresses the secondary bootloader (properties: `0x5D`, dictionary size: 8 MB, 115,352 bytes uncompressed) from offset `0x6020` in the `bootloader` partition into DRAM at `0x80006000` (physical `0x00006000`) and jump to it.

### Stage 2 (Secondary Bootloader)

Initializes UART and waits for a key press
  * Router's `reset-button` pressed: sets FW update webserver and waits
  * `'1'` received: Enters console mode
  * `'2'` received: Boot-up with debug mode enabled

Otherwise, it checks/loads/decompresses linux image and hands execution over to the Linux kernel. Here is a partial log showing logged messages during boot

```text
[07:29:13.956] Booting
[07:29:13.957] Press '1' to enter BOOT console...
[07:29:13.960] Press '2' to enter DEBUG mode......
[07:29:14.153] Ext. phy is not found.

[07:29:14.798] To read reset key,if on,to update
[07:29:14.802] Boot in DEBUG mode
[07:29:16.202] Found image at 0xbd080000
[07:29:16.205] Flash owned validImgNum: 1
[07:29:16.208] para->BootParaCksum=     8c6
[07:29:19.685] ok!
...
```

> Note: In console-mode *commands* listed by typing `help` is not consistent with listed in code. Unlisted commands are listed at the end of this section or [click here](#unlisted-main-menu-commands).

### Stage 3

* `/etc/inittab` & `/etc/rc`
    * Runs `/etc/rc` during `sysinit` and spawns `/sbin/getty ttyS0 115200` on the serial console.
    * Exports `PATH` and a hard-coded `KERNELVER=2.6.20.16` (notably older than the `2.6.30.9` kernel banner).
    * Mounts `/proc` plus `tmpfs` on `/var` (`12288k`) and `/mnt` (`16k`), then creates `/var/tmp` and `/var/tmp/adsl`.
    * Reads /proc/csp/loadtype to dispatch either `/etc/init.norm` (`loadtype=3`) or `/etc/init.debug` (`loadtype=2`).

* `/etc/init.norm`
    * Sets hostname `"ZXHN H108N"` and creates subdirectories under `/var`.
    * Configures and bring-up loopback (`lo`, `127.0.0.1`) and disables IP forwarding (`ip_forward=0`)
    * Leaves `switch_rtl8306.ko` and `vnet.ko` commented out
    * Assigns placeholder MAC `00D0D0000001` to `eth0`-`eth3` before bringing them up.
    * Leaves `telnetd&` commented out
    * Launches `pc&` in the background to bring up `cspd`.

* `/bin/pc` (Ghidra Analysis)
    * MIPS 32-bit ELF executable acting as a process supervisor/watchdog.
    * Initializes target memory/hardware addresses, and uses `execvp` to launch `cspd` while supervising child processes.

* `/bin/cspd` (Ghidra Analysis)
    * Initializes shared database memory (`DBShmSrvInit`) and OS configuration (`OSSInitConfigStub`).
    * Spawns `"dbd_task"` via `OSSStart`, then enters a `sleepStub(1000)` loop.

### Unlisted Main Menu Commands

List of console commands and sub-commands found in secondary bootloader that aren't listed with `help` command

| Command | Arguments | What It Does |
| :--- | :--- | :--- |
|app|&lt;address&gt;|Sets and saves the Application Address, pairing with entry and load.|
|bootp|(none)|Fetches an image via BOOTP and writes it to flash.|
|ferase|&lt;addr&gt; [len]|Erases flash sectors starting at &lt;addr&gt; (defaults to length 1 if omitted).|
|mac show|(none)|Show current set MACs.|
|memsize|(none)|Prints out "memsize is automatically detected!".|
|miisel|<0/1>|Selects internal (0) or external (1) MII PHY then saves config.|
|reset|(none)|Jump to reset vector.|
|sdram|(none)|"Runs 8-bit, 16-bit, and 32-bit destructive read/write memory tests."|
tftpm|[ip] [server ip] [file name]|Downloads a file via TFTP and boots it directly from memory instead of flashing it.|
|tt|(none)|prints out "time=%d" (current approximate up-time in ms).|

---

## Future Leads

* Inspect `dbd_task` and shared-memory database helpers to see how runtime state maps to flash `userconfig` XML/binary entries.
* Carve and inspect the Zlib chunks and PEM signatures in `2_userconfig`.
* Static inspection identified a hardcoded passphrase associated with PEM-formatted RSA private key and certificate material in the firmware image.
* Trace `/home/httpd/*.gch` scripts, `/bin/httpd`, and `/bin/auth` to map web configuration and authentication flows.
* Compare `/etc/init.debug` against `/etc/init.norm` and trace `cpeserver`, `dipc`, and `sendcmd` IPC paths.

---

> Note: All testing was conducted on personally owned hardware in an isolated lab environment. Sensitive information (MAC addresses, serial numbers, and device-specific cryptographic keys) have been redacted.

---
