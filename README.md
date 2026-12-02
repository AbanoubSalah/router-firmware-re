# Router Hardware & Firmware Reverse Engineering

Practical hardware/firmware reconnaissance, flash partition mapping, filesystem unpacking, and boot-to-daemon analysis across consumer router targets. Performed locally on personally owned hardware for educational and defensive analysis.

This repository documents reproducible methods for moving from an unopened embedded networking device to mapped flash partitions, traced boot chains, and static binary analysis. All analysis was performed locally on personally owned hardware for educational and defensive research.

---

## Analyzed Devices Overview

| Target | Doc Status | Primary Scope |
| :--- | :--- | :--- |
| [ZTE ZXHN H108N V2.5](./case-studies/zxhn-h108n/README.md) | version 1 | Flash extraction, 5-partition MTD layout, `2_userconfig` signature recon, `/etc/rc` -> `/etc/init.norm` -> `/bin/pc` -> `cspd` `main` |

---

## Core Methodology

Every device in this repository follows a standardized four-stage verification workflow:

1. *Physical Reconnaissance:* Identify SoC, RAM, and SPI NOR flash packages; locate unpopulated UART/JTAG headers; verify `GND` continuity and `3.3 V` logic levels via multimeter before attaching adapters.
2. *Serial Access:* Capture boot sequence with logic analyzer to confirm baud rate (`115200 8N1` standard across tested targets) and framing before serial connection.
3. *Boot Chain & Flash Layout Mapping:* Record bootloader initialization, kernel command-line arguments, and MTD/flash partition(s).
4. *Firmware Extraction & Static Analysis:* Extract filesystem and kernel images from flash dumps (`binwalk`, `dd`, custom Python scripts) and inspect target services and parsers in Ghidra.

---

## Bench Tooling

* *Hardware & Measurement:* Digital multimeter (`UNI-T UT61E+`), 8-channel logic analyzer (`PulseView` / `sigrok`), USB-to-TTL UART bridge.
* *Software & Binary Analysis:* `Ghidra`, `binwalk`, `minicom` / `tio`, `QEMU` (MIPS user-mode emulation), and Python 3.

---

## Related Notes

* [Embedded Systems & Firmware Security Engineering Notes](https://github.com/AbanoubSalah/engineering-notes/) - Root-cause analyses and embedded related notes

---
