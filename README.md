# check_nwc_health in Rust

A port of the monitoring plugin
[check_nwc_health](https://github.com/lausser/check_nwc_health) by Gerhard
Lausser, ConSol Labs. It checks network devices with SNMP: hardware, CPU,
memory, interfaces, routing, VPN and more.

It is meant as a drop-in replacement for the Perl plugin: same options, mode
names, messages, performance data and exit codes, but a single binary which does
not need Perl or any modules. It follows version 12.18 (commit 3325035).

> [!WARNING]
> **Unofficial and experimental.** This project is not affiliated with or endorsed
> by ConSol Labs or Gerhard Lausser.
>
> * **Only some vendors are supported**, see [Supported devices](#supported-devices).
> * It is in test on real devices. Compare it with the Perl plugin on your own
>   devices before you rely on it. It comes without any warranty.
> * **The vendors added last have not been tested on real devices yet**, see [below](#not-yet-tested-on-real-devices).
> * Please report problems with this port here, **not** to the original project.
>   Do not post SNMP walks, communities, passwords or host names.
> * It has the same name as the original and prints the same first line with `-V`.
>   The port prints a second line, which begins with "Rust port".

* [INSTRUCTIONS.md](INSTRUCTIONS.md): build, use, compare with Perl, test
* [PLAN.md](PLAN.md): what is done, what is next
* [SECURITY.md](SECURITY.md): report a vulnerability, what not to post, safe use

## Quick start

    cargo build --release
    target/release/check_nwc_health --hostname 10.0.0.1 --community public --mode hardware-health

`--help` lists all options and modes.

## Supported devices

**Any device**, also of vendors which are not in the table: interfaces, link
aggregation, routes, ARP, BGP, OSPF, VRRP and uptime work in both versions,
because they use standard MIBs. Exceptions are in the last column.

**Vendor specific checks**, compared with version 12.18 of the Perl plugin:

* ✅ all checks of the Perl plugin
* 🟡 some of them
* ❌ none of them

| Vendor | Perl | Rust | Works in Perl, but not in Rust |
|---|:---:|:---:|---|
| **Cisco**: IOS, IOS-XE, NX-OS, ASA, WLC, AsyncOS, CUCM, Prime NCS, Small Business, SD-WAN (Viptela), UCS, Firepower | ✅ | ✅ | |
| **Linux and other servers** over SNMP | ✅ | ✅ | |
| **Local server**, interfaces with `--servertype` `linuxlocal`, `windowslocal`, `solarislocal` | ✅ | ✅ | |
| **Arista** EOS | ✅ | ✅ | |
| **Aruba** CX switches | ✅ | ✅ | |
| **Aruba** wireless controllers (ArubaOS) | ✅ | ✅ | |
| **Barracuda** | ✅ | ✅ | |
| **Brocade** Fabric OS, MEOS | ✅ | ✅ | |
| **Check Point**: Firewall-1, Gaia, VSX, management | ✅ | ✅ | |
| **Dell EMC** OS10 | ✅ | ✅ | |
| **F5** BIG-IP, VELOS (F5OS) | ✅ | ✅ | |
| **Fortinet** FortiGate, FortiMail | ✅ | ✅ | |
| **HP Comware**, H3C | ✅ | ✅ | |
| **HP ProCurve** | ✅ | ✅ | |
| **Huawei**, CloudEngine | ✅ | ✅ | |
| **Juniper**: Junos, SRX, NetScreen, IVE | ✅ | ✅ | |
| **Palo Alto** | ✅ | ✅ | |
| **Foundry**, Brocade IronWare | ✅ | 🟡 | load balancer |
| AudioCodes | ✅ | ❌ | hardware, CPU, memory, disks, HA, SBC, config |
| Avocent ACS 8000 | ✅ | ❌ | hardware, CPU, memory |
| Bintec | ✅ | ❌ | hardware, CPU, memory |
| Blue Coat ProxyAV | ✅ | ❌ | CPU, memory, security status, licenses, connections |
| Blue Coat ProxySG | ✅ | ❌ | hardware, CPU, memory, security status |
| Bluecat | ✅ | ❌ | hardware, CPU, memory, HA, management, processes |
| Clavister | ✅ | ❌ | hardware, CPU, memory |
| Cumulus Linux | ✅ | ❌ | hardware, CPU, memory |
| DrayTek Vigor | ✅ | ❌ | hardware, CPU, memory |
| Edgecore SONiC | ✅ | ❌ | hardware, CPU, memory |
| Eltex | ✅ | ❌ | hardware, CPU, HA |
| FRITZ!Box (UPnP) | ✅ | ❌ | everything |
| Lancom | ✅ | ❌ | hardware, CPU, memory, interfaces |
| Lantronix SLS | ✅ | ❌ | hardware |
| Nortel | ✅ | ❌ | hardware, CPU, memory |
| OneAccess OneOS | ✅ | ❌ | hardware, CPU, memory |
| Pulse Secure, Ivanti | ✅ | ❌ | hardware, CPU, memory, users |
| QSC Audio | ✅ | ❌ | hardware, CPU, memory |
| Riverbed SteelHead | ✅ | ❌ | hardware, CPU, memory, disks, processes, uptime |
| SecureOS | ✅ | ❌ | hardware, CPU, memory |
| Skyhigh Secure Web Gateway | ✅ | ❌ | hardware, CPU, memory |
| TP-Link | ✅ | ❌ | CPU, memory |
| Versa | ✅ | ❌ | hardware, CPU, memory, BGP |
| Vormetric | ✅ | ❌ | hardware, CPU, memory |
| ZPE Nodegrid | ✅ | ❌ | hardware, CPU, memory |
| Allied Telesyn, Netgear | ❌ | ❌ | |

✅ for Perl means that the check exists in its source code. The port was compared
with it for the vendors with ✅ and 🟡, but not for F5 `connect-vips`.

A check which is missing in the port ends with UNKNOWN and "not yet ported" or
"not implemented for this type of device".

SNMP v1, v2c and v3 (MD5, SHA, SHA-2; DES, AES) and walk files (`--snmpwalk`)
are supported.

### Not yet tested on real devices

These checks were only compared with the Perl plugin on synthetic data. Compare
them with the Perl plugin on your own devices first, and please report
differences.

* Arista: BGP, err-disabled ports
* Brocade: Fabric OS interfaces, everything of MEOS
* F5 BIG-IP: HA, config, load balancer pools, wide IPs, virtual servers, users,
  connections
* F5 VELOS (F5OS): everything
* Fortinet: FortiGate VRRP, everything of FortiMail
* Foundry, Brocade IronWare: everything
* Check Point, Palo Alto, Juniper, Huawei, HP Comware/H3C, HP ProCurve, Aruba,
  Barracuda, Dell EMC OS10: everything
* Local servers with Windows and Solaris: everything. There was no such server,
  the output of `kstat` and PowerShell was simulated. The port compiles for
  Windows and Solaris, but has never been started there. `bin/check_nwc_health`
  only runs on Linux.

## Benchmark

62 checks of real devices (uptime, hardware, CPU, memory, interfaces, HA), run
with the port and with version 12.4.0.3 of the Perl plugin on the same server:

| Per check | Perl | Rust | |
|---|---|---|---|
| CPU time | 627 ms | 20 ms | 31 times less |
| Peak memory | 116.5 MiB | 5.3 MiB | 22 times less |
| Run time | 785 ms | 207 ms | 3.8 times faster |

Most of the run time of the port is spent waiting for the devices, so it depends
on them and on the network.

Times are the median of 3 rounds, then the mean of all checks. Memory is the
median of all checks. The plugins ran one after the other and took turns in going
first, on a server in normal use. Checks which did not give a comparable result
with both plugins were left out. Measure it yourself with `tools/bench.py`, see
[INSTRUCTIONS.md](INSTRUCTIONS.md).

## Differences to the Perl plugin

* Where the original dies with a Perl error (division by zero, undefined
  values), you get a regular result.
* Lists which are in random order in Perl have a fixed order.
* Arista `hardware-health` shows the current and power of optical transceivers in
  the unit of their thresholds (mA, mW). The original shows a thousandth of it,
  and -100 for transceivers without a value, which are left out here.
* `sdwan-session-availability` works. The Perl plugin always reports 0%, because
  CISCO-SDWAN-BFD-MIB is missing in its Makefile.
* Checks which never worked in the Perl plugin, because it stops with an error:
  * F5 `connect-vips` works here, but not with walk files.
  * F5 pools of BIG-IP 18 and later are found. The original looks for the tables
    of version 4 and says "no pools".
  * F5 pools of BIG-IP 4 report too few active members.
  * F5 `ha-status`, Arista `ha-status` and `ha-role`, and `hardware-health` of
    Brocade MEOS are "not implemented" here. For F5 use `ha-role`.
* Aruba CX stacks: CPU and memory of the members are checked. The original looks
  for a table which does not exist, checks nothing and always says OK.
* Aruba wireless controllers without alarm statistics and Juniper devices with a
  redundant power system: `hardware-health` works. The original stops with an error.
* Dell EMC OS10: `bgp-peer-status --name2` works. The original loses the AS numbers
  and does not find any peer.
* `windowslocal`: the original takes the speed for megabits per second, so the usage
  is a million times too low. It does not know the number of packets, so a single
  bad one results in 100% errors. Both are correct here. The data comes from
  PowerShell 3 or later, not from the Perl module DBD::WMI.
* `solarislocal`: `interface-health` works, the original always shows zeros. Modes
  which the original answers with OK without a check, for example
  `interface-status`, are UNKNOWN. The data comes from the command `kstat`.
* Check Point VSX without virtual systems: `fw-connections` reports 0 connections,
  the original an empty value.
* Switches whose description begins with FS or GS (for example FS.COM) are taken
  for Juniper devices by the original. It then checks nothing and always says OK.
  Here they are generic devices: uptime and interfaces work, other modes are
  UNKNOWN.
* `-V` prints an additional line with the version and git commit of the port. A +
  after the commit means that the source had uncommitted changes.
* `--mode walk` with both `--hostname` and `--snmpwalk` prints a command with
  working credentials.
* Not supported: `my-*` modes and other extensions written in Perl, executable
  `--snmpwalk` files, MIB files for `supportedmibs --name`, the classification
  cache (`USE_CLASSIFICATION_CACHE`).

Strange results of the original have been kept on purpose, for example the text
of the failure rate in `vpn-sessions`.

## Source code

| Path | Content |
|---|---|
| `src/snmp` | SNMP protocol, v3 security, walk files |
| `src/plugin.rs`, `src/item.rs` | thresholds, messages, performance data, state files |
| `src/snmpglue.rs`, `src/mib.rs` | tables and values by MIB name |
| `src/devices` | the checks, `generic.rs` recognizes the device |
| `src/devices/cisco` | Cisco devices, the other vendors have one file each |
| `data/mibs` | MIB data of all vendors, exported from the Perl plugin, compiled into the binary |
| `tests` | recorded results of the original, test data, comparison script |
| `tools` | MIB export, builder for the Perl reference, simulator starter |

## Licence

GPL v2 or later, like the original, see [COPYING](COPYING). All credit for the
checks goes to Gerhard Lausser and the contributors of check_nwc_health.
