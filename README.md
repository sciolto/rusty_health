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
> * Please report problems with this port here, **not** to the original project.
>   Do not post SNMP walks, communities, passwords or host names.
> * It has the same name as the original and prints the same first line with `-V`.
>   The port prints a second line, which begins with "Rust port".

* [INSTRUCTIONS.md](INSTRUCTIONS.md): build, use, compare with Perl, test
* [PLAN.md](PLAN.md): what is done, what is next

## Quick start

    cargo build --release
    target/release/check_nwc_health --hostname 10.0.0.1 --community public --mode hardware-health

`--help` lists all options and modes.

## Supported devices

Compared with version 12.18 of the Perl plugin. "Hardware, CPU, memory" are the
modes `hardware-health`, `cpu-load` and `memory-usage`.

A mode which is missing here ends with UNKNOWN and "not yet ported" or "not
implemented for this type of device".

### All devices

These modes use standard MIBs. They also work for vendors which are not ported,
except where the tables below say something else.

| Area | Modes |
|---|---|
| SNMP | v1, v2c, v3 (MD5, SHA, SHA-2; DES, AES), walk files with `--snmpwalk` |
| Interfaces | all `interface-*` modes for IF-MIB, link aggregation |
| Routing | routes, ARP, BGP, OSPF v2/v3, VRRP |
| Other | `uptime`, `walk`, `supportedmibs` |

### Ported vendors

| Vendor | Works | In the Perl plugin, missing here |
|---|---|---|
| Cisco: IOS, IOS-XE, NX-OS, ASA, WLC, AsyncOS, CUCM, Prime NCS, Small Business, Viptela/SD-WAN, UCS, Firepower | everything the Perl plugin has for these devices: hardware, CPU, memory, HSRP, EIGRP, BGP, VPN, NAT, WLAN, SD-WAN, licenses, IP SLA, phones, HA ... | – |
| Linux and other servers: net-snmp, HOST-RESOURCES-MIB, UCD-SNMP-MIB, LM-SENSORS-MIB | hardware, CPU, memory, disks, processes | – |
| Local server (`--servertype`) | Linux: interfaces | Windows and Solaris |
| Arista EOS | hardware, CPU, memory | Arista's own BGP check, HA, err-disabled ports |
| Fortinet FortiGate | hardware, CPU, memory, HA, VPN | VRRP |
| Fortinet FortiMail | standard modes only | hardware, CPU, memory, HA |
| F5 BIG-IP | hardware, CPU, memory | HA, load balancer pools, wide IPs, virtual servers, `count-users`, `count-connections`, `check-config` |
| F5 VELOS (F5OS) | standard modes only | hardware, CPU, memory |
| Brocade Fabric OS | hardware, CPU, memory | interfaces |
| Brocade MEOS | standard modes only | hardware, CPU, memory |

### Vendors which are not ported

These devices are recognized. The standard modes work, the ones in this table do
not.

| Vendor | Missing here |
|---|---|
| Aruba, ArubaOS | hardware, CPU, memory, access points, HA |
| Aruba, wired (CX) | hardware, CPU, memory |
| AudioCodes | hardware, CPU, memory, disks, HA, all `sbc-*` modes, `check-config` |
| Avocent ACS 8000 | hardware, CPU, memory |
| Barracuda | hardware, CPU, memory, HA, `fw-connections`, routes |
| Bintec | hardware, CPU, memory |
| Bluecat | hardware, CPU, memory, HA, `mngmt-status`, `process-status` |
| Blue Coat ProxySG | hardware, CPU, memory, `security-status` |
| Blue Coat ProxyAV | CPU, memory, `security-status`, licenses, connections |
| Check Point | hardware, CPU, memory, HA, `fw-policy`, `fw-connections`, `svn-status`, `mngmt-status`, `vpn-status` |
| Clavister | hardware, CPU, memory |
| Cumulus Linux | hardware, CPU, memory |
| Dell EMC OS10 | hardware, CPU, memory, BGP |
| DrayTek Vigor | hardware, CPU, memory |
| Edgecore SONiC | hardware, CPU, memory |
| Eltex | hardware, CPU, HA |
| Foundry, Brocade IronWare | hardware, CPU, memory, load balancer |
| FRITZ!Box (UPnP) | everything, also interfaces and smart home |
| HP ProCurve | hardware, CPU, memory |
| HP Comware, H3C | hardware, CPU, memory |
| Huawei | hardware, CPU, memory, access points, BGP, `interface-vlan-count-macs` |
| Juniper: Junos, SRX, NetScreen, IVE | hardware, CPU, memory, BGP, HA, users |
| Lancom | hardware, CPU, memory, interfaces |
| Lantronix SLS | hardware |
| Nortel | hardware, CPU, memory |
| OneAccess OneOS | hardware, CPU, memory |
| Palo Alto | hardware, CPU, memory, HA, `session-usage`, `security-status` |
| Pulse Secure, Ivanti | hardware, CPU, memory, users |
| QSC Audio | hardware, CPU, memory |
| Riverbed SteelHead | hardware, CPU, memory, disks, processes, uptime |
| SecureOS | hardware, CPU, memory |
| Skyhigh Secure Web Gateway | hardware, CPU, memory |
| TP-Link | CPU, memory |
| Versa | hardware, CPU, memory, BGP |
| Vormetric | hardware, CPU, memory |
| ZPE Nodegrid | hardware, CPU, memory |

Allied Telesyn and Netgear are not listed, because the Perl plugin has no working
checks of its own for them either.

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
