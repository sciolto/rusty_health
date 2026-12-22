# check_nwc_health in Rust

A port of the monitoring plugin
[check_nwc_health](https://github.com/lausser/check_nwc_health) by Gerhard
Lausser, ConSol Labs. It checks network devices with SNMP: hardware, CPU,
memory, interfaces, routing, VPN and more.

It is meant as a drop-in replacement for the Perl plugin: same options, mode
names, messages, performance data and exit codes, but a single binary which does
not need Perl or any modules. It follows version 12.18 (commit 3325035).

**Status:** in test on real devices. Compare it with the Perl plugin on your own
devices before you rely on it.

* [INSTRUCTIONS.md](INSTRUCTIONS.md): build, use, compare with Perl, test
* [PLAN.md](PLAN.md): what is done, what is next

## Quick start

    cargo build --release
    target/release/check_nwc_health --hostname 10.0.0.1 --community public --mode hardware-health

`--help` lists all options and modes.

## What works

| Area | Supported |
|---|---|
| SNMP | v1, v2c, v3 (MD5, SHA, SHA-2; DES, AES), walk files with `--snmpwalk` |
| Interfaces | all `interface-*` modes, link aggregation |
| Routing | routes, ARP, BGP, OSPF v2/v3, VRRP, HSRP, EIGRP |
| Servers | Linux (net-snmp), HOST-RESOURCES-MIB, UCD-SNMP-MIB, LM-SENSORS-MIB |
| Cisco | IOS, IOS-XE, NX-OS, ASA, WLC, AsyncOS, CUCM, Prime NCS, Small Business, Viptela/SD-WAN, UCS, Firepower |
| Arista | hardware, CPU, memory |
| Fortinet | Fortigate: hardware, CPU, memory, HA, VPN |
| F5 | BIG-IP: hardware, CPU, memory |
| Brocade | FabOS: hardware, CPU, memory |

Devices of other vendors are recognized, but only modes which use standard MIBs
(interfaces, uptime, routing) work. The others end with UNKNOWN and "not yet
ported for this type of device".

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
