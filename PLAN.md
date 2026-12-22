# Plan

Goal: replace the Perl plugin check_nwc_health without changes in the monitoring
configuration.

Decisions:

* Drop-in replacement: output and exit codes are the same as in version 12.18,
  verified by comparison with the Perl plugin.
* First the core, standard MIBs and Cisco, then other vendors.
* Test data is synthetic, made from the MIBs.

## Done

Milestone 1, version 0.1.0:

- [x] SNMP v1, v2c and v3, walk files
- [x] Options, thresholds, performance data, state files, all output formats
- [x] MIB data of all vendors exported and embedded
- [x] Interfaces, routing, Linux and host resources
- [x] Cisco
- [x] Test script which compares with the Perl plugin, on files and over the network
- [x] Recorded results for `cargo test`
- [x] Static binary, runs on RHEL 8.10

Last comparison:

| | Cases | Same | Perl died or timed out | Different |
|---|---|---|---|---|
| Walk files, all devices | 1957 | 1937 | 20 | 0 |
| Network, SNMP v2c, all devices | 684 | 676 | 5 | 3 |

"Same" includes cases with another order of messages, which is random in Perl.

The 3 differences are `interface-errors` and `interface-health` of a synthetic
Fabric OS switch: over the network the original loses the names and counters of
two of five ports, the port shows all of them. The reason is not known yet.

SNMP v1 was compared with Perl in 14 cases. SNMP v3 was only checked with a
simulator (no authentication, MD5, SHA, SHA-256, SHA-512, DES, AES, AES-256),
because the Perl module Crypt::DES was missing. AES-192 is not tested.

## In progress

Milestone 2, real devices:

- [x] Run both plugins side by side on real devices, without changes in the monitoring
- [x] Fix uptime for devices without a description and for Brocade switches
- [x] Arista, Fortigate, F5 BIG-IP and Brocade FabOS: hardware, CPU, memory
- [x] Second run with these fixes: no unexplained difference
- [x] Fix the unit of Arista optical transceivers
- [ ] Compare other SNMP v3 protocols with the Perl plugin on real devices
- [ ] Compare the values of one Arista switch with its command line
- [x] Script for tests on several monitoring servers: `tools/field_test.py`
- [ ] Add an anonymized test case for each difference found

## Next

Milestone 3, benchmark:

- [x] Script which measures run time, CPU time and memory: `tools/bench.py`
- [x] Run it on real devices: 31 times less CPU time, 22 times less memory, see [README.md](README.md#benchmark)

Milestone 4, production:

- [ ] Check if existing state files of the Perl plugin can be reused
- [ ] Package or other way to install and to roll back
- [ ] Replace the Perl plugin for a small group of hosts first

Later:

- [x] Arista BGP and err-disabled ports, FortiGate VRRP, FortiMail, Brocade interfaces and MEOS
- [x] Foundry/IronWare without load balancer
- [x] F5 load balancer, HA and config modes, F5 VELOS
- [x] Check Point, Palo Alto, Juniper, Huawei, HP Comware/H3C, HP ProCurve, Aruba
- [x] Barracuda, Dell EMC OS10
- [x] Interfaces of local servers with Windows and Solaris
- [ ] Start the port on Windows and Solaris
- [ ] Test the checks of all vendors added since 0.3.0 on real devices
- [ ] Find out why Perl loses Fabric OS ports over the network
- [ ] Foundry load balancer
- [ ] Other vendors
- [ ] Follow new upstream releases
- [ ] Extensions (`my-*` modes), only if somebody needs them
