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
| Walk files, milestone 1 | 729 | 712 | 17 | 0 |
| Network, SNMP v2c, milestone 1 | 311 | 308 | 3 | 0 |
| Walk files, new vendors | 220 | 220 | 0 | 0 |
| Network, new vendors | 44 | 42 | 2 | 0 |

"Same" includes 19 cases with another order of messages, which is random in Perl.

SNMP v1 was compared with Perl in 14 cases. SNMP v3 was only checked with a
simulator (no authentication, MD5, SHA, SHA-256, SHA-512, DES, AES, AES-256),
because the Perl module Crypt::DES was missing. AES-192 is not tested.

## In progress

Milestone 2, real devices:

- [x] First run of both plugins side by side on a monitoring satellite, without changes in Icinga
- [x] Fix uptime for devices without a description and for Brocade switches
- [x] Arista, Fortigate, F5 BIG-IP and Brocade FabOS: hardware, CPU, memory
- [x] Second run with these fixes: 112 commands, no unexplained difference. Arista could not be compared,
      the installed Perl plugin cannot log in there
- [x] Version of the installed Perl plugin: 12.4.0.3
- [x] Arista returns plausible values on 14 switches, optical transceivers are fixed
- [ ] Compare the values of one Arista switch with its command line
- [x] SNMP v3 with SHA and AES-128 compared with the Perl plugin, SHA-256 with AES-256 works on Arista
- [ ] Compare other SNMP v3 protocols with the Perl plugin
- [ ] Fix the differences, add an anonymized test case for each

## Next

Milestone 3, benchmark:

- [ ] Script which runs both plugins on a list of devices and modes
- [ ] Measure run time, CPU time, memory and number of SNMP packets

Milestone 4, production:

- [ ] Check if existing state files of the Perl plugin can be reused
- [ ] Package or other way to install and to roll back
- [ ] Replace the Perl plugin for a small group of hosts first

Later:

- [ ] Rest of the new vendors: Arista BGP and err-disabled ports, F5 load balancer, HA and config modes,
      Fortigate VRRP, Fortimail, Brocade interfaces
- [ ] Other vendors
- [ ] Follow new upstream releases
- [ ] Extensions (`my-*` modes), only if somebody needs them
