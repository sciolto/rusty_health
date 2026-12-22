# Security

## Report a vulnerability

Please do **not** open a public issue for a vulnerability. Use
[Report a vulnerability](https://github.com/sciolto/rusty_health/security/advisories/new)
on the Security page of this repository. Only the maintainer can read the report.

Helpful information: the output of `-V`, the mode, the options without
credentials, and how to reproduce the problem.

This is a spare time project. There is no guaranteed response time, and only the
latest version gets fixes.

Problems which also exist in the Perl plugin should be reported to
[its authors](https://github.com/lausser/check_nwc_health), too.

## Do not post sensitive data

This applies to issues, pull requests and vulnerability reports. Remove or
replace these before you post anything:

* SNMP communities, user names and passwords
* host names, IP and MAC addresses, serial numbers, interface descriptions,
  locations and contacts
* **SNMP walks.** They contain most of the above and describe your network. Post
  only the few lines which are necessary, with changed values.
* output of `--mode walk`: it contains commands with your credentials
* output of `-vvv`, state files and captured check commands

If you posted a community or a password by mistake, change it on your devices.
Deleting the post is not enough, somebody may have copied it.

## Things to know when you use it

* **Credentials on the command line** are visible to other local users in the
  process list while a check runs, as with the Perl plugin.
* **SNMP v1 and v2c** send the community and all data without encryption. Prefer
  SNMP v3 with authentication and encryption, for example SHA-256 and AES. MD5
  and DES are only there for old devices.
* **Use a read-only SNMP user** and allow access only from the monitoring server.
  The plugin never needs write access.
* **Root is not necessary.** Run the plugin as the user of the monitoring system.
* **The binary in `bin/`** is built with `tools/release.sh`. The checksum next to
  it detects a damaged download, but not a manipulated repository. If in doubt,
  build it yourself, see [INSTRUCTIONS.md](INSTRUCTIONS.md).
