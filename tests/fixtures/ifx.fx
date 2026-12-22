# interfaces with etherlike, rmon, vlans and addresses
%include _sys
%include _if
@ EtherLike-MIB dot3StatsAlignmentErrors:c dot3StatsFCSErrors:c dot3StatsLateCollisions:c dot3StatsDuplexStatus:i
1 | 0 > 5 > 5 | 0 > 500 > 501 | 1 > 1 > 1 | 3
2 | 0 | 0 | 0 | 1
4 | 0 > 1 > 2 | 0 > 2 > 3 | 0 > 9000 > 9001 | 2
7 | 0 | 0 | 0 | 1
8 | 0 | 0 | 0 | 2
@ EtherLike-MIB dot3HCStatsFCSErrors:C
4 | 0 > 100000 > 100001
@ RMON-MIB etherStatsIndex:i etherStatsDataSource:o etherStatsCRCAlignErrors:c
1 | 1 | 1.3.6.1.2.1.2.2.1.1.1 | 1 > 5 > 9
2 | 2 | 1.3.6.1.2.1.2.2.1.1.2 | 1 > 5 > 9
4 | 4 | 1.3.6.1.2.1.2.2.1.1.4 | 1 > 50000 > 50000
@ BRIDGE-MIB dot1dBasePortIfIndex:i
1 | 1
2 | 2
3 | 4
@ Q-BRIDGE-MIB dot1qVlanStaticName:s
1 | default
10 | office
@ Q-BRIDGE-MIB dot1qVlanCurrentEgressPorts:h dot1qVlanCurrentUntaggedPorts:h
0.1 | E0 00 00 00 | 80 00 00 00
0.10 | 20 00 00 00 | 20 00 00 00
IP-MIB::ipv4InterfaceTableLastChange.0 = t:500
IP-MIB::ipv6InterfaceTableLastChange.0 = t:500
@ IP-MIB ipAddressIfIndex:i ipAddressType:i
1.4.10.0.0.1 | 1 | 1
1.4.10.0.10.1 | 5 | 1
2.16.32.1.13.184.0.0.0.0.0.0.0.0.0.0.0.1 | 5 | 1
@ SAVI-MIB saviObjectsIfTrustStatus:i
1.1 | 1
1.2 | 2
1.4 | 4
