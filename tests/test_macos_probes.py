"""macOS read-only probes: parsing, TUN/split-route detection, PF fallback, and no IP/path leaks."""
import importlib
from pathlib import Path
import re
import subprocess
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
mp = importlib.import_module('macos_probes')


IFCONFIG_SAMPLE = """\
lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384
\tinet 127.0.0.1 netmask 0xff000000
\tinet6 ::1 prefixlen 128
\tinet6 fe80::1%lo0 prefixlen 64 scopeid 0x1
en4: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tstatus: inactive
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tinet6 fe80::463:457b:a5f7:ff21%en0 prefixlen 64 secured scopeid 0xe
\tinet 192.168.0.107 netmask 0xffffff00 broadcast 192.168.0.255
\tstatus: active
awdl0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tinet6 fe80::fc88:99ff:fe2b:69b4%awdl0 prefixlen 64 scopeid 0x10
\tstatus: active
utun0: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1500
\tinet6 fe80::1538:5343:84c1:ed64%utun0 prefixlen 64 scopeid 0x13
utun6: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 9000
\tinet 198.18.0.1 --> 198.18.0.1 netmask 0xfffffffc
\tnd6 options=201<PERFORMNUD,DAD>
"""

NETSTAT_SPLIT = """\
Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
default            192.168.0.1        UGScg                 en0
1                  198.18.0.1         UGSc                utun6
2/7                198.18.0.1         UGSc                utun6
4/6                198.18.0.1         UGSc                utun6
8/5                198.18.0.1         UGSc                utun6
16/4               198.18.0.1         UGSc                utun6
32/3               198.18.0.1         UGSc                utun6
64/2               198.18.0.1         UGSc                utun6
127                127.0.0.1          UCS                   lo0
128.0/1            198.18.0.1         UGSc                utun6
"""

HW_PORTS = """\
Hardware Port: Wi-Fi
Device: en0
Ethernet Address: 34:b1:eb:e9:99:f4

Hardware Port: Thunderbolt Bridge
Device: bridge0
Ethernet Address: 36:39:c3:cd:3c:00
"""

SERVICES = """\
An asterisk (*) denotes that a network service is disabled.
*USB 10/100/1000 LAN
Wi-Fi
Thunderbolt Bridge
"""

SCUTIL_DNS = """\
DNS configuration

resolver #1
  nameserver[0] : 223.5.5.5
  flags    : Request A records

DNS configuration (for scoped queries)

resolver #1
  nameserver[0] : 198.18.0.2
  if_index : 14 (en0)
  flags    : Scoped, Request A records
"""


class Parsers(unittest.TestCase):
    def test_parse_processes_extracts_basenames(self):
        out = mp.parse_processes('/sbin/launchd\n/Applications/FlClash.app/Contents/MacOS/FlClashCore\n')
        self.assertEqual(out, ['FlClashCore', 'launchd'])

    def test_parse_ifconfig_and_build_adapters_ignores_system_utuns_and_inactive_en(self):
        rows = mp.parse_ifconfig(IFCONFIG_SAMPLE)
        by_name = {r['name']: r for r in rows}
        self.assertEqual(by_name['en4']['Status'], 'Down')
        self.assertEqual(by_name['en0']['Status'], 'Up')
        self.assertEqual(by_name['utun6']['Status'], 'Up')

        routes = mp.parse_netstat_inet(NETSTAT_SPLIT)
        adapters = mp.build_adapters(rows, mp.parse_hardware_ports(HW_PORTS), mp.parse_network_services(SERVICES), routes)
        ad_map = {a['Name']: a for a in adapters}
        self.assertFalse(ad_map['utun0']['is_tun'])
        self.assertTrue(ad_map['utun6']['is_tun'])
        self.assertTrue(ad_map['en0']['is_physical'])
        self.assertFalse(ad_map['awdl0']['is_physical'])
        self.assertFalse(ad_map['lo0']['is_physical'])

    def test_split_routes_resolve_public_traffic_via_tun(self):
        routes = mp.parse_netstat_inet(NETSTAT_SPLIT)
        eff = mp.effective_public_routes(routes, ['utun6'])
        self.assertEqual(eff[0]['InterfaceAlias'], 'utun6')
        self.assertEqual(eff[0]['kind'], 'split')
        self.assertEqual(eff[0]['RouteMetric'], 0)
        self.assertEqual(eff[1]['InterfaceAlias'], 'en0')
        self.assertGreater(eff[1]['RouteMetric'], eff[0]['RouteMetric'])

    def test_default_route_without_tun_picks_en0(self):
        text = """\
Internet:
Destination        Gateway            Flags               Netif Expire
default            192.168.0.1        UGScg                 en0
"""
        eff = mp.effective_public_routes(mp.parse_netstat_inet(text), ['utun6'])
        self.assertEqual(len(eff), 1)
        self.assertEqual(eff[0]['InterfaceAlias'], 'en0')

    def test_dns_and_ipv6_and_pf_parsers(self):
        self.assertEqual(mp.parse_networksetup_dns("There aren't any DNS Servers set on Wi-Fi.\n"), [])
        self.assertEqual(mp.parse_networksetup_dns("198.18.0.2\n2001:db8::1\n"), ['198.18.0.2'])
        by_iface, g = mp.parse_scutil_dns(SCUTIL_DNS)
        self.assertEqual(by_iface['en0'], ['198.18.0.2'])
        self.assertEqual(g, ['223.5.5.5'])
        self.assertEqual(mp.parse_networksetup_info('IPv6: Link-local only\n')['ipv6_mode'], 'Link-local only')
        self.assertEqual(mp.parse_pf_info('Status: Enabled for 0 days\n'), {'enabled': True})
        block, rules = mp.parse_pf_rules(
            'pass out quick on utun6 all label "guardian-tun"\nblock drop out all\n',
            'anchor "ccguard"\nload anchor "ccguard" from "/etc/pf.anchors/ccguard"\n',
        )
        self.assertTrue(block)
        self.assertEqual(rules, ['guardian-tun'])


class Collect(unittest.TestCase):
    def test_collect_returns_none_off_darwin(self):
        with patch.object(mp.platform, 'system', return_value='Windows'):
            self.assertIsNone(mp.MacProbes().collect())

    def test_collect_handles_pf_permission_denied_without_sudo_prompt(self):
        responses = {
            ('ps', '-ax', '-o', 'comm='): subprocess.CompletedProcess([], 0, '/Applications/FlClash.app/Contents/MacOS/FlClashCore\n'),
            ('ifconfig', '-a'): subprocess.CompletedProcess([], 0, IFCONFIG_SAMPLE),
            ('netstat', '-rn', '-f', 'inet'): subprocess.CompletedProcess([], 0, NETSTAT_SPLIT),
            ('networksetup', '-listallhardwareports'): subprocess.CompletedProcess([], 0, HW_PORTS),
            ('networksetup', '-listallnetworkservices'): subprocess.CompletedProcess([], 0, SERVICES),
            ('scutil', '--dns'): subprocess.CompletedProcess([], 0, SCUTIL_DNS),
            ('networksetup', '-getdnsservers', 'Wi-Fi'): subprocess.CompletedProcess([], 0, "There aren't any DNS Servers set on Wi-Fi.\n"),
            ('networksetup', '-getinfo', 'Wi-Fi'): subprocess.CompletedProcess([], 0, 'IPv6: Off\n'),
            ('pfctl', '-s', 'info'): subprocess.CompletedProcess([], 1, '', 'pfctl: /dev/pf: Permission denied\n'),
            ('sudo', '-n', 'pfctl', '-s', 'info'): subprocess.CompletedProcess([], 1, '', 'sudo: a password is required\n'),
        }

        def fake_run(argv, **kwargs):
            return responses[tuple(argv)]

        with patch.object(mp.platform, 'system', return_value='Darwin'):
            raw = mp.MacProbes(run=fake_run).collect()
        self.assertEqual(raw['platform'], 'Darwin')
        self.assertTrue(raw['pf_permission_denied'])
        self.assertIsNone(raw['firewall'])
        self.assertIsNone(raw['rules'])
        self.assertEqual(raw['dns'], [{'InterfaceAlias': 'en0', 'ServerAddresses': ['198.18.0.2']}])
        self.assertEqual(raw['ipv6'], [{'Name': 'en0', 'Enabled': False}])

    def test_collect_reads_pf_when_available(self):
        responses = {
            ('ps', '-ax', '-o', 'comm='): subprocess.CompletedProcess([], 0, 'FlClashCore\n'),
            ('ifconfig', '-a'): subprocess.CompletedProcess([], 0, IFCONFIG_SAMPLE),
            ('netstat', '-rn', '-f', 'inet'): subprocess.CompletedProcess([], 0, NETSTAT_SPLIT),
            ('networksetup', '-listallhardwareports'): subprocess.CompletedProcess([], 0, HW_PORTS),
            ('networksetup', '-listallnetworkservices'): subprocess.CompletedProcess([], 0, SERVICES),
            ('scutil', '--dns'): subprocess.CompletedProcess([], 0, SCUTIL_DNS),
            ('networksetup', '-getdnsservers', 'Wi-Fi'): subprocess.CompletedProcess([], 0, '198.18.0.2\n'),
            ('networksetup', '-getinfo', 'Wi-Fi'): subprocess.CompletedProcess([], 0, 'IPv6: Automatic\n'),
            ('pfctl', '-s', 'info'): subprocess.CompletedProcess([], 0, 'Status: Enabled\n'),
            ('pfctl', '-a', 'ccguard', '-sr'): subprocess.CompletedProcess([], 0, 'pass out on utun6 all label "guardian-tun"\nblock drop out all\n'),
            ('pfctl', '-sr'): subprocess.CompletedProcess([], 0, 'anchor "ccguard"\n'),
        }

        def fake_run(argv, **kwargs):
            return responses[tuple(argv)]

        with patch.object(mp.platform, 'system', return_value='Darwin'):
            raw = mp.MacProbes(run=fake_run).collect()
        self.assertFalse(raw['pf_permission_denied'])
        self.assertEqual(raw['firewall'], [{'Name': 'PF (ccguard)', 'Enabled': True, 'DefaultOutboundAction': 'Block'}])
        self.assertEqual(raw['rules'], ['guardian-tun'])
        self.assertEqual(raw['ipv6'], [{'Name': 'en0', 'Enabled': True}])


if __name__ == '__main__':
    unittest.main()
