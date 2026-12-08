"""Read-only macOS system probes for CCGuard: no network requests, no writes, no prompts."""
import ipaddress
from pathlib import Path
import platform
import re
import subprocess

# Representative public IPv4 addresses spanning both halves (0/1 and 128/1) to resolve
# split-tunnel default routing purely in memory (never contacted on the network).
PUBLIC_SAMPLE_IPS = (
    ipaddress.IPv4Address('1.1.1.1'),
    ipaddress.IPv4Address('8.8.8.8'),
    ipaddress.IPv4Address('104.18.0.1'),
    ipaddress.IPv4Address('160.79.104.1'),
    ipaddress.IPv4Address('223.5.5.5'),
)

VIRTUAL_IFACE_PREFIXES = (
    'lo', 'utun', 'awdl', 'llw', 'bridge', 'gif', 'stf', 'anpi', 'ap', 'pdp_ip',
    'ipsec', 'feth', 'pktap', 'xhc', 'vhc', 'vmnet',
)


def _run(run, argv, timeout=8):
    try:
        return run(argv, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                   encoding='utf-8', errors='replace', timeout=timeout)
    except (OSError, subprocess.TimeoutExpired):
        return None


def parse_processes(text):
    """Extract sorted unique process basenames from `ps -ax -o comm=` output."""
    names = set()
    for raw in str(text or '').splitlines():
        line = raw.strip()
        if not line:
            continue
        names.add(Path(line).name)
    return sorted(names, key=str.casefold)


def parse_hardware_ports(text):
    """Map BSD device name (en0, bridge0) to hardware port label from `networksetup -listallhardwareports`."""
    mapping = {}
    current_port = ''
    for raw in str(text or '').splitlines():
        line = raw.strip()
        if line.startswith('Hardware Port:'):
            current_port = line.split(':', 1)[1].strip()
        elif line.startswith('Device:'):
            dev = line.split(':', 1)[1].strip()
            if dev and current_port:
                mapping[dev] = current_port
            current_port = ''
    return mapping


def parse_network_services(text):
    """Active service names from `networksetup -listallnetworkservices` (skips header and `*` disabled)."""
    services = []
    for raw in str(text or '').splitlines():
        line = raw.strip()
        if not line or line.startswith('An asterisk') or line.startswith('*'):
            continue
        services.append(line)
    return services


def parse_ifconfig(text):
    """Parse `ifconfig -a` into per-interface dicts with Up/Down status, IPv4, and global IPv6."""
    interfaces = []
    current = None
    for raw in str(text or '').splitlines():
        if not raw.strip():
            continue
        if not raw[0].isspace():
            match = re.match(r'^([A-Za-z0-9_.-]+):\s+flags=\d+<([^>]*)>', raw)
            if not match:
                current = None
                continue
            name = match.group(1)
            flags = {item.strip().upper() for item in match.group(2).split(',') if item.strip()}
            current = {
                'name': name,
                'up': 'UP' in flags,
                'running': 'RUNNING' in flags,
                'has_status': False,
                'status_text': '',
                'ipv4': [],
                'ipv6': [],
                'ipv6_global': [],
            }
            interfaces.append(current)
            continue
        if current is None:
            continue
        line = raw.strip()
        if line.startswith('status:'):
            current['has_status'] = True
            current['status_text'] = line.split(':', 1)[1].strip().lower()
        elif line.startswith('inet '):
            parts = line.split()
            if len(parts) >= 2:
                addr = parts[1].split('%', 1)[0]
                try:
                    ipaddress.IPv4Address(addr)
                except ValueError:
                    pass
                else:
                    current['ipv4'].append(addr)
        elif line.startswith('inet6 '):
            parts = line.split()
            if len(parts) >= 2:
                addr = parts[1].split('%', 1)[0]
                try:
                    ip6 = ipaddress.IPv6Address(addr)
                except ValueError:
                    pass
                else:
                    current['ipv6'].append(addr)
                    if not ip6.is_link_local and not ip6.is_loopback and not ip6.is_unspecified:
                        current['ipv6_global'].append(addr)
    for item in interfaces:
        if item['has_status']:
            is_up = item['up'] and item['status_text'] == 'active'
        else:
            is_up = item['up'] and item['running']
        item['Status'] = 'Up' if is_up else 'Down'
    return interfaces


def _parse_bsd_cidr(dest):
    """Parse macOS `netstat -rn -f inet` destinations like `default`, `1`, `2/7`, `128.0/1`."""
    dest = str(dest or '').strip()
    if not dest:
        return None
    if dest == 'default':
        return ipaddress.IPv4Network('0.0.0.0/0')
    if '/' in dest:
        addr_part, prefix_part = dest.split('/', 1)
        if not prefix_part.isdigit():
            return None
        prefix = int(prefix_part)
    else:
        addr_part, prefix = dest, None
    octets = addr_part.split('.')
    if not 1 <= len(octets) <= 4 or any(not o.isdigit() or not 0 <= int(o) <= 255 for o in octets):
        return None
    if prefix is None:
        prefix = len(octets) * 8
    if not 0 <= prefix <= 32:
        return None
    padded = '.'.join(octets + ['0'] * (4 - len(octets)))
    try:
        return ipaddress.IPv4Network('%s/%d' % (padded, prefix), strict=False)
    except ValueError:
        return None


def parse_netstat_inet(text):
    """Parse `netstat -rn -f inet` into [{'network', 'gateway', 'flags', 'netif', 'is_default'}]."""
    routes = []
    in_inet = False
    for raw in str(text or '').splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith('Internet6:'):
            in_inet = False
            continue
        if line.startswith('Internet:'):
            in_inet = True
            continue
        if line.startswith('Destination'):
            in_inet = True
            continue
        if not in_inet:
            continue
        parts = line.split()
        if len(parts) < 4:
            continue
        dest, gateway, flags, netif = parts[0], parts[1], parts[2], parts[3]
        if 'U' not in flags or 'R' in flags or 'B' in flags:
            continue
        net = _parse_bsd_cidr(dest)
        if net is None or netif.startswith('lo'):
            continue
        routes.append({
            'network': net,
            'gateway': gateway,
            'flags': flags,
            'netif': netif,
            'is_default': net.prefixlen == 0,
        })
    return routes


def effective_public_routes(routes, tun_ifaces=()):
    """Compute effective IPv4 routing entries via in-memory Longest Prefix Match.

    macOS VPN/TUN clients commonly leave `default` on `en0` while installing split routes
    (such as `1/8..128/1` or `0/1 + 128/1`) pointing to `utunX`. Resolving representative public
    IPs in memory identifies whether all public traffic actually exits through TUN.
    """
    if not routes:
        return []
    tun_set = {name.casefold() for name in (tun_ifaces or ())}
    defaults = [r for r in routes if r['is_default']]
    matched_ifaces = []
    split_hits = 0
    for ip in PUBLIC_SAMPLE_IPS:
        best = None
        for route in routes:
            if ip in route['network']:
                if best is None or route['network'].prefixlen > best['network'].prefixlen:
                    best = route
        if best is not None:
            matched_ifaces.append(best['netif'])
            if not best['is_default']:
                split_hits += 1

    normalized = []
    if matched_ifaces and all(iface.casefold() in tun_set for iface in matched_ifaces) and split_hits > 0:
        primary = matched_ifaces[0]
        normalized.append({
            'InterfaceAlias': primary,
            'RouteMetric': 0,
            'InterfaceMetric': 0,
            'kind': 'split',
            'split_count': sum(1 for r in routes if r['netif'].casefold() in tun_set and not r['is_default']),
        })
    for route in defaults:
        normalized.append({
            'InterfaceAlias': route['netif'],
            'RouteMetric': 1 if normalized else 0,
            'InterfaceMetric': 0,
            'kind': 'default',
        })
    if not normalized and matched_ifaces:
        normalized.append({
            'InterfaceAlias': matched_ifaces[0],
            'RouteMetric': 0,
            'InterfaceMetric': 0,
            'kind': 'split',
        })
    return normalized


def parse_networksetup_dns(text):
    """Parse `networksetup -getdnsservers <service>` into IPv4 strings ([] when DHCP/unset)."""
    servers = []
    for raw in str(text or '').splitlines():
        line = raw.strip()
        if not line or "aren't any DNS" in line or 'Error' in line:
            continue
        try:
            ip = ipaddress.ip_address(line)
        except ValueError:
            continue
        if ip.version == 4:
            servers.append(str(ip))
    return servers


def parse_scutil_dns(text):
    """Parse `scutil --dns` into ({iface: [ipv4,...]}, [global_ipv4,...])."""
    by_iface = {}
    global_dns = []
    in_scoped = False
    cur_servers = []
    cur_iface = None

    def flush():
        nonlocal cur_servers, cur_iface
        if cur_servers:
            if in_scoped and cur_iface:
                by_iface.setdefault(cur_iface, [])
                for ip in cur_servers:
                    if ip not in by_iface[cur_iface]:
                        by_iface[cur_iface].append(ip)
            elif not in_scoped and not global_dns:
                global_dns.extend(cur_servers)
        cur_servers = []
        cur_iface = None

    for raw in str(text or '').splitlines():
        line = raw.strip()
        if 'for scoped queries' in line:
            flush()
            in_scoped = True
            continue
        if line.startswith('resolver #'):
            flush()
            continue
        if line.startswith('nameserver['):
            val = line.split(':', 1)[1].strip()
            try:
                ip = ipaddress.ip_address(val)
                if ip.version == 4:
                    cur_servers.append(str(ip))
            except ValueError:
                pass
        elif line.startswith('if_index'):
            match = re.search(r'\(([^)]+)\)', line)
            if match:
                cur_iface = match.group(1).strip()
    flush()
    return by_iface, global_dns


def parse_networksetup_info(text):
    """Parse `networksetup -getinfo <service>` for IPv6 configuration mode."""
    ipv6_mode = ''
    for raw in str(text or '').splitlines():
        line = raw.strip()
        if line.startswith('IPv6:'):
            ipv6_mode = line.split(':', 1)[1].strip()
            break
    return {'ipv6_mode': ipv6_mode}


def parse_pf_info(text):
    """Parse `pfctl -s info` for enabled state."""
    match = re.search(r'^Status:\s*(Enabled|Disabled)\b', str(text or ''), re.M | re.I)
    if not match:
        return None
    return {'enabled': match.group(1).lower() == 'enabled'}


def parse_pf_rules(anchor_rules_text, main_rules_text=''):
    """Parse `pfctl -a ccguard -sr` and main ruleset into (has_block_out, allow_rule_names)."""
    anchor_lines = [line.strip() for line in str(anchor_rules_text or '').splitlines() if line.strip()]
    has_anchor_ref = True
    if main_rules_text:
        has_anchor_ref = bool(re.search(r'\banchor\s+"?ccguard"?', main_rules_text))
    block_out = any(re.match(r'^block\b.*\bout\b', line) for line in anchor_lines)
    allow_names = []
    for line in anchor_lines:
        if re.match(r'^pass\b.*\bout\b', line):
            label = re.search(r'\blabel\s+"([^"]+)"', line)
            allow_names.append(label.group(1) if label else 'guardian-pf-rule')
    return (has_anchor_ref and block_out), allow_names


def _is_virtual_iface(name):
    low = str(name or '').lower()
    return any(low.startswith(prefix) for prefix in VIRTUAL_IFACE_PREFIXES)


def build_adapters(ifconfig_rows, hardware_ports, active_services, routes):
    """Classify macOS interfaces into TUN candidates and physical adapters."""
    active_set = set(active_services or ())
    route_public_tuns = {
        r['netif'].casefold() for r in (routes or [])
        if r['netif'].lower().startswith('utun') and not r['is_default']
    }
    adapters = []
    for row in ifconfig_rows:
        name = row['name']
        low = name.lower()
        port_label = hardware_ports.get(name, '')
        is_utun = low.startswith('utun')
        is_tun = bool(is_utun and row['Status'] == 'Up' and (row['ipv4'] or low in route_public_tuns))
        is_physical = bool(
            not is_utun
            and not _is_virtual_iface(name)
            and (low.startswith('en') or bool(port_label))
            and (not active_set or not port_label or port_label in active_set)
        )
        desc = port_label or ('macOS TUN' if is_utun else name)
        adapters.append({
            'Name': name,
            'InterfaceDescription': desc,
            'Status': row['Status'],
            'ipv4': list(row['ipv4']),
            'ipv6_global': list(row['ipv6_global']),
            'is_tun': is_tun,
            'is_physical': is_physical,
            'service': port_label,
        })
    return adapters


class MacProbes:
    """Read-only macOS system queries using built-in CLI tools (no elevation, no network)."""

    def __init__(self, run=subprocess.run, try_sudo_n=True):
        self.run = run
        self.try_sudo_n = try_sudo_n

    def close(self):
        pass

    def _pfctl(self, args):
        proc = _run(self.run, ['pfctl'] + list(args), timeout=5)
        if proc is not None and proc.returncode == 0:
            return proc.stdout
        if self.try_sudo_n:
            err = ((proc.stderr if proc else '') or '').lower()
            if proc is None or 'permission denied' in err or 'operation not permitted' in err:
                sproc = _run(self.run, ['sudo', '-n', 'pfctl'] + list(args), timeout=5)
                if sproc is not None and sproc.returncode == 0:
                    return sproc.stdout
        return None

    def collect(self):
        if platform.system() != 'Darwin':
            return None
        ps_proc = _run(self.run, ['ps', '-ax', '-o', 'comm='], timeout=6)
        if_proc = _run(self.run, ['ifconfig', '-a'], timeout=6)
        rt_proc = _run(self.run, ['netstat', '-rn', '-f', 'inet'], timeout=6)
        hw_proc = _run(self.run, ['networksetup', '-listallhardwareports'], timeout=6)
        svc_proc = _run(self.run, ['networksetup', '-listallnetworkservices'], timeout=6)
        dns_sc_proc = _run(self.run, ['scutil', '--dns'], timeout=6)

        processes = parse_processes(ps_proc.stdout) if ps_proc and ps_proc.returncode == 0 else None
        ifconfig_rows = parse_ifconfig(if_proc.stdout) if if_proc and if_proc.returncode == 0 else None
        raw_routes = parse_netstat_inet(rt_proc.stdout) if rt_proc and rt_proc.returncode == 0 else None
        hw_ports = parse_hardware_ports(hw_proc.stdout) if hw_proc and hw_proc.returncode == 0 else {}
        services = parse_network_services(svc_proc.stdout) if svc_proc and svc_proc.returncode == 0 else []

        adapters = None
        if ifconfig_rows is not None:
            adapters = build_adapters(ifconfig_rows, hw_ports, services, raw_routes or [])

        tun_names = [a['Name'] for a in (adapters or []) if a.get('is_tun')]
        routes = effective_public_routes(raw_routes, tun_names) if raw_routes is not None else None

        sc_by_iface, sc_global = parse_scutil_dns(dns_sc_proc.stdout) if dns_sc_proc and dns_sc_proc.returncode == 0 else ({}, [])
        dns_rows = []
        ipv6_rows = []
        if adapters is not None:
            for adapter in adapters:
                if not adapter.get('is_physical') or adapter.get('Status') != 'Up':
                    continue
                iface = adapter['Name']
                svc = adapter.get('service')
                servers = []
                if svc and svc in services:
                    ns_dns = _run(self.run, ['networksetup', '-getdnsservers', svc], timeout=5)
                    if ns_dns and ns_dns.returncode == 0:
                        servers = parse_networksetup_dns(ns_dns.stdout)
                if not servers:
                    servers = sc_by_iface.get(iface) or sc_global
                dns_rows.append({'InterfaceAlias': iface, 'ServerAddresses': list(servers)})

                v6_enabled = bool(adapter.get('ipv6_global'))
                if svc and svc in services:
                    ns_info = _run(self.run, ['networksetup', '-getinfo', svc], timeout=5)
                    if ns_info and ns_info.returncode == 0:
                        mode = parse_networksetup_info(ns_info.stdout)['ipv6_mode'].lower()
                        if mode and mode not in ('off', 'link-local only'):
                            v6_enabled = True
                ipv6_rows.append({'Name': iface, 'Enabled': v6_enabled})

        firewall = None
        rules = None
        pf_permission_denied = False
        pf_info_text = self._pfctl(['-s', 'info'])
        if pf_info_text is None:
            pf_permission_denied = True
        else:
            pf_info = parse_pf_info(pf_info_text)
            if pf_info is not None:
                anchor_text = self._pfctl(['-a', 'ccguard', '-sr']) or ''
                main_text = self._pfctl(['-sr']) or ''
                block_out, allow_names = parse_pf_rules(anchor_text, main_text)
                firewall = [{
                    'Name': 'PF (ccguard)',
                    'Enabled': pf_info['enabled'],
                    'DefaultOutboundAction': 'Block' if (pf_info['enabled'] and block_out) else 'Allow',
                }]
                rules = allow_names

        return {
            'platform': 'Darwin',
            'processes': processes,
            'adapters': adapters,
            'routes': routes,
            'firewall': firewall,
            'rules': rules,
            'pf_permission_denied': pf_permission_denied,
            'dns': dns_rows if adapters is not None else None,
            'ipv6': ipv6_rows if adapters is not None else None,
        }
