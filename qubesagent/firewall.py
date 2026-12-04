# vim: fileencoding=utf-8

#
# The Qubes OS Project, https://www.qubes-os.org/
#
# Copyright (C) 2016
#                   Marek Marczykowski-Górecki <marmarek@invisiblethingslab.com>
#
# This program is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation; either version 2 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License along
# with this program; if not, write to the Free Software Foundation, Inc.,
# 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA.
#
import logging
import os
import socket
import ipaddress
import subprocess
import pwd
import shutil
import time

import qubesdb
import sys

import signal


class RuleParseError(Exception):
    pass


class RuleApplyError(Exception):
    pass


class FirewallWorker(object):
    def __init__(self):
        self.terminate_requested = False
        self.qdb = qubesdb.QubesDB()
        self.log = logging.getLogger('qubes.firewall')
        self.log.addHandler(logging.StreamHandler(sys.stderr))

    def init(self):
        """Create appropriate chains/tables"""
        raise NotImplementedError

    def sd_notify(self, state):
        """Send notification to systemd, if available"""
        # based on sdnotify python module
        if 'NOTIFY_SOCKET' not in os.environ:
            return
        addr = os.environ['NOTIFY_SOCKET']
        if addr[0] == '@':
            addr = '\0' + addr[1:]
        try:
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
            sock.connect(addr)
            sock.sendall(state.encode())
        except:
            # generally ignore error on systemd notification
            pass

    def cleanup(self):
        """Remove tables/chains - reverse work done by init"""
        raise NotImplementedError

    def apply_rules(self, source_addr, rules):
        """Apply rules in given source address"""
        raise NotImplementedError

    def update_connected_ips(self, family):
        raise NotImplementedError

    def get_connected_ips(self, family):
        ips = self.qdb.read('/connected-ips6' if family == 6 else '/connected-ips')
        if ips is None:
            return []
        return ips.decode().split()

    def is_custom_persist_enabled(self) -> bool:
        """Check if the feature custom-persist is enabled on the current VM"""
        return os.path.isfile('/var/run/qubes-service/custom-persist')

    def run_firewall_dir(self):
        """Run scripts dir contents, before user script"""
        script_dir_paths = ['/etc/qubes/qubes-firewall.d']
        if not self.is_custom_persist_enabled():
            script_dir_paths.append('/rw/config/qubes-firewall.d')
        for script_dir_path in script_dir_paths:
            if not os.path.isdir(script_dir_path):
                continue
            for d_script in sorted(os.listdir(script_dir_path)):
                d_script_path = os.path.join(script_dir_path, d_script)
                if os.path.isfile(d_script_path) and \
                        os.access(d_script_path, os.X_OK):
                    subprocess.call([d_script_path])

    def run_user_script(self):
        """Run user script in /rw/config"""
        user_script_path = '/rw/config/qubes-firewall-user-script'
        if os.path.isfile(user_script_path) and \
                os.access(user_script_path, os.X_OK):
            subprocess.call([user_script_path])

    def read_rules(self, target):
        """Read rules from QubesDB and return them as a list of dicts"""
        entries = self.qdb.multiread('/qubes-firewall/{}/'.format(target))
        assert isinstance(entries, dict)
        # drop full path
        entries = dict(((k.split('/')[3], v.decode())
                        for k, v in entries.items()))
        if 'policy' not in entries:
            raise RuleParseError('No \'policy\' defined')
        policy = entries.pop('policy')
        rules = []
        for ruleno, rule in sorted(entries.items()):
            if len(ruleno) != 4 or not ruleno.isdigit():
                raise RuleParseError(
                    'Unexpected non-rule found: {}={}'.format(ruleno, rule))
            rule_dict = dict(elem.split('=') for elem in rule.split(' '))
            if 'action' not in rule_dict:
                raise RuleParseError('Rule \'{}\' lack action'.format(rule))
            rules.append(rule_dict)
        rules.append({'action': policy})
        return rules

    def resolve_dns(self, fqdn, family):
        """
        Resolve the given FQDN via DNS.
        :param fqdn: FQDN
        :param family: 4 or 6 for IPv4 or IPv6
        :return: see socket.getaddrinfo()
        :raises: RuleParseError
        """
        try:
            addrinfo = socket.getaddrinfo(fqdn, None,
                (socket.AF_INET6 if family == 6 else socket.AF_INET))
        except socket.gaierror as e:
            raise RuleParseError('Failed to resolve {}: {}'.format(
                fqdn, str(e)))
        except UnicodeError as e:
            raise RuleParseError('Invalid destination {}: {}'.format(
                fqdn, str(e)))
        return addrinfo


    def update_dns_info(self, source, dns):
        """
        Write resolved DNS addresses back to QubesDB. This can be useful
        for the user or DNS applications to pin these DNS addresses to the
        IPs resolved during firewall setup.

        :param source: VM IP
        :param dns: dict: hostname -> set of IP addresses
        :return: None
        """
        #clear old info
        self.qdb.rm('/dns/{}/'.format(source))

        for host, hostaddrs in dns.items():
            path = '/dns/{}/{}'.format(source, host)
            try:
                self.qdb.write(path, str(hostaddrs))
            except Exception as err:
                if len(path) > 64 and err.args == (0, 'Error'):
                    self.log.error(('Unable to add DNS information for {} ({})'
                        ' due to qubesdb path length limit').format(
                            host, source))
                    self.log.error('See https://github.com/QubesOS/'
                        'qubes-issues/issues/9084')
                else:
                    raise

    def update_handled(self, addr):
        """
        Update the QubesDB count of how often the given address was handled.
        User applications may watch these paths for count increases to remain
        up to date with QubesDB changes.
        """
        cnt = self.qdb.read('/qubes-firewall-handled/{}'.format(addr))
        try:
            cnt = int(cnt)
        except (TypeError, ValueError):
            cnt = 0
        self.qdb.write('/qubes-firewall-handled/{}'.format(addr), str(cnt+1))

    def list_targets(self):
        return set(t.split('/')[2] for t in self.qdb.list('/qubes-firewall/'))

    @staticmethod
    def _parse_port_range(dstports):
        parts = str(dstports).split('-')
        if len(parts) not in (1, 2) or not all(
            p.isascii() and p.isdigit() for p in parts
        ):
            raise RuleParseError(f'Invalid dstports: {dstports}')
        low, high = int(parts[0]), int(parts[-1])
        if not 0 <= low <= high <= 65535:
            raise RuleParseError(f'Invalid dstports: {dstports}')
        return low, high

    @staticmethod
    def _parse_icmptype(icmptype):
        text = str(icmptype)
        if not (text.isascii() and text.isdigit()):
            raise RuleParseError(f'Invalid icmptype: {icmptype}')
        val = int(text)
        if not 0 <= val <= 255:
            raise RuleParseError(f'Invalid icmptype: {icmptype}')
        return val

    def _dns_ips_for_family(self, family):
        resolv_ips = set()
        for dns_addr in self.dns_addresses(family):
            try:
                resolv_ips.add(ipaddress.ip_address(dns_addr.split('%', 1)[0]))
            except ValueError:
                pass
        qdb_ips = set()
        if family == 4:
            for key in (
                '/qubes-netvm-primary-dns',
                '/qubes-netvm-secondary-dns',
            ):
                val = self.qdb.read(key)
                if val:
                    try:
                        qdb_ips.add(
                            ipaddress.ip_address(val.decode('ascii').strip())
                        )
                    except (UnicodeDecodeError, ValueError):
                        pass
        return resolv_ips, qdb_ips

    def conntrack_drop(self, src, con):
        con_proto, con_dst, con_dport, *extra = con
        con_icmptype = extra[0] if extra else None
        family = 'ipv6' if self.is_ip6(con_dst) else 'ipv4'
        cmd = [
            'conntrack', '-D',
            '--family', family,
            '--src', src,
            '--dst', con_dst,
            '--proto', con_proto,
        ]
        if con_dport is not None:
            cmd.extend(['--dport', str(con_dport)])
        if con_icmptype is not None:
            icmp_opt = (
                '--icmpv6-type' if con_proto == 'icmpv6' else '--icmp-type'
            )
            cmd.extend([icmp_opt, str(con_icmptype)])
        try:
            subprocess.run(
                cmd,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
        except OSError as err:
            self.log.warning(
                'Failed to drop conntrack entry %r for %s: %s', con, src, err
            )

    def conntrack_get_connections(self, family, source):
        connections = set()
        try:
            with subprocess.Popen(
                ['conntrack', '-L', '--family', f'ipv{family}', '--src', source],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
            ) as p:
                for line in p.stdout:
                    line_split = line.decode('ascii', errors='replace').split()
                    if len(line_split) < 2:
                        continue

                    proto = (
                        line_split[1]
                        if line_split[0] == 'unknown'
                        else line_split[0]
                    )
                    seen_src = False
                    dst = None
                    dport = None
                    icmptype = None
                    for token in line_split[2:]:
                        if token.startswith('src='):
                            if seen_src:
                                break
                            seen_src = True
                        elif token.startswith('dst=') and dst is None:
                            dst = token[len('dst='):]
                        elif token.startswith('dport=') and dport is None:
                            dport = token[len('dport='):]
                        elif token.startswith('type=') and icmptype is None:
                            icmptype = token[len('type='):]

                    if not seen_src or not dst:
                        continue

                    if icmptype is not None and proto in ('icmp', 'icmpv6'):
                        connections.add((proto, dst, None, icmptype))
                    else:
                        connections.add((proto, dst, dport))
        except OSError as err:
            self.log.warning(
                'Failed to list conntrack entries for %s: %s', source, err
            )

        return connections

    def is_blocked(self, rules, con, dns, dns_ips=None):
        con_proto, con_dst, con_dport, *extra = con
        con_icmptype = extra[0] if extra else None
        con_dst_ip = ipaddress.ip_address(con_dst)
        family = con_dst_ip.version
        resolv_ips, qdb_ips = (
            self._dns_ips_for_family(family) if dns_ips is None else dns_ips
        )
        fullmask = '/128' if family == 6 else '/32'

        for rule in rules:
            if rule.get('proto'):
                rule_proto = (
                    'icmpv6'
                    if family == 6 and rule['proto'] == 'icmp'
                    else rule['proto']
                )
                if rule_proto != con_proto:
                    continue

            port_range = (
                self._parse_port_range(rule['dstports'])
                if rule.get('dstports') is not None
                else None
            )

            if rule.get('specialtarget') == 'dns':
                if port_range not in ((53, 53), None):
                    continue
                port_range = (53, 53)
                allowed_dns = (
                    resolv_ips | qdb_ips
                    if (resolv_ips or rule['action'] == 'drop')
                    else resolv_ips
                )
                if con_dst_ip not in allowed_dns:
                    continue

            if port_range is not None:
                if not rule.get('proto') and con_proto not in ('tcp', 'udp'):
                    continue
                if con_dport is None or not (
                    port_range[0] <= int(con_dport) <= port_range[1]
                ):
                    continue

            if rule.get('icmptype') is not None:
                expected_icmp = 'icmpv6' if family == 6 else 'icmp'
                rule_icmptype = self._parse_icmptype(rule['icmptype'])
                if (
                    con_proto != expected_icmp
                    or con_icmptype is None
                    or int(con_icmptype) != rule_icmptype
                ):
                    continue

            if (family == 4 and rule.get('dst6')) or (
                family == 6 and rule.get('dst4')
            ):
                continue

            if rule.get(f'dst{family}'):
                if con_dst_ip not in ipaddress.ip_network(
                    rule[f'dst{family}'], False
                ):
                    continue
            elif rule.get('dsthost'):
                if f'{con_dst}{fullmask}' not in dns[rule['dsthost']]:
                    continue

            return rule['action'] == 'drop'

        # Blocked by default
        return True

    @staticmethod
    def is_ip6(addr):
        return addr.count(':') > 0

    def log_error(self, msg):
        self.log.error(msg)

        user = (self.qdb.read('/default-user') or b'user').decode()
        try:
            uid = pwd.getpwnam(user).pw_uid
        except KeyError:
            uid = 1000

        try:
            subprocess.check_output(
                ['runuser', '-u', user, '--', 'notify-send', '-t', '8000',
                    '--icon=network-error', msg],
                env={'DISPLAY': ':0',
                    'PATH': '/usr/sbin:/usr/bin:/sbin:/bin',
                    #dbus address is needed on fedora, but optional on debian
                    'DBUS_SESSION_BUS_ADDRESS': 'unix:path=/run/user/{}/bus'.format(
                        uid)},
                stderr=subprocess.STDOUT,
            )
        except Exception as e:
            self.log.error(
                'Failed to notify the user about: {} ({})'.format(
                    msg, str(e)
                ))

    def handle_addr(self, addr):
        try:
            rules = self.read_rules(addr)
            self.apply_rules(addr, rules)
        except RuleParseError as e:
            self.log_error(
                'Failed to parse rules for {} ({}), blocking traffic'.format(
                    addr, str(e)
                ))
            self.apply_rules(addr, [{'action': 'drop'}])
        except RuleApplyError as e:
            self.log_error(
                'Failed to apply rules for {} ({}), blocking traffic'.format(
                    addr, str(e))
            )
            # retry with fallback rules
            try:
                self.apply_rules(addr, [{'action': 'drop'}])
            except RuleApplyError:
                self.log_error(
                    'Failed to block traffic for {}'.format(addr))

        self.update_handled(addr)

    @staticmethod
    def dns_addresses(family=None):
        with open('/etc/resolv.conf') as resolv:
            for line in resolv.readlines():
                line = line.strip()
                if line.startswith('nameserver'):
                    if line.count('.') == 3 and (family or 4) == 4:
                        yield line.split(' ')[1]
                    elif line.count(':') and (family or 6) == 6:
                        yield line.split(' ')[1]

    def main(self):
        self.terminate_requested = False
        self.reload_requested = False
        # Block SIGHUP and SIGTERM during all qdb operations to prevent interrupting request-response pairs which corrupts protocol state.
        # Signals are only unblocked during read_watch() which is safe to interrupt as it's just waiting, not mid-operation.
        signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGHUP, signal.SIGTERM})
        self.init()
        self.run_firewall_dir()
        if not self.is_custom_persist_enabled():
            self.run_user_script()
        self.sd_notify('READY=1')
        self.qdb.watch('/qubes-firewall/')
        self.qdb.watch('/connected-ips')
        self.qdb.watch('/connected-ips6')
        # initial load
        for source_addr in self.list_targets():
            self.handle_addr(source_addr)
        self.update_connected_ips(4)
        self.update_connected_ips(6)
        while not self.terminate_requested:
            if self.reload_requested:
                clock_monotonic = time.clock_gettime(time.CLOCK_MONOTONIC)
                clock_monotonic = int(clock_monotonic * 1_000_000)
                self.sd_notify(f'RELOADING=1\nMONOTONIC_USEC={clock_monotonic}')
                for source_addr in self.list_targets():
                    self.handle_addr(source_addr)
                self.reload_requested = False
                self.sd_notify('READY=1')
            # Unblock signals only during read_watch()
            signal.pthread_sigmask(signal.SIG_UNBLOCK, {signal.SIGHUP, signal.SIGTERM})

            # Re-check flags after unblocking, in case signal arrived
            if self.terminate_requested or self.reload_requested:
                signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGHUP, signal.SIGTERM})
                continue
            try:
                watch_path = self.qdb.read_watch()
            except OSError:  # EINTR
                # signal received, block signals again and re-check loop condition
                signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGHUP, signal.SIGTERM})
                continue
            
            #Block signals again before doing any qdb work
            signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGHUP, signal.SIGTERM})

            if watch_path is None:
                break

            if watch_path == '/connected-ips':
                self.update_connected_ips(4)

            if watch_path == '/connected-ips6':
                self.update_connected_ips(6)

            # ignore writing rules itself - wait for final write at
            # source_addr level empty write (/qubes-firewall/SOURCE_ADDR)
            if watch_path.startswith('/qubes-firewall/') and watch_path.count('/') == 2:
                source_addr = watch_path.split('/')[2]
                self.handle_addr(source_addr)


        self.cleanup()

    def terminate(self):
        self.terminate_requested = True

    def reload(self):
        self.reload_requested = True

class NftablesWorker(FirewallWorker):
    supported_rule_opts = ['action', 'proto', 'dst4', 'dst6', 'dsthost',
                           'dstports', 'specialtarget', 'icmptype']

    def __init__(self):
        super(NftablesWorker, self).__init__()
        self.chains = {
            4: set(),
            6: set(),
        }

    @staticmethod
    def chain_for_addr(addr):
        """Generate iptables chain name for given source address address"""
        return 'qbs-' + addr.replace('.', '-').replace(':', '-')

    def run_nft(self, nft_input):
        # pylint: disable=no-self-use
        p = subprocess.Popen(['nft', '-f', '/dev/stdin'],
                             stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT)
        stdout, _ = p.communicate(nft_input.encode())
        if p.returncode != 0:
            raise RuleApplyError('nft failed: {}'.format(stdout))

    def create_chain(self, addr, chain, family):
        """
        Create iptables chain and hook traffic coming from `addr` to it.

        :param addr: source IP from which traffic should be handled by the
        chain
        :param chain: name of the chain to create
        :param family: address family (4 or 6)
        :return: None
        """
        nft_input = (
            'table {family} {table} {{\n'
            '  chain {chain} {{\n'
            '  }}\n'
            '  chain qubes-forward {{\n'
            '    {family} saddr {ip} jump {chain}\n'
            '  }}\n'
            '}}\n'.format(
                family=("ip6" if family == 6 else "ip"),
                table='qubes-firewall',
                chain=chain,
                ip=addr,
            )
        )
        self.run_nft(nft_input)
        self.chains[family].add(chain)

    def update_connected_ips(self, family):
        family_name = ('ip6' if family == 6 else 'ip')
        table = 'qubes-firewall'

        nft_input = (
            'flush chain {family_name} {table} prerouting\n'
            'flush chain {family_name} {table} postrouting\n'
        ).format(family_name=family_name, table=table)

        ips = self.get_connected_ips(family)
        if ips:
            addr = '{' + ', '.join(ips) + '}'
            irule = 'iifname != "vif*" {family_name} saddr {addr} drop\n'.format(
                family_name=family_name, addr=addr)
            orule = 'oifname != "vif*" {family_name} daddr {addr} drop\n'.format(
                family_name=family_name, addr=addr)

            nft_input += (
                'table {family_name} {table} {{\n'
                '  chain prerouting {{\n'
                '    {irule}'
                '  }}\n'
                '  chain postrouting {{\n'
                '    {orule}'
                '  }}\n'
                '}}\n'
            ).format(
                family_name=family_name,
                table=table,
                irule=irule,
                orule=orule,
            )

        self.run_nft(nft_input)

    def prepare_rules(self, chain, rules, family):
        """
        Helper function to translate rules list into input for nft

        :param chain: name of the chain to put rules into
        :param rules: list of rules
        :param family: address family (4 or 6)
        :return: tuple: (input for nft, dict of DNS records resolved
                        during execution)
        :rtype: (str, dict)
        """

        assert family in (4, 6)
        nft_rules = []
        ip_match = 'ip6' if family == 6 else 'ip'

        fullmask = '/128' if family == 6 else '/32'

        ret_dns = {}

        for rule in rules:
            unsupported_opts = set(rule.keys()).difference(
                set(self.supported_rule_opts))
            if unsupported_opts:
                raise RuleParseError(
                    'Unsupported rule option(s): {!s}'.format(unsupported_opts))
            if 'dst4' in rule and family == 6:
                raise RuleParseError('IPv4 rule found for IPv6 address')
            if 'dst6' in rule and family == 4:
                raise RuleParseError('dst6 rule found for IPv4 address')

            nft_rule = ""

            if rule['action'] == 'accept':
                action = 'accept'
            elif rule['action'] == 'drop':
                action = 'reject with icmp{} type admin-prohibited'.format(
                    'v6' if family == 6 else '')
            else:
                raise RuleParseError(
                    'Invalid rule action {}'.format(rule['action']))

            if 'proto' in rule:
                if family == 4:
                    nft_rule += ' ip protocol {}'.format(rule['proto'])
                elif family == 6:
                    proto = 'icmpv6' if rule['proto'] == 'icmp' \
                        else rule['proto']
                    nft_rule += ' ip6 nexthdr {}'.format(proto)

            if 'dst4' in rule:
                nft_rule += ' ip daddr {}'.format(rule['dst4'])
            elif 'dst6' in rule:
                nft_rule += ' ip6 daddr {}'.format(rule['dst6'])
            elif 'dsthost' in rule:
                addrinfo = self.resolve_dns(rule['dsthost'], family)
                dsthosts = set(item[4][0] + fullmask for item in addrinfo)
                nft_rule += ' {} daddr {{ {} }}'.format(ip_match,
                    ', '.join(dsthosts))
                ret_dns[rule['dsthost']] = dsthosts

            if 'dstports' in rule:
                low, high = self._parse_port_range(rule['dstports'])
                dstports = str(low) if low == high else f'{low}-{high}'
            else:
                dstports = None

            if rule.get('specialtarget', None) == 'dns':
                if dstports not in ('53', None):
                    continue
                else:
                    dstports = '53'
                nft_rule += ' {} daddr @dns-addr'.format(ip_match)

            if 'icmptype' in rule:
                icmptype = self._parse_icmptype(rule['icmptype'])
                if family == 4:
                    nft_rule += ' icmp type {}'.format(icmptype)
                elif family == 6:
                    nft_rule += ' icmpv6 type {}'.format(icmptype)

            # now duplicate rules for tcp/udp if needed
            # it isn't possible to specify "tcp dport xx || udp dport xx" in
            # one rule
            if dstports is not None:
                if 'proto' not in rule:
                    nft_rules.append(
                        nft_rule + ' tcp dport {} {}'.format(
                            dstports, action))
                    nft_rules.append(
                        nft_rule + ' udp dport {} {}'.format(
                            dstports, action))
                else:
                    nft_rules.append(
                        nft_rule + ' {} dport {} {}'.format(
                            rule['proto'], dstports, action))
            else:
                nft_rules.append(nft_rule + ' ' + action)

        dns = list(self.dns_addresses(family))

        return (
            'flush set {family} {table} dns-addr\n'
            '{add_dns_c}add element {family} {table} dns-addr {{ {add_dns_addrs} }}\n'
            'flush chain {family} {table} {chain}\n'
            'table {family} {table} {{\n'
            '  chain {chain} {{\n'
            '   {rules}\n'
            '  }}\n'
            '}}\n'.format(
                family=('ip6' if family == 6 else 'ip'),
                table='qubes-firewall',
                chain=chain,
                rules='\n   '.join(nft_rules),
                add_dns_c='#' if len(dns) == 0 else '',
                add_dns_addrs=', '.join(dns)
            ), ret_dns)

    def apply_rules_family(self, source, rules, family):
        """
        Apply rules for given source address.
        Handle only rules for given address family (IPv4 or IPv6).

        :param source: source address
        :param rules: rules list
        :param family: address family, either 4 or 6
        :return: None
        """

        chain = self.chain_for_addr(source)
        if chain not in self.chains[family]:
            self.create_chain(source, chain, family)

        (nft, dns) = self.prepare_rules(chain, rules, family)
        self.run_nft(nft)
        self.update_dns_info(source, dns)

        connections = self.conntrack_get_connections(family, source)
        if connections:
            dns_ips = self._dns_ips_for_family(family)
            for con in connections:
                if self.is_blocked(rules, con, dns, dns_ips=dns_ips):
                    self.conntrack_drop(source, con)

    def apply_rules(self, source, rules):
        if self.is_ip6(source):
            self.apply_rules_family(source, rules, 6)
        else:
            self.apply_rules_family(source, rules, 4)

    def init(self):
        nft_init = (
            'table {family} qubes-firewall {{\n'
            '  set dns-addr {{\n'
            '    type ipv{family_num}_addr\n'
            '  }}\n'
            '  chain qubes-forward {{\n'
            '  }}\n'
            '  chain forward {{\n'
            '    type filter hook forward priority 0;\n'
            '    policy drop;\n'
            '    ct state established,related accept\n'
            '    meta iifname != "vif*" accept\n'
            '    jump qubes-forward\n'
            '  }}\n'
            '  chain prerouting {{\n'
            '    type filter hook prerouting priority -300;\n'
            '    policy accept;\n'
            '  }}\n'
            '  chain postrouting {{\n'
            '    type filter hook postrouting priority -300;\n'
            '    policy accept;\n'
            '  }}\n'
            '}}\n'
        )
        nft_init = ''.join(
            nft_init.format(
                family_num=family_num,
                family='ip6' if family_num == 6 else 'ip')
            for family_num in (4, 6))
        self.run_nft(nft_init)

    def cleanup(self):
        nft_cleanup = (
            'delete table ip qubes-firewall\n'
            'delete table ip6 qubes-firewall\n'
        )
        self.run_nft(nft_cleanup)


def main():
    if shutil.which('nft'):
        worker = NftablesWorker()
    else:
        print('Sorry, iptables no longer supported', file=sys.stderr)
        sys.exit(1)
    signal.signal(signal.SIGTERM, lambda _signal, _stack: worker.terminate())
    signal.signal(signal.SIGHUP, lambda _signal, _stack: worker.reload())
    worker.main()


if __name__ == '__main__':
    main()
