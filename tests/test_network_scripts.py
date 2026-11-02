"""Exercise network script lifecycles without root or changes to the host network.

Only the privilege guard and absolute host paths in temporary script copies are
adapted. All network commands use stateful stand-ins, not real system utilities.
"""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ('setup-transit-v6.sh', 'setup-tunnel-enter-v6.sh', 'setup-tunnel-exit-v6.sh')
MOCK = r'''
import json, os, pathlib, sys
name = pathlib.Path(sys.argv[0]).name
args = sys.argv[1:]
p = pathlib.Path(os.environ['MOCK_STATE'])
s = json.loads(p.read_text())
with open(os.environ['MOCK_LOG'], 'a') as f:
    f.write(json.dumps([name, *args]) + '\n')
def done(status=0, value=None):
    p.write_text(json.dumps(s))
    if value is not None:
        print(json.dumps(value))
    sys.exit(status)
if name in ('iptables', 'ip6tables'):
    if args[:2] == ['-w', '10']:
        args = args[2:]
    table = 'filter'
    if args[:1] == ['-t']:
        table, args = args[1], args[2:]
    action, chain = args[:2]
    body = args[2:]
    if action == '-I':
        assert body.pop(0) == '1'
    key = [name, table, chain, *body]
    if action == '-C':
        done(int(os.environ.get('MOCK_CHECK_FAILURE', '0')) or (0 if key in s['rules'] else 1))
    if action == '-I':
        s['rules'].insert(0, key)
        done()
    if action == '-D':
        if key not in s['rules']:
            done(1)
        s['rules'].remove(key)
        done()
elif name == 'ip':
    if args == ['-j', 'link', 'show']:
        done(value=[{'ifname': k} for k in s['links']])
    if args[:4] == ['-j', '-6', 'tunnel', 'show']:
        link = s['links'].get(args[4])
        if not link or link.get('mode') != 'ip/ipv6':
            done(1)
        done(value=[{'ifname': args[4], **link}])
    if args[:3] == ['-6', 'tunnel', 'add']:
        interface = args[3]
        assert interface not in s['links']
        assert args[4:6] == ['mode', 'ipip6']
        s['links'][interface] = {'mode': 'ip/ipv6', 'local': args[7], 'remote': args[9]}
        done()
    if args[:3] == ['-6', 'tunnel', 'del']:
        interface = args[3]
        del s['links'][interface]
        s['routes'] = {k: v for k, v in s['routes'].items() if v.get('dev') != interface}
        done()
    if args[:4] == ['link', 'show', 'dev', 'tun6'] or args[:3] == ['link', 'show', 'dev']:
        done(0 if args[3] in s['links'] else 1)
    if args[:3] == ['link', 'set', 'dev']:
        assert args[3] in s['links'] and args[4] == 'up'
        done()
    if args[:7] == ['-j', '-4', 'route', 'show', 'table', 'main', 'exact']:
        route = s['routes'].get(args[7])
        done(value=[route] if route else [])
    if args[:3] == ['-4', 'route', 'add']:
        assert args[3] not in s['routes'] and args[4] == 'dev'
        assert args[5] in s['links']
        s['routes'][args[3]] = {'dst': args[3], 'dev': args[5]}
        done()
elif name == 'sysctl':
    assert args[0] == '-p'
    assert pathlib.Path(args[1]).read_text() == 'net.ipv4.ip_forward=1\n'
    done()
elif name == 'flock':
    done()
elif name == 'netfilter-persistent':
    assert args == ['save']
    s['saves'] += 1
    done(int(os.environ.get('MOCK_SAVE_FAILURE', '0')))
print('Unsupported mock command:', name, args, file=sys.stderr)
done(2)
'''


class NetworkScriptsTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        self.bin = self.directory / 'bin'
        self.bin.mkdir()
        (self.directory / 'sysctl').mkdir()
        (self.directory / 'locks').mkdir()
        self.state_path = self.directory / 'state.json'
        self.log_path = self.directory / 'commands.jsonl'
        self.save({'links': {}, 'routes': {}, 'rules': [], 'saves': 0})
        for command in ('ip', 'iptables', 'ip6tables', 'sysctl', 'flock', 'netfilter-persistent'):
            path = self.bin / command
            path.write_text(f'#!{sys.executable}\n' + MOCK)
            path.chmod(0o755)
        self.env = dict(os.environ, PATH=f'{self.bin}:{os.environ["PATH"]}',
                        MOCK_STATE=str(self.state_path), MOCK_LOG=str(self.log_path))
        for key in ('TRANSIT_IP', 'ENTER_IPV6', 'EXIT_IP', 'EXIT_IPV6', 'PORT', 'IFACE', 'ENTRY_PORTS', 'EXIT_PORT'):
            self.env.pop(key, None)
        for script in SCRIPTS:
            source = (ROOT / 'docs' / script).read_text()
            self.assertEqual(source.count('[[ $EUID -eq 0 ]]'), 1)
            source = source.replace('[[ $EUID -eq 0 ]]', '[[ 0 -eq 0 ]]')
            source = source.replace('/etc/sysctl.d/', f'{self.directory}/sysctl/')
            source = source.replace('/run/lock/', f'{self.directory}/locks/')
            (self.directory / script).write_text(source)

    def state(self):
        return json.loads(self.state_path.read_text())

    def save(self, state):
        self.state_path.write_text(json.dumps(state))

    def run_script(self, script, *args, success=True, **environment):
        result = subprocess.run(['/bin/bash', str(self.directory / script), *args],
                                env=dict(self.env, **environment), capture_output=True, text=True)
        self.assertEqual(result.returncode == 0, success, result.stdout + result.stderr)
        return result

    def existing_tunnel(self, exit_side=False):
        s = self.state()
        local, remote = '2a12:5940:ebac::2', '2a03:6f02::423b'
        if exit_side:
            local, remote = remote, local
        s['links']['tun6'] = {'mode': 'ip/ipv6', 'local': local, 'remote': remote}
        self.save(s)

    def test_transit_lifecycle_and_legacy_duplicates(self):
        self.existing_tunnel()
        self.run_script(SCRIPTS[0])  # Legacy invocation defaults to add.
        s = self.state()
        self.assertEqual(len(s['rules']), 4)
        self.assertEqual({rule[2] for rule in s['rules']}, {'PREROUTING', 'POSTROUTING', 'FORWARD'})
        self.run_script(SCRIPTS[0], 'add')
        self.assertEqual(self.state()['rules'], s['rules'])
        # Duplicate exact legacy rules, plus a rule unrelated to this script.
        unrelated = ['iptables', 'filter', 'INPUT', '-p', 'tcp', '--dport', '22', '-j', 'ACCEPT']
        s['rules'] = s['rules'] * 2 + [unrelated]
        s['links'] = {}  # Delete must also work when the tunnel is already gone.
        self.save(s)
        self.run_script(SCRIPTS[0], 'delete')
        self.assertEqual(self.state()['rules'], [unrelated])
        self.run_script(SCRIPTS[0], 'delete')
        self.assertEqual(self.state()['rules'], [unrelated])
        self.assertTrue((self.directory / 'sysctl/99-amnezia-transit.conf').exists())

    def test_range_mapping_and_independent_deletion(self):
        self.existing_tunnel()
        self.run_script(SCRIPTS[0], 'add')
        legacy = self.state()['rules'].copy()
        mapping = dict(ENTRY_PORTS='20000:40000', EXIT_PORT='4955')
        self.run_script(SCRIPTS[0], 'add', **mapping)
        rules = [r for r in self.state()['rules'] if r not in legacy]
        self.assertEqual(len(rules), 4)
        for rule in rules:
            if rule[2] == 'PREROUTING':
                self.assertEqual(rule[rule.index('--dport')+1], '20000:40000')
                self.assertEqual(rule[rule.index('--to-destination')+1], '94.241.173.190:4955')
            else:
                self.assertEqual(rule[rule.index('--ctorigdst')+1], '178.236.242.31')
                self.assertEqual(rule[rule.index('--ctorigdstport')+1], '20000:40000')
                port = '--sport' if '--sport' in rule else '--dport'
                self.assertEqual(rule[rule.index(port)+1], '4955')
                self.assertEqual(rule[rule.index('--ctdir')+1], 'REPLY' if port == '--sport' else 'ORIGINAL')
        self.run_script(SCRIPTS[0], 'add', ENTRY_PORTS='20000-40000', EXIT_PORT='04955')
        self.assertEqual(len(self.state()['rules']), 8)
        self.run_script(SCRIPTS[0], 'add', ENTRY_PORTS='41000:42000', EXIT_PORT='4955')
        second = [r for r in self.state()['rules'] if r not in rules + legacy]
        self.assertEqual(len(second), 4)
        self.run_script(SCRIPTS[0], 'delete', **mapping)
        self.run_script(SCRIPTS[0], 'delete', **mapping)
        self.assertEqual(self.state()['rules'], second + legacy)
        self.run_script(SCRIPTS[0], 'delete', ENTRY_PORTS='41000-42000', EXIT_PORT='4955')
        self.assertEqual(self.state()['rules'], legacy)

    def test_separate_single_entry_and_exit_ports(self):
        self.existing_tunnel()
        self.run_script(SCRIPTS[0], 'add', ENTRY_PORTS='30000', EXIT_PORT='4955')
        rules = self.state()['rules']
        self.assertEqual(len(rules), 4)
        dnat = next(r for r in rules if r[2] == 'PREROUTING')
        self.assertEqual(dnat[dnat.index('--dport')+1], '30000')
        self.assertEqual(dnat[dnat.index('--to-destination')+1], '94.241.173.190:4955')
        self.run_script(SCRIPTS[0], 'delete', ENTRY_PORTS='30000:30000', EXIT_PORT='4955')
        self.assertEqual(self.state()['rules'], [])

    def test_tunnel_lifecycles_both_roles(self):
        for script, remote_ip, local6, remote6 in (
                (SCRIPTS[1], '94.241.173.190', '2a12:5940:ebac::2', '2a03:6f02::423b'),
                (SCRIPTS[2], '178.236.242.31', '2a03:6f02::423b', '2a12:5940:ebac::2')):
            with self.subTest(script=script):
                self.run_script(script, 'up')
                s = self.state()
                self.assertEqual(s['links']['tun6'], {'mode': 'ip/ipv6', 'local': local6, 'remote': remote6})
                self.assertEqual(s['routes'][remote_ip + '/32']['dev'], 'tun6')
                self.assertEqual(len(s['rules']), 2)
                self.assertIn(['ip6tables', 'filter', 'INPUT', '-p', '4', '-s', remote6 + '/128', '-d', local6 + '/128', '-j', 'ACCEPT'], s['rules'])
                self.run_script(script, 'up')
                self.assertEqual(self.state()['rules'], s['rules'])
                self.run_script(script, 'down')
                self.run_script(script, 'down')
                self.assertEqual(self.state()['links'], {})
                self.assertEqual(self.state()['routes'], {})
                self.assertEqual(self.state()['rules'], [])

    def test_conflicting_tunnel_cannot_be_changed_or_deleted(self):
        self.existing_tunnel()
        s = self.state()
        s['links']['tun6']['remote'] = '2001:db8::99'
        self.save(s)
        for action in ('up', 'down'):
            self.run_script(SCRIPTS[1], action, success=False)
            self.assertEqual(self.state(), s)
        s['links']['tun6'] = {'kind': 'dummy'}
        self.save(s)
        self.run_script(SCRIPTS[1], 'down', success=False)
        self.assertEqual(self.state(), s)

    def test_conflicting_route_is_not_replaced(self):
        for script, destination in ((SCRIPTS[1], '94.241.173.190/32'),
                                    (SCRIPTS[2], '178.236.242.31/32')):
            s = self.state()
            s['routes'][destination] = {'dev': 'eth0', 'gateway': '192.0.2.1'}
            self.save(s)
            self.run_script(script, 'up', success=False)
            self.assertEqual(self.state(), s)

    def test_equivalent_ipv6_and_existing_manual_tunnel(self):
        self.existing_tunnel()
        self.run_script(SCRIPTS[1], 'up', ENTER_IPV6='2a12:5940:ebac:0:0:0:0:2')
        self.run_script(SCRIPTS[1], 'down')
        self.assertEqual(self.state()['links'], {})

    def test_custom_parameters_and_isolated_port_deletion(self):
        params = dict(TRANSIT_IP='192.0.2.10', EXIT_IP='198.51.100.20',
                      ENTER_IPV6='2001:db8:1::10', EXIT_IPV6='2001:db8:2::20', IFACE='vpn-test')
        self.run_script(SCRIPTS[1], 'up', **params)
        self.assertEqual(self.state()['routes']['198.51.100.20/32']['dev'], 'vpn-test')
        self.run_script(SCRIPTS[0], 'add', PORT='04955', **params)
        first_port = self.state()['rules'].copy()
        self.run_script(SCRIPTS[0], 'add', PORT='4956', **params)
        self.assertEqual(len(self.state()['rules']), len(first_port) + 4)
        self.run_script(SCRIPTS[0], 'delete', PORT='4956', **params)
        self.assertEqual(self.state()['rules'], first_port)
        self.run_script(SCRIPTS[0], 'delete', PORT='4955', **params)
        self.run_script(SCRIPTS[1], 'down', **params)
        self.assertEqual(self.state()['rules'], [])

    def test_invalid_parameters_have_no_side_effects(self):
        for script, action, params in (
                (SCRIPTS[0], 'add', {'PORT': '0'}),
                (SCRIPTS[0], 'add', {'PORT': '65536'}),
                (SCRIPTS[0], 'add', {'ENTRY_PORTS': '40000:20000'}),
                (SCRIPTS[0], 'add', {'ENTRY_PORTS': '0:40000'}),
                (SCRIPTS[0], 'add', {'ENTRY_PORTS': '20000:65536'}),
                (SCRIPTS[0], 'delete', {'ENTRY_PORTS': '20000:40000:50000'}),
                (SCRIPTS[0], 'delete', {'ENTRY_PORTS': ''}),
                (SCRIPTS[0], 'delete', {'EXIT_PORT': '1:2'}),
                (SCRIPTS[0], 'delete', {'EXIT_PORT': '65536'}),
                (SCRIPTS[0], 'delete', {'TRANSIT_IP': '999.1.1.1'}),
                (SCRIPTS[0], 'delete', {'EXIT_IP': '178.236.242.31'}),
                (SCRIPTS[1], 'up', {'ENTER_IPV6': 'bad'}),
                (SCRIPTS[1], 'up', {'ENTER_IPV6': 'fe80::1%eth0'}),
                (SCRIPTS[1], 'up', {'IFACE': '../eth0'}),
                (SCRIPTS[2], 'up', {'EXIT_IPV6': '2a12:5940:ebac::2'})):
            with self.subTest(script=script, params=params):
                before = self.state()
                self.run_script(script, action, success=False, **params)
                self.assertEqual(self.state(), before)
        self.assertFalse(self.log_path.exists())

    def test_firewall_errors_are_not_treated_as_absent_rules(self):
        self.existing_tunnel()
        for script, action in ((SCRIPTS[0], 'add'), (SCRIPTS[0], 'delete'),
                               (SCRIPTS[1], 'up'), (SCRIPTS[2], 'down')):
            # Exit-side down needs its own matching interface.
            if script == SCRIPTS[2]:
                self.existing_tunnel(exit_side=True)
            self.run_script(script, action, success=False, MOCK_CHECK_FAILURE='4')
            self.assertEqual(self.state()['rules'], [])

    def test_save_failure_is_reported(self):
        self.run_script(SCRIPTS[1], 'up', success=False, MOCK_SAVE_FAILURE='7')
        self.assertEqual(self.state()['saves'], 1)
        # Partial configuration can be cleaned up with down.
        self.run_script(SCRIPTS[1], 'down')
        self.assertEqual(self.state()['rules'], [])

    def test_help_and_invalid_actions(self):
        for script in SCRIPTS:
            self.run_script(script, '--help')
            self.run_script(script, 'invalid', success=False)
            self.run_script(script, 'up', 'down', success=False)
        for script in SCRIPTS[1:]:
            self.run_script(script, success=False)
        self.assertFalse(self.log_path.exists())

    def test_python_environment_cannot_disable_validation(self):
        self.run_script(SCRIPTS[0], 'add', success=False, PORT='0', PYTHONOPTIMIZE='1')
        self.existing_tunnel()
        s = self.state()
        s['links']['tun6']['remote'] = '2001:db8::99'
        self.save(s)
        self.run_script(SCRIPTS[1], 'down', success=False, PYTHONOPTIMIZE='1')
        self.assertEqual(self.state(), s)

    def test_tunnel_rules_cleanup_after_interface_disappears(self):
        self.run_script(SCRIPTS[1], 'up')
        s = self.state()
        s['links'] = {}
        s['routes'] = {}
        self.save(s)
        self.run_script(SCRIPTS[1], 'down')
        self.assertEqual(self.state()['rules'], [])


if __name__ == '__main__':
    unittest.main()
