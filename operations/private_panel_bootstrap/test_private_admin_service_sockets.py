"""Pure kernel-format fixtures only; no actual /proc, FD or socket observation."""
import copy
import importlib.util
from pathlib import Path
import sys
import unittest

HERE=Path(__file__).resolve().parent
s=importlib.util.spec_from_file_location('panel_socket_metadata',HERE/'private_admin_service_sockets.py')
m=importlib.util.module_from_spec(s);s.loader.exec_module(m)
PORT=21553;CLIENT=49877;INODE=12345
LO=format(int.from_bytes(b'\x7f\0\0\1',sys.byteorder),'08X')
HEADER='  sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n'


def row(*,address=LO,port=PORT,remote='00000000',remote_port=0,state='0A',uid=0,inode=INODE):
    return f'0: {address}:{port:04X} {remote}:{remote_port:04X} {state} 00000000:00000000 00:00000000 00000000 {uid} 0 {inode} 1\n'
def table(*rows):return (HEADER+''.join(rows)).encode('ascii')
EMPTY=table();LINKS=[f'socket:[{INODE}]']


class SocketMetadataTests(unittest.TestCase):
    def test_exact_owned_root_loopback_listener(self):
        out=m.listener(table(row()),EMPTY,LINKS,PORT)
        self.assertEqual(out,dict(status='OWNED_IPV4_LOOPBACK_LISTENER_METADATA',port=PORT,inode=INODE,writeAuthority=False))

    def test_duplicate_fd_of_same_socket_does_not_duplicate_listener(self):
        self.assertEqual(m.listener(table(row()),EMPTY,LINKS*2,PORT)['inode'],INODE)

    def test_healthy_foreign_listener_is_not_owned_by_expected_pid(self):
        with self.assertRaises(m.SocketStop):m.listener(table(row()),EMPTY,['socket:[999]'],PORT)

    def test_owned_wildcard_refuses_even_with_another_owned_loopback_listener(self):
        for rows,links in [((row(address='00000000'),),LINKS),
                           ((row(),row(address='00000000',inode=999)),LINKS+['socket:[999]'])]:
            with self.assertRaises(m.SocketStop):m.listener(table(*rows),EMPTY,links,PORT)

    def test_owned_ipv6_target_port_is_not_ipv4_loopback_contract(self):
        for address in ('0'*32,'0'*24+'01000000'):
            ipv6=table(row(address=address,remote='0'*32,inode=999))
            with self.assertRaises(m.SocketStop):m.listener(table(row()),ipv6,LINKS+['socket:[999]'],PORT)

    def test_selected_socket_uid_must_be_root(self):
        with self.assertRaises(m.SocketStop):m.listener(table(row(uid=1000)),EMPTY,LINKS,PORT)

    def test_established_connection_is_not_listening_readiness(self):
        with self.assertRaises(m.SocketStop):m.listener(table(row(state='01',remote=LO,remote_port=CLIENT)),EMPTY,LINKS,PORT)

    def test_short_timewait_without_inode_is_ignored(self):
        short=f'1: {LO}:1234 {LO}:5432 06\n'
        self.assertEqual(m.listener(table(short,row()),EMPTY,LINKS,PORT)['inode'],INODE)

    def test_unrelated_namespace_rows_are_not_exported_or_adopted(self):
        other=row(address='00000000',port=443,uid=1000,inode=999)
        result=m.listener(table(other,row()),EMPTY,LINKS,PORT)
        self.assertEqual(set(result),{'status','port','inode','writeAuthority'});self.assertEqual(result['inode'],INODE)

    def test_bounds_encoding_header_and_truncated_relevant_rows_refuse(self):
        for bad in (b'',b'\xff',b'wrong header\n',b'x'*(4*1024*1024+1),table(f'0: {LO}:5431 00000000:0000 0A\n')):
            with self.assertRaises(m.SocketStop):m.listener(bad,EMPTY,LINKS,PORT)

    def test_malformed_endpoint_state_uid_or_inode_refuse(self):
        good=row()
        for bad in (good.replace(LO+':','WRONG:'),good.replace(' 0A ',' XX '),
                    good.replace(' 0 0 12345',' True 0 12345'),good.replace(' 12345 ',' -1 ')):
            with self.assertRaises(m.SocketStop):m.listener(table(bad),EMPTY,LINKS,PORT)

    def test_fd_socket_links_must_be_bounded_and_canonical(self):
        for links in (['socket:[0]'],['socket:[-1]'],['socket:12345'],[True],['x'*4097]):
            with self.assertRaises(m.SocketStop):m.listener(table(row()),EMPTY,links,PORT)

    def test_ports_are_explicit_integers_not_boolean_or_arbitrary_ranges(self):
        for port in (True,1023,65536,'21553'):
            with self.assertRaises(m.SocketStop):m.listener(table(row()),EMPTY,LINKS,port)
        for port in (True,0,65536,'49877'):
            with self.assertRaises(m.SocketStop):m.established_peer(table(row(state='01',remote=LO,remote_port=CLIENT)),LINKS,PORT,port)

    def test_established_peer_matches_owned_exact_loopback_four_tuple(self):
        raw=table(row(state='01',remote=LO,remote_port=CLIENT))
        out=m.established_peer(raw,LINKS,PORT,CLIENT)
        self.assertEqual(out,dict(status='OWNED_ESTABLISHED_IPV4_LOOPBACK_PEER_METADATA',serverPort=PORT,
                                   clientPort=CLIENT,inode=INODE,writeAuthority=False))

    def test_established_foreign_fd_wrong_remote_or_uid_cannot_receive_private_data(self):
        for raw,links in [(table(row(state='01',remote=LO,remote_port=CLIENT)),['socket:[999]']),
                          (table(row(state='01',remote='00000000',remote_port=CLIENT)),LINKS),
                          (table(row(state='01',remote=LO,remote_port=CLIENT,uid=1000)),LINKS)]:
            with self.assertRaises(m.SocketStop):m.established_peer(raw,links,PORT,CLIENT)

    def test_missing_duplicate_or_different_client_peer_is_not_accepted(self):
        current=row(state='01',remote=LO,remote_port=CLIENT)
        for raw in (EMPTY,table(current,current),table(row(state='01',remote=LO,remote_port=CLIENT+1))):
            with self.assertRaises(m.SocketStop):m.established_peer(raw,LINKS,PORT,CLIENT)

    def test_ipv6_width_is_strict_and_input_objects_stay_unchanged(self):
        links=copy.deepcopy(LINKS);before=list(links)
        m.listener(table(row()),EMPTY,links,PORT);self.assertEqual(links,before)
        with self.assertRaises(m.SocketStop):m.tcp_rows(table(row()),ipv6=True)


if __name__=='__main__':unittest.main(verbosity=2)
