"""Pure bounded /proc TCP/FD metadata parsing; no network or filesystem calls.

Layout: https://docs.kernel.org/networking/proc_net_tcp.html
FD links: https://man7.org/linux/man-pages/man5/proc_pid_fd.5.html
Only an including native sampler can establish where these bytes came from.
"""
import re
import sys


class SocketStop(RuntimeError):pass
def need(condition,reason='PRIVATE_PANEL_SOCKET_METADATA_REFUSED'):
    if not condition:raise SocketStop(reason)


def owned_inodes(links):
    need(type(links) in (list,tuple) and len(links)<=65536,'SOCKET_FD_CENSUS_BOUNDS')
    result=set()
    for link in links:
        need(type(link) is str and len(link)<=4096,'SOCKET_FD_LINK')
        if not link.startswith('socket:'):continue
        match=re.fullmatch(r'socket:\[([1-9][0-9]{0,19})\]',link)
        need(match is not None,'SOCKET_INODE_LINK')
        result.add(int(match[1]))
    return result


def tcp_rows(raw,*,ipv6=False):
    need(type(ipv6) is bool and type(raw) is bytes and 0<len(raw)<=4*1024*1024,'TCP_METADATA_BOUNDS')
    try:lines=raw.decode('ascii').splitlines()
    except UnicodeDecodeError:raise SocketStop('TCP_METADATA_ENCODING') from None
    need(lines and lines[0].split() and lines[0].split()[0]=='sl' and len(lines)<=65537,'TCP_METADATA_HEADER_OR_ROWS')
    address_length=32 if ipv6 else 8
    endpoint=re.compile(r'([A-Fa-f0-9]{'+str(address_length)+r'}):([A-Fa-f0-9]{4})')
    result=[]
    for line in lines[1:]:
        fields=line.split()
        need(len(fields)>=4 and re.fullmatch('[0-9]+:',fields[0]) is not None,'TCP_ROW_SHAPE')
        local=endpoint.fullmatch(fields[1]);remote=endpoint.fullmatch(fields[2])
        need(local is not None and remote is not None and re.fullmatch('[A-Fa-f0-9]{2}',fields[3]) is not None,'TCP_ENDPOINT_OR_STATE')
        state=fields[3].upper()
        # TIME_WAIT and other irrelevant rows may not carry an inode at all.
        if state not in ('0A','01'):continue
        need(len(fields)>=10 and re.fullmatch('[0-9]{1,20}',fields[7]) is not None
             and re.fullmatch('[0-9]{1,20}',fields[9]) is not None,'TCP_UID_OR_INODE')
        result.append(dict(state=state,address=local[1].upper(),port=int(local[2],16),
                           remoteAddress=remote[1].upper(),remotePort=int(remote[2],16),
                           uid=int(fields[7]),inode=int(fields[9])))
    return result


def listener(tcp4,tcp6,links,port):
    need(type(port) is int and 1024<=port<=65535,'PUBLIC_LOOPBACK_PORT_REQUIRED')
    inodes=owned_inodes(links);loopback=format(int.from_bytes(b'\x7f\0\0\1',sys.byteorder),'08X')
    selected=[]
    for value in tcp_rows(tcp4):
        if value['state']!='0A' or value['port']!=port or value['inode'] not in inodes:continue
        need(value['address']==loopback and value['uid']==0,'OWNED_PANEL_LISTENER_MUST_BE_IPV4_LOOPBACK_ROOT')
        selected.append(value['inode'])
    for value in tcp_rows(tcp6,ipv6=True):
        need(not (value['state']=='0A' and value['port']==port and value['inode'] in inodes),'OWNED_IPV6_PANEL_LISTENER_REFUSED')
    need(len(selected)==1,'EXACTLY_ONE_OWNED_LOOPBACK_LISTENER_REQUIRED')
    return dict(status='OWNED_IPV4_LOOPBACK_LISTENER_METADATA',port=port,inode=selected[0],writeAuthority=False)


def established_peer(tcp4,links,server_port,client_port):
    need(type(server_port) is int and 1024<=server_port<=65535
         and type(client_port) is int and 1<=client_port<=65535,'PUBLIC_CONNECTED_PORTS_REQUIRED')
    inodes=owned_inodes(links);loopback=format(int.from_bytes(b'\x7f\0\0\1',sys.byteorder),'08X');selected=[]
    for value in tcp_rows(tcp4):
        if (value['state']!='01' or value['port']!=server_port or value['remotePort']!=client_port
                or value['inode'] not in inodes):continue
        need(value['address']==value['remoteAddress']==loopback and value['uid']==0,'OWNED_CONNECTED_LOOPBACK_PEER_REQUIRED')
        selected.append(value['inode'])
    need(len(selected)==1,'EXACTLY_ONE_OWNED_ESTABLISHED_PEER_REQUIRED')
    return dict(status='OWNED_ESTABLISHED_IPV4_LOOPBACK_PEER_METADATA',serverPort=server_port,
                clientPort=client_port,inode=selected[0],writeAuthority=False)
