"""Windows routing and ownership checks. No VPN control, endpoint probes or profile reads."""
import ctypes as c
from dataclasses import dataclass
import ipaddress
import socket

import pktmon
import sensor


class RouteError(Exception):
    """No traffic may be generated for this destination."""


def iphelper():
    return c.WinDLL('iphlpapi.dll', winmode=0x800)


def index_of(alias):
    api = iphelper()
    luid, index = c.c_uint64(), c.c_uint32()
    if (api.ConvertInterfaceAliasToLuid(c.c_wchar_p(alias), c.byref(luid)) or
            api.ConvertInterfaceLuidToIndex(c.byref(luid), c.byref(index))):
        raise RouteError('interface_changed')
    return index.value


def route(ip):
    # GetBestInterface takes an IPv4 address in network byte order.
    address = c.c_uint32.from_buffer_copy(socket.inet_aton(ip))
    index = c.c_uint32()
    if iphelper().GetBestInterface(address, c.byref(index)):
        raise RouteError('no_route')
    return index.value


class Server(c.Structure):
    pass


Server._fields_ = [('align', c.c_uint64), ('next', c.POINTER(Server)),
                   ('addr', c.c_void_p), ('length', c.c_int32)]


class Adapter(c.Structure):
    pass


Adapter._fields_ = [('length', c.c_uint32), ('index', c.c_uint32),
                    ('next', c.POINTER(Adapter)), ('name', c.c_void_p),
                    ('unicast', c.c_void_p), ('anycast', c.c_void_p),
                    ('multicast', c.c_void_p), ('dns', c.POINTER(Server))]


def resolver(index):
    """Prefer a DNS server assigned to the VPN. Never use an underlying LAN resolver."""
    size = c.c_uint32(16384)
    for _ in range(3):
        data = c.create_string_buffer(size.value)
        status = iphelper().GetAdaptersAddresses(socket.AF_INET, 0, None, data, c.byref(size))
        if status != 111:  # ERROR_BUFFER_OVERFLOW
            break
    if status:
        raise RouteError('adapters_unavailable')
    item = c.cast(data, c.POINTER(Adapter))
    while item:
        if item.contents.index == index:
            server = item.contents.dns
            while server:
                row = server.contents
                if row.addr and row.length >= 8 and c.c_ushort.from_address(row.addr).value == socket.AF_INET:
                    ip = socket.inet_ntoa(c.string_at(row.addr + 4, 4))
                    if ip != '0.0.0.0' and route(ip) == index:
                        return ip
                server = row.next
        item = item.contents.next
    # Some tunnel clients do not register DNS. Only send the fixed test names
    # to a public resolver if its own route is inside that same tunnel.
    if route('1.1.1.1') == index:
        return '1.1.1.1'
    raise RouteError('no_tunnel_dns')


def owners(vpn, process=None):
    import psutil
    if vpn == 'betty':
        try:
            pid = psutil.win_service_get('BettyVPN').pid()
        except psutil.NoSuchProcess:
            return set()
        return {pid} if pid else set()
    if process:
        return {p.pid for p in psutil.process_iter(['name'])
                if (p.info['name'] or '').casefold() == process.casefold()}
    return set()


def connections(pids):
    import psutil
    if not pids:
        return []
    return [(s.laddr.ip, s.raddr.ip, s.raddr.port, s.laddr.port)
            for s in psutil.net_connections(kind='tcp4')
            if s.pid in pids and s.raddr and s.status == 'ESTABLISHED']


def other_client(physical):
    """Opt for counters when the owner or route of a different VPN is ambiguous."""
    import psutil
    known = {'openvpn.exe', 'sing-box.exe', 'xray.exe', 'v2ray.exe', 'mihomo.exe', 'clash.exe'}
    names = {p.pid: p.info['name'] for p in psutil.process_iter(['name'])
             if (p.info['name'] or '').casefold() in known}
    if not names:
        return None
    candidates = set()
    for row in psutil.net_connections(kind='tcp4'):
        if (row.pid in names and row.status == 'ESTABLISHED' and row.raddr
                and row.laddr.ip in physical and ipaddress.IPv4Address(row.raddr.ip).is_global):
            candidates.add((names[row.pid], row.laddr.ip, row.raddr.ip, row.raddr.port))
    if len(candidates) == 1:
        name, local, peer, _ = candidates.pop()
        if route(peer) == index_of(physical[local]):
            return name
    return None


@dataclass(frozen=True, repr=False)
class Target:
    vpn: str
    adapter: str
    source: str
    index: int
    dns: str
    outer: str | None
    local: str | None
    peer: str | None
    port: int | None
    process: str | None

    def bind(self, address, kind):
        if route(address) != self.index:
            raise RouteError('outside_tunnel')
        sock = socket.socket(socket.AF_INET, kind)
        try:
            # IP_UNICAST_IF on Windows is a DWORD in network byte order.
            sock.setsockopt(socket.IPPROTO_IP, 31, self.index.to_bytes(4, 'big'))
            sock.bind((self.source, 0))
            sock.setblocking(False)
            return sock
        except BaseException:
            sock.close()
            raise

    def verify(self):
        addresses = set(sensor.adapters())
        if ((self.adapter, self.source) not in addresses or index_of(self.adapter) != self.index
                or route(self.dns) != self.index):
            raise RouteError('tunnel_changed')
        if self.outer and (self.outer, self.local) not in addresses:
            raise RouteError('uplink_changed')
        if self.process or self.vpn == 'betty':
            active = connections(owners(self.vpn, self.process))
            ports = {srcport for local, peer, port, srcport in active
                     if (local, peer, port) == (self.local, self.peer, self.port)}
            if not ports:
                raise RouteError('gateway_disconnected')
            return ports
        return None

    def counters(self):
        import psutil
        rows = psutil.net_io_counters(pernic=True, nowrap=False)
        return {key: [rows[name].bytes_sent, rows[name].bytes_recv]
                for key, name in (('vpn', self.adapter), ('nic', self.outer)) if name in rows}


def discover(vpn='auto', interface=None, peer=None, process=None):
    if peer:
        ip = ipaddress.IPv4Address(peer)
        if ip.is_multicast or ip.is_unspecified or ip.is_loopback or ip.is_link_local:
            raise ValueError('Нужен IPv4 внешнего узла VPN.')
    adapters = sensor.adapters()
    physical = {ip: name for name, ip in adapters if pktmon.adapter_kind(name) == 'physical'}
    virtual = [(name, ip) for name, ip in adapters if pktmon.adapter_kind(name) == 'virtual']
    auto = vpn == 'auto'
    if auto:
        vpn = 'betty' if any(name.casefold() == 'betty' for name, _ in virtual) else 'other'
    if vpn == 'betty':
        if process or peer:
            raise ValueError('Для ручного выбора шлюза используйте --vpn other.')
        interface = 'betty'
    if interface:
        virtual = [(n, a) for n, a in virtual if n.casefold() == interface.casefold()]
    else:
        routes = {route(ip) for ip in ('1.1.1.1', '8.8.8.8', '9.9.9.9')}
        virtual = [(n, a) for n, a in virtual if {index_of(n)} == routes]
    if len(virtual) != 1:
        raise RouteError('no_unique_virtual_interface')
    name, source = virtual[0]
    index = index_of(name)
    if vpn == 'other' and not process and not peer:
        process = other_client(physical)
        if auto and not process:
            # A virtual interface can be a Hyper-V switch rather than a VPN.
            raise RouteError('vpn_unverified')
    local = port = None
    if vpn == 'betty' or process:
        targets = {(a, b, p) for a, b, p, _ in connections(owners(vpn, process))
                   if a in physical and (not peer or b == peer)}
        if len(targets) != 1:
            raise RouteError('no_unique_gateway')
        local, peer, port = targets.pop()
    elif peer:
        matches = [a for a, n in physical.items() if index_of(n) == route(peer)]
        if len(matches) != 1:
            raise RouteError('no_unique_uplink')
        local = matches[0]
    target = Target(vpn, name, source, index, resolver(index), physical.get(local), local, peer, port, process)
    target.verify()
    return target
