"""Windows 11 Packet Monitor API v1. One private, in-memory stream for one NIC."""
from contextlib import ExitStack, contextmanager
import ctypes as c
import socket
import struct
import time
import uuid

PTR = c.c_void_p
U32 = c.c_uint32
U16 = c.c_uint16
SIZE = c.c_size_t
WINCALL = getattr(c, 'WINFUNCTYPE', c.CFUNCTYPE)


class InterfaceRow(c.Structure):
    """MIB_IF_ROW2 (netioapi.h). Only read the interface type and hardware flag."""
    _fields_ = [('luid', c.c_uint64), ('index', U32), ('guid', c.c_byte * 16),
                ('alias', U16 * 257), ('description', U16 * 257),
                ('address_length', U32), ('addresses', c.c_byte * 64),
                ('mtu', U32), ('kind', U32), ('tunnel', U32),
                ('media_access_direction', U32 * 4), ('flags', c.c_ubyte),
                ('statuses', U32 * 3), ('network_guid', c.c_byte * 16),
                ('connection_type', U32), ('statistics', c.c_uint64 * 20)]


def adapter_kind(name):
    if not hasattr(c, 'WinDLL'):
        return 'unknown'
    try:
        api = c.WinDLL('iphlpapi.dll', winmode=0x800)
        row = InterfaceRow()
        if (api.ConvertInterfaceAliasToLuid(c.c_wchar_p(name), c.byref(row)) or
                api.GetIfEntry2(c.byref(row)) or not row.kind):
            return 'unknown'
        if row.tunnel or row.kind in (24, 53, 131) or not row.flags & 1:
            return 'virtual'
        return 'physical'
    except (AttributeError, OSError):
        return 'unknown'


class Descriptor(c.Structure):
    _fields_ = [('data', PTR), ('size', U32), ('metadata', U32), ('offset', U32),
                ('length', U32), ('write_miss', U32), ('read_miss', U32)]


Callback = WINCALL(None, PTR, c.POINTER(Descriptor))


class Config(c.Structure):
    _fields_ = [('context', PTR), ('on_event', PTR), ('on_data', Callback),
                ('buffers', U16), ('length', U16)]


def check(status, fn, args):
    if status:
        raise OSError(f'{fn.__name__}  0x{status & 0xffffffff:08x}')
    return status


def api():
    dll = c.WinDLL('PktMonApi.dll', winmode=0x800)  # LOAD_LIBRARY_SEARCH_SYSTEM32
    signatures = {
        'Initialize': [U32, PTR, c.POINTER(PTR)],
        'EnumDataSources': [PTR, U32, c.c_ubyte, SIZE, c.POINTER(SIZE), PTR],
        'CreateLiveSession': [PTR, c.c_wchar_p, c.POINTER(PTR)],
        'AddSingleDataSourceToSession': [PTR, PTR],
        'CreateRealtimeStream': [PTR, c.POINTER(Config), c.POINTER(PTR)],
        'AttachOutputToSession': [PTR, PTR],
        'SetSessionActive': [PTR, c.c_ubyte],
        'CloseRealtimeStream': [PTR], 'CloseSessionHandle': [PTR], 'Uninitialize': [PTR],
    }
    for name, args in signatures.items():
        fn = getattr(dll, 'PacketMonitor' + name)
        fn.argtypes = args
        if name.startswith(('Close', 'Uninitialize')):
            fn.restype = None
        else:
            fn.restype = c.c_int32
            fn.errcheck = check
    return dll


def interface_identity(address):
    import psutil
    matches = [(name, rows) for name, rows in psutil.net_if_addrs().items()
               if any(ip.family == socket.AF_INET and ip.address == address for ip in rows)]
    if len(matches) != 1:
        raise ValueError('Адрес адаптера изменился. Обновите список.')
    name, rows = matches[0]
    mac = next((bytes.fromhex(ip.address.replace('-', '').replace(':', '')) for ip in rows
                if ip.family == psutil.AF_LINK and ip.address), b'')
    luid = c.c_uint64()
    guid = (c.c_ubyte * 16)()
    iphlp = c.WinDLL('iphlpapi.dll', winmode=0x800)
    if (iphlp.ConvertInterfaceAliasToLuid(c.c_wchar_p(name), c.byref(luid)) or
            iphlp.ConvertInterfaceLuidToGuid(c.byref(luid), c.byref(guid))):
        raise ValueError('Не удалось определить идентификатор адаптера')
    return name, bytes(guid), mac


def choose_source(blob, base, name, guid, mac):
    """Use the returned pointers directly. The SDK does not publish string capacities."""
    if len(blob) < 8 or c.sizeof(PTR) != 8:
        raise ValueError('Нужен Windows x64 с поддержкой Packet Monitor')
    count, = struct.unpack_from('<I', blob)
    if count > (len(blob)-8)//8:
        raise ValueError('Повреждён список интерфейсов')
    starts = sorted(p-base for p, in struct.iter_unpack('<Q', blob[8:8+8*count]))
    if starts and (starts[0] < 8+8*count or starts[-1] >= len(blob)):
        raise ValueError('Неверные границы списка интерфейсов')
    selected = []
    for pos, end in zip(starts, starts[1:]+[len(blob)]):
        record = blob[pos:end]
        if len(record) < 36 or struct.unpack_from('<I', record)[0] != 1:
            continue
        # The last 16 bytes are the Detail union. Prefer the adapter GUID,
        # then a unique MAC. Accept an exact alias when no detail is present.
        flags = struct.unpack_from('<I', record, len(record) - 20)[0] or struct.unpack_from('<I', record, len(record) - 24)[0]
        detail = record[-16:]
        if flags & 1 and detail == guid:
            return base + pos
        if flags & 8 and len(mac) == 6 and any(mac) and detail[:6] == mac:
            selected.append(base + pos)
        elif not flags and record[4:].startswith((name + '\0').encode('utf-16le')):
            selected.append(base + pos)
    if len(selected) != 1:
        raise ValueError(f'Нет однозначного соответствия адаптера Packet Monitor ({count} устройств)')
    return selected[0]


def ip_frame(data, kind):
    if kind == 3:
        return data
    if kind == 1 and len(data) >= 14:
        idx = 12
        while data[idx:idx+2] in (b'\x81\x00', b'\x88\xa8') and idx < 20:
            idx += 4
        if data[idx:idx+2] == b'\x08\x00':
            return data[idx+2:]
    if kind == 2 and len(data) >= 32 and data[0] & 12 == 8:
        # 802.11 data with LLC/SNAP. Unrecognized or encrypted layouts are ignored.
        idx = 24 + (6 if data[1] & 3 == 3 else 0) + (2 if data[0] & 128 else 0)
        if data[idx:idx+8] == b'\xaa\xaa\x03\x00\x00\x00\x08\x00':
            return data[idx+8:]


@contextmanager
def stream(address, consume, *, prefix=256):
    dll = api()
    identity = interface_identity(address)
    driver, session, output = PTR(), PTR(), PTR()
    errors = []

    @Callback
    def receive(_, descriptor):
        try:
            d = descriptor.contents
            if (not d.data or d.offset + d.length > d.size or d.metadata + 16 > d.size
                    or d.length > 9000):
                raise ValueError('Повреждена запись Packet Monitor')
            kind = U16.from_address(d.data + d.metadata + 14).value
            frame = ip_frame(c.string_at(d.data + d.offset, d.length), kind)
            missed = d.write_miss + d.read_miss
            if frame or missed:
                now = time.monotonic_ns()
                # v1 x64 metadata ends with a FILETIME at offset 40.
                if d.metadata + 48 <= d.offset:
                    stamp = c.c_uint64.from_address(d.data + d.metadata + 40).value
                    lag = time.time_ns() - (stamp - 116444736000000000) * 100
                    if 0 <= lag < 2_000_000_000:
                        now -= lag
                consume(frame, missed, now)
        except Exception as exc:
            if not errors:
                errors.append(exc)

    if not 128 <= prefix <= 9000:
        raise ValueError('Недопустимый размер префикса')
    config = Config(None, None, receive, 10, prefix)
    with ExitStack() as stack:
        dll.PacketMonitorInitialize(0x10000, None, c.byref(driver))
        stack.callback(dll.PacketMonitorUninitialize, driver)
        buffer = c.create_string_buffer(1024 * 1024)
        used = SIZE()
        dll.PacketMonitorEnumDataSources(driver, 1, False, len(buffer), c.byref(used), buffer)
        source = choose_source(buffer.raw[:used.value], c.addressof(buffer), *identity)
        dll.PacketMonitorCreateRealtimeStream(driver, c.byref(config), c.byref(output))
        stack.callback(dll.PacketMonitorCloseRealtimeStream, output)
        dll.PacketMonitorCreateLiveSession(driver, 'Observer-' + uuid.uuid4().hex[:16], c.byref(session))
        stack.callback(dll.PacketMonitorCloseSessionHandle, session)
        dll.PacketMonitorAddSingleDataSourceToSession(session, source)
        dll.PacketMonitorAttachOutputToSession(session, output)
        dll.PacketMonitorSetSessionActive(session, True)
        stack.callback(dll.PacketMonitorSetSessionActive, session, False)
        yield errors
