// Windows Filtering Platform user-mode API, compiled for x64.
// Betty owns both blocks and exceptions through
// dynamic sessions, so BFE releases them even on abrupt service termination.
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#include <windows.h>
#include <fwpmu.h>

// SDK FWPM layer and field identifiers (MinGW provides the API but omits
// these constants). IDs for our sublayer and its four blocks are private.
#define PRODUCT L"betty"
static const GUID sublayer = {0xec21041c,0x542a,0x4c0a,{0xa5,0xa3,0xe2,0xce,0x80,0x47,0x3c,0xd1}};
static const GUID layers[] = {
    {0x1e5c9fae,0x8a84,0x4135,{0xa3,0x31,0x95,0x0b,0x54,0x22,0x9e,0xcd}}, // OUTBOUND_IPPACKET_V4
    {0xa3b3ab6b,0x3564,0x488c,{0x91,0x17,0xf3,0x4e,0x82,0x14,0x27,0x63}}, // OUTBOUND_IPPACKET_V6
    {0x09e61aea,0xd214,0x46e2,{0x9b,0x21,0xb2,0x6b,0x0b,0x2f,0x28,0xc8}}, // OUTBOUND_TRANSPORT_V4
    {0xc38d57d1,0x05a7,0x4c33,{0x90,0x4f,0x7f,0xbc,0xee,0xe6,0x0e,0x82}}, // ALE_AUTH_CONNECT_V4
};
enum { PACKET4, PACKET6, TRANSPORT4, CONNECT4, COUNT };
static const GUID luidField = {0x4cd62a49,0x59c3,0x4969,{0xb7,0xf3,0xbd,0xa5,0xd3,0x28,0x90,0xa4}};
static const GUID ifIndex = {0x667fd755,0xd695,0x434a,{0x8a,0xf5,0xd3,0x83,0x5a,0x12,0x59,0xbc}};
static const GUID ifType = {0xdaf8cd14,0xe09e,0x4c93,{0xa5,0xae,0xc5,0xc1,0x3b,0x73,0xff,0xca}};
static const GUID localIP = {0xd9ee00de,0xc1ef,0x4617,{0xbf,0xe3,0xff,0xd8,0xf5,0xa0,0x89,0x57}};
static const GUID remoteIP = {0xb235ae9a,0x1d64,0x49b8,{0xa4,0x4c,0x5f,0xf3,0xd9,0x09,0x50,0x45}};
static const GUID protocol = {0x3971ef2b,0x623e,0x4f9a,{0x8c,0xb1,0x6e,0x79,0xb8,0x06,0xb9,0xa7}};
static const GUID remotePort = {0xc35a604d,0xd22b,0x4e1a,{0x91,0xb4,0x68,0xf6,0x74,0xee,0x67,0x4b}};
static const GUID localPort = {0x0c1ba1af,0x5765,0x453f,{0xaf,0x22,0xa8,0xf7,0x91,0xac,0x77,0x5b}};
static const GUID appID = {0xd78e1e87,0x8644,0x4ea5,{0x94,0x37,0xd8,0x09,0xec,0xef,0xc9,0x71}};
static GUID blockKey(unsigned layer) {
    GUID key = sublayer;
    key.Data4[7] += 1 + layer;
    return key;
}

static DWORD openEngine(BOOL dynamic, HANDLE *engine) {
    FWPM_SESSION0 session = {0};
    session.displayData.name = PRODUCT;
    session.flags = dynamic ? 1 : 0; // FWPM_SESSION_FLAG_DYNAMIC
    session.txnWaitTimeoutInMSec = 5000;
    return FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, &session, engine);
}

static DWORD addWeighted(HANDLE engine, unsigned layer, FWPM_FILTER_CONDITION0 *conditions,
                         UINT32 count, UINT8 weight, BOOL permit) {
    FWPM_FILTER0 rule = {0};
    rule.displayData.name = permit ? PRODUCT L" session permit" : PRODUCT L" outbound block";
    rule.layerKey = layers[layer];
    rule.subLayerKey = sublayer;
    rule.weight.type = FWP_UINT8;
    rule.weight.uint8 = weight;
    rule.action.type = permit ? FWP_ACTION_PERMIT : FWP_ACTION_BLOCK;
    rule.numFilterConditions = count;
    rule.filterCondition = conditions;
    if (!conditions) {
        rule.flags = 8; // FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT
        rule.filterKey = blockKey(layer);
    }
    return FwpmFilterAdd0(engine, &rule, NULL, NULL);
}

static DWORD addRule(HANDLE engine, unsigned layer, FWPM_FILTER_CONDITION0 *conditions, UINT32 count) {
    return addWeighted(engine, layer, conditions, count, conditions ? 12 : 0, conditions != NULL);
}

// Different dynamic sessions (e.g. GuardDirect) cannot refer to a dynamic
// sublayer owned by another session. Create a static, non-blocking sublayer.
__declspec(dllexport) DWORD WINAPI GuardArm(HANDLE *result) {
    HANDLE engine = NULL;
    DWORD err = openEngine(FALSE, &engine);
    if (err) return err;
    FWPM_SUBLAYER0 sl = {0};
    sl.subLayerKey = sublayer;
    sl.displayData.name = PRODUCT;
    sl.weight = 0xfffe;
    err = FwpmSubLayerAdd0(engine, &sl, NULL);
    FwpmEngineClose0(engine);
    if (err && err != (DWORD)FWP_E_ALREADY_EXISTS) return err;

    err = openEngine(TRUE, &engine);
    if (err) return err;
    err = FwpmTransactionBegin0(engine, 0);
    if (!err) {
        for (unsigned i = 0; !err && i < COUNT; i++)
            err = addRule(engine, i, NULL, 0);
        if (!err) err = FwpmTransactionCommit0(engine);
        else FwpmTransactionAbort0(engine);
    }
    if (err) FwpmEngineClose0(engine);
    else *result = engine;
    return err;
}

// Query the four blocks or remove persistent filters from earlier Betty releases.
__declspec(dllexport) DWORD WINAPI GuardPolicy(unsigned op, unsigned *installed) {
    if (op != 0 && op != 2) return ERROR_INVALID_PARAMETER;
    HANDLE engine = NULL;
    DWORD err = openEngine(FALSE, &engine);
    if (err) return err;
    err = FwpmTransactionBegin0(engine, 0);
    if (err) goto close;
    *installed = 0;
    for (unsigned i = 0; !err && i < COUNT; i++) {
        GUID key = blockKey(i);
        FWPM_FILTER0 *found = NULL;
        err = FwpmFilterGetByKey0(engine, &key, &found);
        if (err == (DWORD)FWP_E_FILTER_NOT_FOUND) {
            err = 0;
        } else if (!err) {
            BOOL persistent = (found->flags & 1) != 0; // FWPM_FILTER_FLAG_PERSISTENT
            BOOL valid = IsEqualGUID(&found->subLayerKey, &sublayer) &&
                IsEqualGUID(&found->layerKey, &layers[i]) && found->action.type == FWP_ACTION_BLOCK &&
                !found->numFilterConditions && !(found->flags & 0x20);
            FwpmFreeMemory0((void **)&found);
            if (!valid) err = ERROR_INVALID_DATA;
            else if (op == 2 && persistent) err = FwpmFilterDeleteByKey0(engine, &key);
            else (*installed)++;
        }
    }
    if (!err && op == 2 && !*installed) {
        err = FwpmSubLayerDeleteByKey0(engine, &sublayer);
        if (err == (DWORD)FWP_E_SUBLAYER_NOT_FOUND) err = 0;
    }
    if (!err) err = FwpmTransactionCommit0(engine);
    else FwpmTransactionAbort0(engine);
close:
    FwpmEngineClose0(engine);
    return err;
}

static FWPM_FILTER_CONDITION0 number(GUID field, FWP_DATA_TYPE type, UINT32 value) {
    FWPM_FILTER_CONDITION0 c = {0};
    c.fieldKey = field;
    c.matchType = FWP_MATCH_EQUAL;
    c.conditionValue.type = type;
    c.conditionValue.uint32 = value;
    return c;
}

__declspec(dllexport) DWORD WINAPI GuardSession(UINT64 luid, UINT32 index, UINT32 endpoint, UINT16 port,
                                               const wchar_t *exe, HANDLE *result) {
    HANDLE engine = NULL;
    FWP_BYTE_BLOB *app = NULL;
    DWORD err = FwpmGetAppIdFromFileName0(exe, &app);
    if (err) return err;
    err = openEngine(TRUE, &engine);
    if (err) goto cleanup;
    err = FwpmTransactionBegin0(engine, 0);
    if (err) goto cleanup;

    FWPM_FILTER_CONDITION0 loop = number(ifType, FWP_UINT32, 24); // IF_TYPE_SOFTWARE_LOOPBACK
    FWPM_FILTER_CONDITION0 tun[] = {
        number(luidField, FWP_UINT64, 0), number(ifIndex, FWP_UINT32, index)
    };
    tun[0].conditionValue.uint64 = &luid;
    FWPM_FILTER_CONDITION0 outer[] = {
        number(remoteIP, FWP_UINT32, endpoint), number(protocol, FWP_UINT8, IPPROTO_TCP),
        number(remotePort, FWP_UINT16, port), number(appID, FWP_BYTE_BLOB_TYPE, 0)
    };
    outer[3].conditionValue.byteBlob = app;
    FWPM_FILTER_CONDITION0 dhcp[] = {
        number(remoteIP, FWP_UINT32, INADDR_BROADCAST), number(protocol, FWP_UINT8, IPPROTO_UDP),
        number(localPort, FWP_UINT16, 68), number(remotePort, FWP_UINT16, 67)
    };
    for (unsigned i = 0; !err && i < COUNT; i++) {
        err = addRule(engine, i, &loop, 1);
        if (err || i == PACKET6) continue;
        err = addRule(engine, i, tun, i == PACKET4 ? 2 : 1);
        if (!err) err = addRule(engine, i, outer, i == PACKET4 ? 1 : i == TRANSPORT4 ? 3 : 4);
        if (!err) err = addRule(engine, i, dhcp, i == PACKET4 ? 1 : 4);
    }
    if (!err) err = FwpmTransactionCommit0(engine);
    else FwpmTransactionAbort0(engine);
cleanup:
    FwpmFreeMemory0((void **)&app);
    if (err && engine) FwpmEngineClose0(engine);
    if (!err) *result = engine;
    return err;
}

__declspec(dllexport) DWORD WINAPI GuardClose(HANDLE engine) { return FwpmEngineClose0(engine); }

// ICS sends offers from the private gateway to clients that do not yet
// have a lease. Match the private Wi-Fi interface and actual gateway, never
// a physical uplink. The packet layer lacks ports. Both upper layers check
// them independently. GuardSession already covers limited broadcast at IP.
__declspec(dllexport) DWORD WINAPI GuardHotspot(UINT64 luid, UINT32 gateway, HANDLE *result) {
    if (!luid || !result || (gateway & 255) != 1 ||
        ((gateway >> 24) != 10 && (gateway >> 20) != 0xac1 && (gateway >> 16) != 0xc0a8))
        return ERROR_INVALID_PARAMETER;
    HANDLE engine = NULL;
    DWORD err = openEngine(TRUE, &engine);
    if (err) return err;
    err = FwpmTransactionBegin0(engine, 0);
    if (err) { FwpmEngineClose0(engine); return err; }
    FWP_V4_ADDR_AND_MASK subnet = {gateway & 0xffffff00u, 0xffffff00u};
    FWPM_FILTER_CONDITION0 v[] = {
        number(luidField, FWP_UINT64, 0), number(localIP, FWP_UINT32, gateway),
        number(remoteIP, FWP_V4_ADDR_MASK, 0), number(protocol, FWP_UINT8, IPPROTO_UDP),
        number(localPort, FWP_UINT16, 67), number(remotePort, FWP_UINT16, 68)
    };
    v[0].conditionValue.uint64 = &luid;
    v[2].conditionValue.v4AddrMask = &subnet;
    err = addRule(engine, PACKET4, v, 3);
    for (unsigned layer = TRANSPORT4; !err && layer <= CONNECT4; ++layer) {
        v[3].conditionValue.uint8 = IPPROTO_UDP;
        v[4].conditionValue.uint16 = 67;
        err = addRule(engine, layer, v, 6);
        FWPM_FILTER_CONDITION0 local = v[2];
        v[2] = number(remoteIP, FWP_UINT32, INADDR_BROADCAST);
        if (!err) err = addRule(engine, layer, v, 6);
        v[2] = local;
        v[4].conditionValue.uint16 = 53;
        if (!err) err = addRule(engine, layer, v, 5);
        v[3].conditionValue.uint8 = IPPROTO_TCP;
        if (!err) err = addRule(engine, layer, v, 5);
    }
    if (!err) err = FwpmTransactionCommit0(engine);
    else FwpmTransactionAbort0(engine);
    if (err) FwpmEngineClose0(engine);
    else *result = engine;
    return err;
}

#ifdef BETTY_SSH
// Only the private SSH build exports this entry point. The packet layer
// has no port fields. Both port-aware layers independently require TCP/22.
static DWORD addSSHHost(HANDLE engine, UINT64 luid, UINT32 address) {
    FWPM_FILTER_CONDITION0 conditions[] = {
        number(luidField, FWP_UINT64, 0), number(remoteIP, FWP_UINT32, address),
        number(protocol, FWP_UINT8, IPPROTO_TCP), number(remotePort, FWP_UINT16, 22)
    };
    conditions[0].conditionValue.uint64 = &luid;
    DWORD err = addRule(engine, PACKET4, conditions, 2);
    if (!err) err = addRule(engine, TRANSPORT4, conditions, 4);
    if (!err) err = addRule(engine, CONNECT4, conditions, 4);
    return err;
}

__declspec(dllexport) DWORD WINAPI GuardSSH(UINT64 luid, UINT32 first, UINT32 second, HANDLE *result) {
    if (!luid || !first || !second || first == second || !result) return ERROR_INVALID_PARAMETER;
    HANDLE engine = NULL;
    DWORD err = openEngine(TRUE, &engine);
    if (err) return err;
    err = FwpmTransactionBegin0(engine, 0);
    if (!err) {
        err = addSSHHost(engine, luid, first);
        if (!err) err = addSSHHost(engine, luid, second);
        if (!err) err = FwpmTransactionCommit0(engine);
        else FwpmTransactionAbort0(engine);
    }
    if (err) FwpmEngineClose0(engine);
    else *result = engine;
    return err;
}
#endif

// One dynamic session per uplink. Existing permits (12) for the tunnel,
// gateway process and DHCP precede the port-53 deny (10), RU permits (8)
// and default deny (0), in this order within our sublayer.
typedef struct { UINT32 first, last; } IP_SPAN;
__declspec(dllexport) DWORD WINAPI GuardDirect(UINT64 luid, const IP_SPAN *spans,
                                               UINT32 count, HANDLE *result) {
    if (!luid || !spans || !count || count > 65536 || !result) return ERROR_INVALID_PARAMETER;
    HANDLE engine = NULL;
    DWORD err = openEngine(TRUE, &engine);
    if (err) return err;
    err = FwpmTransactionBegin0(engine, 0);
    if (err) { FwpmEngineClose0(engine); return err; }
    FWPM_FILTER_CONDITION0 dns[] = {
        number(luidField, FWP_UINT64, 0), number(remotePort, FWP_UINT16, 53),
        number(protocol, FWP_UINT8, IPPROTO_TCP)
    };
    dns[0].conditionValue.uint64 = &luid;
    for (unsigned layer = TRANSPORT4; !err && layer <= CONNECT4; ++layer) {
        dns[2].conditionValue.uint8 = IPPROTO_TCP;
        err = addWeighted(engine, layer, dns, 3, 10, FALSE);
        dns[2].conditionValue.uint8 = IPPROTO_UDP;
        if (!err) err = addWeighted(engine, layer, dns, 3, 10, FALSE);
    }
    // WFP ORs consecutive conditions on the same field. The interface
    // remains an independent AND condition. Keep the exact address bounds
    // and the three filtering layers, but amortize BFE RPC per group.
    enum { BATCH = 64 };
    FWP_RANGE0 ranges[BATCH] = {0};
    FWPM_FILTER_CONDITION0 direct[BATCH + 1];
    direct[0] = number(luidField, FWP_UINT64, 0);
    direct[0].conditionValue.uint64 = &luid;
    for (UINT32 start = 0; !err && start < count; start += BATCH) {
        UINT32 n = count - start;
        if (n > BATCH) n = BATCH;
        for (UINT32 i = 0; i < n; ++i) {
            const UINT32 j = start + i;
            if (spans[j].first > spans[j].last || (j && spans[j-1].last >= spans[j].first)) {
                err = ERROR_INVALID_DATA;
                break;
            }
            ranges[i].valueLow.type = ranges[i].valueHigh.type = FWP_UINT32;
            ranges[i].valueLow.uint32 = spans[j].first;
            ranges[i].valueHigh.uint32 = spans[j].last;
            direct[i+1] = number(remoteIP, FWP_RANGE_TYPE, 0);
            direct[i+1].matchType = FWP_MATCH_RANGE;
            direct[i+1].conditionValue.rangeValue = &ranges[i];
        }
        for (unsigned layer = 0; !err && layer < COUNT; ++layer) {
            if (layer != PACKET6) err = addWeighted(engine, layer, direct, n + 1, 8, TRUE);
        }
    }
    if (!err) err = FwpmTransactionCommit0(engine);
    else FwpmTransactionAbort0(engine);
    if (err) FwpmEngineClose0(engine);
    else *result = engine;
    return err;
}
