// Offline test for the SSH WFP transaction. No WFP engine or network access.
#define _WIN32_WINNT 0x0A00
#define BETTY_SSH 1
#include <windows.h>
#include <fwpmu.h>
#include <assert.h>
#include <stdio.h>
static DWORD testOpen(const FWPM_SESSION0 *, HANDLE *);
static DWORD testAdd(HANDLE, const FWPM_FILTER0 *);
static DWORD testBegin(HANDLE);
static DWORD testCommit(HANDLE);
static DWORD testAbort(HANDLE);
static DWORD testClose(HANDLE);
#define FwpmEngineOpen0(a,b,c,s,h) testOpen(s,h)
#define FwpmFilterAdd0(h,f,a,b) testAdd(h,f)
#define FwpmTransactionBegin0(h,f) testBegin(h)
#define FwpmTransactionCommit0(h) testCommit(h)
#define FwpmTransactionAbort0(h) testAbort(h)
#define FwpmEngineClose0(h) testClose(h)
#include "guard.c"

static const UINT32 hosts[] = {0xc0000201,0xc6336402};
static const UINT64 path = 0x11223344aabbccddull;
static int opened, added, began, committed, aborted, closed, fail;
static HANDLE fake = (HANDLE)(uintptr_t)0x4444;

static DWORD testOpen(const FWPM_SESSION0 *s, HANDLE *h) {
    assert(s && s->flags == 1 && !opened++);
    *h = fake;
    return 0;
}
static DWORD testBegin(HANDLE h) {
    assert(h == fake && opened && !began++);
    return fail == -1 ? ERROR_ACCESS_DENIED : 0;
}
static DWORD testCommit(HANDLE h) {
    assert(h == fake && added == 6 && !aborted && !committed++);
    return fail == -2 ? ERROR_ACCESS_DENIED : 0;
}
static DWORD testAbort(HANDLE h) {
    assert(h == fake && !committed && !aborted++);
    return 0;
}
static DWORD testClose(HANDLE h) {
    assert(h == fake && !closed++);
    return 0;
}
static DWORD testAdd(HANDLE h, const FWPM_FILTER0 *f) {
    const unsigned order[] = {PACKET4, TRANSPORT4, CONNECT4};
    assert(h == fake && began && !committed && !aborted && added < 6);
    const unsigned layer = order[added % 3];
    assert(IsEqualGUID(&f->layerKey,&layers[layer]));
    assert(IsEqualGUID(&f->subLayerKey,&sublayer));
    assert(f->action.type == FWP_ACTION_PERMIT && !f->flags);
    assert(f->numFilterConditions == (layer == PACKET4 ? 2 : 4));
    const FWPM_FILTER_CONDITION0 *v = f->filterCondition;
    for (unsigned i = 0; i < f->numFilterConditions; ++i) assert(v[i].matchType == FWP_MATCH_EQUAL);
    assert(IsEqualGUID(&v[0].fieldKey,&luidField) && v[0].conditionValue.type == FWP_UINT64);
    assert(*v[0].conditionValue.uint64 == path);
    assert(IsEqualGUID(&v[1].fieldKey,&remoteIP) && v[1].conditionValue.type == FWP_UINT32);
    assert(v[1].conditionValue.uint32 == hosts[added / 3]);
    if (layer != PACKET4) {
        assert(IsEqualGUID(&v[2].fieldKey,&protocol) && v[2].conditionValue.type == FWP_UINT8);
        assert(v[2].conditionValue.uint8 == IPPROTO_TCP);
        assert(IsEqualGUID(&v[3].fieldKey,&remotePort) && v[3].conditionValue.type == FWP_UINT16);
        assert(v[3].conditionValue.uint16 == 22);
    }
    return ++added == fail ? ERROR_ACCESS_DENIED : 0;
}

int main(void) {
    HANDLE result = NULL;
    assert(GuardSSH(0,hosts[0],hosts[1],&result) == ERROR_INVALID_PARAMETER);
    assert(GuardSSH(path,hosts[0],hosts[0],&result) == ERROR_INVALID_PARAMETER);
    assert(GuardSSH(path,hosts[0],0,&result) == ERROR_INVALID_PARAMETER);
    assert(GuardSSH(path,hosts[0],hosts[1],NULL) == ERROR_INVALID_PARAMETER);
    assert(!opened);
    for (fail = -2; fail <= 6; ++fail) {
        opened = added = began = committed = closed = aborted = 0;
        result = NULL;
        DWORD err = GuardSSH(path,hosts[0],hosts[1],&result);
        if (!fail) {
            assert(!err && result == fake && committed && !closed && !aborted);
            assert(!GuardClose(result) && closed);
        } else {
            assert(err == ERROR_ACCESS_DENIED && !result && closed);
            assert(aborted == (fail > 0) && committed == (fail == -2));
        }
    }
    puts("PASS: SSH rule scopes and transaction failure paths");
    return 0;
}
