// Offline guard transaction tests. Replace all WFP mutations with recorders.
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <fwpmu.h>
#include <assert.h>
#include <stdio.h>
static DWORD record(const FWPM_FILTER0 *);
static unsigned opened, added, committed, aborted, closed, fail;
#define FwpmEngineOpen0(a,b,c,s,h) (assert((s)->flags == 1), ++opened, *(h)=(HANDLE)(uintptr_t)42, 0)
#define FwpmTransactionBegin0(h,f) 0
#define FwpmTransactionCommit0(h) (++committed, 0)
#define FwpmTransactionAbort0(h) (++aborted)
#define FwpmFilterAdd0(h,f,a,b) record(f)
#define FwpmEngineClose0(h) ((void)(h), ++closed, 0)
#include "guard.c"

static const UINT64 path = 0x1234567890123456ull;
static const UINT32 gw = 0xc0a88901;
static DWORD record(const FWPM_FILTER0 *f) {
    unsigned layer = added == 0 ? PACKET4 : added <= 4 ? TRANSPORT4 : CONNECT4;
    unsigned op = added ? (added-1) % 4 : 0;
    assert(added < 9 && IsEqualGUID(&f->layerKey,&layers[layer]));
    assert(IsEqualGUID(&f->subLayerKey,&sublayer));
    assert(f->action.type == FWP_ACTION_PERMIT && !f->flags);
    assert(f->numFilterConditions == (layer==PACKET4 ? 3 : op<2 ? 6 : 5));
    const FWPM_FILTER_CONDITION0 *v = f->filterCondition;
    for (unsigned i=0; i<f->numFilterConditions; ++i) assert(v[i].matchType == FWP_MATCH_EQUAL);
    assert(IsEqualGUID(&v[0].fieldKey,&luidField) && *v[0].conditionValue.uint64 == path);
    assert(IsEqualGUID(&v[1].fieldKey,&localIP) && v[1].conditionValue.uint32 == gw);
    assert(IsEqualGUID(&v[2].fieldKey,&remoteIP));
    if (op==1) {
        assert(v[2].conditionValue.type==FWP_UINT32 && v[2].conditionValue.uint32==INADDR_BROADCAST);
    } else {
        assert(v[2].conditionValue.type==FWP_V4_ADDR_MASK);
        assert(v[2].conditionValue.v4AddrMask->addr==0xc0a88900);
        assert(v[2].conditionValue.v4AddrMask->mask==0xffffff00);
    }
    if (layer!=PACKET4) {
        assert(IsEqualGUID(&v[3].fieldKey,&protocol) && v[3].conditionValue.uint8==(op==3?IPPROTO_TCP:IPPROTO_UDP));
        assert(IsEqualGUID(&v[4].fieldKey,&localPort) && v[4].conditionValue.uint16==(op<2?67:53));
        if (op<2) assert(IsEqualGUID(&v[5].fieldKey,&remotePort) && v[5].conditionValue.uint16==68);
    }
    return ++added == fail ? ERROR_ACCESS_DENIED : 0;
}

int main(void) {
    HANDLE result=NULL;
    assert(GuardHotspot(0,gw,&result)==ERROR_INVALID_PARAMETER);
    assert(GuardHotspot(path,0x08080801,&result)==ERROR_INVALID_PARAMETER);
    assert(GuardHotspot(path,gw+1,&result)==ERROR_INVALID_PARAMETER);
    assert(GuardHotspot(path,gw,NULL)==ERROR_INVALID_PARAMETER);
    assert(!opened);
    for(fail=0; fail<=9; ++fail) {
        opened=added=committed=aborted=closed=0;
        result=NULL;
        DWORD err=GuardHotspot(path,gw,&result);
        assert(opened==1);
        if (!fail) {
            assert(!err && result && !closed && !aborted && committed==1 && added==9);
            assert(!GuardClose(result) && closed==1);
        } else {
            assert(err==ERROR_ACCESS_DENIED && !result && closed==1 && aborted==1 && !committed);
        }
    }
    puts("PASS: hotspot rule scopes and transaction rollback");
    return 0;
}
