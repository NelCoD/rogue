#import <Foundation/Foundation.h>
#import <SystemConfiguration/SystemConfiguration.h>

// configd removes the temporary resolver when this session (or process) dies.
SCDynamicStoreRef installResolver(const char *device, const char *address) {
    @autoreleasepool {
        SCDynamicStoreRef store = SCDynamicStoreCreate(NULL, CFSTR("Betty VPN"), NULL, NULL);
        if (!store) return NULL;
        NSString *key = [NSString stringWithFormat:@"State:/Network/Service/Betty-%s/DNS", device];
        NSDictionary *settings = @{
            (__bridge id)kSCPropNetDNSServerAddresses: @[[NSString stringWithUTF8String:address]],
            (__bridge id)kSCPropNetDNSSupplementalMatchDomains: @[@""],
            (__bridge id)kSCPropNetDNSSearchOrder: @1
        };
        if (SCDynamicStoreAddTemporaryValue(store, (__bridge CFStringRef)key, (__bridge CFDictionaryRef)settings)) return store;
        CFRelease(store);
        return NULL;
    }
}
