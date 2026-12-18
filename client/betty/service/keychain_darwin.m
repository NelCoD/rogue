#import <Foundation/Foundation.h>
#import <Security/Security.h>

// Use the logged-in user's Keychain. All calls run in the unprivileged host.
static NSDictionary *query(const char *account) {
    return @{(__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
             (__bridge id)kSecAttrService: @"Betty VPN",
             (__bridge id)kSecAttrAccount: [NSString stringWithUTF8String:account]};
}

int readItem(const char *account, void **out, int *size) {
    @autoreleasepool {
        NSMutableDictionary *q = [query(account) mutableCopy];
        q[(__bridge id)kSecReturnData] = @YES;
        CFTypeRef result = NULL;
        OSStatus status = SecItemCopyMatching((__bridge CFDictionaryRef)q, &result);
        [q release];
        if (status != errSecSuccess) return status;
        NSData *bytes = (NSData *)result;
        *size = (int)bytes.length;
        *out = malloc(bytes.length);
        if (*out) memcpy(*out, bytes.bytes, bytes.length);
        CFRelease(result);
        return *out ? errSecSuccess : errSecAllocate;
    }
}

int writeItem(const char *account, const void *value, int size) {
    @autoreleasepool {
        NSDictionary *q = query(account);
        NSDictionary *data = @{(__bridge id)kSecValueData: [NSData dataWithBytes:value length:size]};
        OSStatus status = SecItemUpdate((__bridge CFDictionaryRef)q, (__bridge CFDictionaryRef)data);
        if (status != errSecItemNotFound) return status;
        NSMutableDictionary *item = [q mutableCopy];
        [item addEntriesFromDictionary:data];
        status = SecItemAdd((__bridge CFDictionaryRef)item, NULL);
        [item release];
        return status;
    }
}

int deleteItem(const char *account) {
    @autoreleasepool { return SecItemDelete((__bridge CFDictionaryRef)query(account)); }
}
