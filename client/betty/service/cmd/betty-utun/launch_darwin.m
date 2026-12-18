#import <Foundation/Foundation.h>
#import <Security/Security.h>
#include <launch.h>
#include <membership.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

// launchd owns the pathname and keeps the listener open across restarts.
int betty_listener(void) {
    int *fds = NULL;
    size_t count = 0;
    if (launch_activate_socket("Control", &fds, &count) != 0) return -1;
    int fd = count == 1 ? fds[0] : -1;
    if (count != 1) {
        for (size_t i = 0; i < count; ++i) close(fds[i]);
    }
    free(fds);
    return fd;
}

// Bind validation to the actual connecting process, even if a PID is reused.
// This local build is ad hoc signed. Pin the packaged host's CodeDirectory
// hash instead of accepting any signature with our bundle identifier.
int betty_client(int fd, const char *hash) {
    @autoreleasepool {
        uid_t uid;
        gid_t gid;
        uuid_t user, admin;
        int member = 0;
        if (getpeereid(fd, &uid, &gid) != 0 || !uid ||
            mbr_uid_to_uuid(uid, user) != 0 || mbr_gid_to_uuid(80, admin) != 0 ||
            mbr_check_membership(user, admin, &member) != 0 || !member) return 0;

        audit_token_t token;
        socklen_t len = sizeof(token);
        if (getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, &token, &len) != 0 ||
            len != sizeof(token)) return 0;
        NSDictionary *attributes = @{
            (__bridge id)kSecGuestAttributeAudit: [NSData dataWithBytes:&token length:len]
        };
        SecCodeRef code = NULL;
        if (SecCodeCopyGuestWithAttributes(NULL, (__bridge CFDictionaryRef)attributes,
                                            kSecCSDefaultFlags, &code) != errSecSuccess) return 0;
        NSString *expression = [NSString stringWithFormat:@"cdhash H\"%s\"", hash];
        SecRequirementRef requirement = NULL;
        BOOL ok = SecRequirementCreateWithString((__bridge CFStringRef)expression,
                      kSecCSDefaultFlags, &requirement) == errSecSuccess &&
                  SecCodeCheckValidity(code, kSecCSDefaultFlags, requirement) == errSecSuccess;
        if (requirement) CFRelease(requirement);
        CFRelease(code);
        return ok;
    }
}
