/*
 * The iOS Keychain as the resumable proof's keystore (
 * cpp/PartyNightKeystore.h): a generic-password item per service/account,
 * kSecAttrAccessibleWhenUnlockedThisDeviceOnly — never synced (no
 * kSecAttrSynchronizable), never in a backup (…ThisDeviceOnly), this
 * device only, readable only while the device is unlocked. What it does not
 * do: hide the key from code running as the app while unlocked — any code
 * with the app's entitlements reads the item.
 */
#import <Foundation/Foundation.h>
#import <Security/Security.h>

#include "PartyNightKeystore.h"

static NSMutableDictionary* query(const char* service, const char* account) {
  return [@{
    (__bridge id)kSecClass : (__bridge id)kSecClassGenericPassword,
    (__bridge id)kSecAttrService : [NSString stringWithUTF8String:service],
    (__bridge id)kSecAttrAccount : [NSString stringWithUTF8String:account],
  } mutableCopy];
}

int partyNightKeystoreGet(const char* service, const char* account, std::vector<uint8_t>& out) {
  @autoreleasepool {
    NSMutableDictionary* q = query(service, account);
    q[(__bridge id)kSecReturnData] = @YES;
    q[(__bridge id)kSecMatchLimit] = (__bridge id)kSecMatchLimitOne;
    CFTypeRef item = NULL;
    const OSStatus st = SecItemCopyMatching((__bridge CFDictionaryRef)q, &item);
    if (st == errSecItemNotFound) {
      return 1;
    }
    if (st != errSecSuccess || item == NULL) {
      return (int)st < 0 ? (int)st : -(int)st;
    }
    NSData* data = (__bridge_transfer NSData*)item;
    out.assign((const uint8_t*)data.bytes, (const uint8_t*)data.bytes + data.length);
    return 0;
  }
}

int partyNightKeystoreSet(const char* service, const char* account, const uint8_t* value, size_t len) {
  @autoreleasepool {
    NSData* data = [NSData dataWithBytes:value length:len];
    NSMutableDictionary* q = query(service, account);
    // Replace: delete any item of the pair, then add with the accessibility
    // described above.
    SecItemDelete((__bridge CFDictionaryRef)q);
    q[(__bridge id)kSecValueData] = data;
    q[(__bridge id)kSecAttrAccessible] = (__bridge id)kSecAttrAccessibleWhenUnlockedThisDeviceOnly;
    const OSStatus st = SecItemAdd((__bridge CFDictionaryRef)q, NULL);
    return st == errSecSuccess ? 0 : ((int)st < 0 ? (int)st : -(int)st);
  }
}

int partyNightKeystoreDelete(const char* service, const char* account) {
  @autoreleasepool {
    const OSStatus st = SecItemDelete((__bridge CFDictionaryRef)query(service, account));
    return (st == errSecSuccess || st == errSecItemNotFound) ? 0 : ((int)st < 0 ? (int)st : -(int)st);
  }
}
