/*
 * `PartyNightProverDirs.getConstants()` on iOS: the Caches directory (the
 * paged context's sealed scratch and journal) and Application Support (the
 * artefacts) — both app-private, neither synced to iCloud, Caches
 * evictable by the system only while the app is not running. The pure-C++
 * prover module has no bundle to ask; this one does
 * (src/spec/NativePartyNightProverDirs.ts).
 */
#import <Foundation/Foundation.h>
#import <React/RCTBridgeModule.h>

@interface PartyNightProverDirs : NSObject <RCTBridgeModule>
@end
