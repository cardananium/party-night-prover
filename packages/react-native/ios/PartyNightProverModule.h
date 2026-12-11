/*
 * iOS registration of the C++ TurboModule (cpp/PartyNightProver.cpp).
 *
 * RCTTurboModuleManager looks a module up by its JS name, finds this
 * RCT_EXPORT_MODULE(PartyNightProver) class, sees it answers
 * `getTurboModule:` (RCTTurboModule) and takes the C++ object that returns —
 * "step 2e" in RCTTurboModuleManager.mm. Nothing else lives here: the
 * generated ObjC++ spec is not used, and the executor, cancel and the
 * marshalling are the C++ module's, shared with Android.
 *
 * Compiled as Objective-C++ because it constructs a C++ object; the header
 * is plain Objective-C so the pod's umbrella can import it.
 */
#import <Foundation/Foundation.h>
#import <React/RCTBridgeModule.h>

@interface PartyNightProverModule : NSObject <RCTBridgeModule>
@end
