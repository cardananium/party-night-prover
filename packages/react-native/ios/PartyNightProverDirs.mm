#import "PartyNightProverDirs.h"

#import <RNPartyNightProverSpec/RNPartyNightProverSpec.h>

@interface PartyNightProverDirs () <NativePartyNightProverDirsSpec>
@end

@implementation PartyNightProverDirs

RCT_EXPORT_MODULE(PartyNightProverDirs)

+ (BOOL)requiresMainQueueSetup
{
  return NO;
}

static NSString *directory(NSSearchPathDirectory which)
{
  NSString *path = NSSearchPathForDirectoriesInDomains(which, NSUserDomainMask, YES).firstObject;
  // Application Support does not exist until someone creates it.
  [[NSFileManager defaultManager] createDirectoryAtPath:path withIntermediateDirectories:YES attributes:nil error:nil];
  return path;
}

- (facebook::react::ModuleConstants<JS::NativePartyNightProverDirs::Constants::Builder>)constantsToExport
{
  return [self getConstants];
}

- (facebook::react::ModuleConstants<JS::NativePartyNightProverDirs::Constants::Builder>)getConstants
{
  // The generated protocol names the Builder as the type argument and
  // typedConstants takes the Constants; the ObjC generic is erased at
  // runtime and React Native's own core modules do the same cast.
  return (facebook::react::ModuleConstants<JS::NativePartyNightProverDirs::Constants::Builder>)
      facebook::react::typedConstants<JS::NativePartyNightProverDirs::Constants>({
          .cacheDir = directory(NSCachesDirectory),
          .filesDir = directory(NSApplicationSupportDirectory),
      });
}

- (std::shared_ptr<facebook::react::TurboModule>)getTurboModule:
    (const facebook::react::ObjCTurboModule::InitParams &)params
{
  return std::make_shared<facebook::react::NativePartyNightProverDirsSpecJSI>(params);
}

@end
