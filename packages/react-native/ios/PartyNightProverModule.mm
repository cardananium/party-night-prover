#import "PartyNightProverModule.h"

#import <ReactCommon/RCTTurboModule.h>

#include "PartyNightProver.h"

@interface PartyNightProverModule () <RCTTurboModule>
@end

@implementation PartyNightProverModule

RCT_EXPORT_MODULE(PartyNightProver)

+ (BOOL)requiresMainQueueSetup
{
  return NO;
}

- (std::shared_ptr<facebook::react::TurboModule>)getTurboModule:
    (const facebook::react::ObjCTurboModule::InitParams &)params
{
  return std::make_shared<facebook::react::PartyNightProver>(params.jsInvoker);
}

@end
