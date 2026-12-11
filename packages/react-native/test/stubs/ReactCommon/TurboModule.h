/*
 * A stub of React Native's <ReactCommon/TurboModule.h> for `test:cpp`:
 * the base the generated `NativePartyNightProverCxxSpec<T>`
 * derives from — the module name, the CallInvoker (`jsInvoker_`), the
 * method map, `get` / `create` / `getPropertyNames`, and
 * `emitDeviceEvent(name, ArgFactory)` in RN 0.76's two-argument shape,
 * which posts the factory through the invoker so the JS-side emit runs
 * on the JS thread. What only the real header catches: `TurboModule`'s
 * exact base and the device-event plumbing behind `RCTDeviceEventEmitter`.
 */
#pragma once

#include <ReactCommon/CallInvoker.h>
#include <jsi/jsi.h>

#include <functional>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

#ifndef JSI_EXPORT
#define JSI_EXPORT
#endif

namespace facebook::react {

class TurboModule;

using MethodType = jsi::Value (*)(jsi::Runtime& rt, TurboModule& turboModule, const jsi::Value* args, size_t count);

struct MethodMetadata {
  size_t argCount;
  MethodType invoker;
};

/** What the stub records of every device event the module emits, for a test main. */
struct EmittedDeviceEvent {
  std::string name;
  std::vector<jsi::Value> args;
};

class JSI_EXPORT TurboModule : public jsi::HostObject {
 public:
  TurboModule(std::string name, std::shared_ptr<CallInvoker> jsInvoker) : name_(std::move(name)), jsInvoker_(std::move(jsInvoker)) {}

  jsi::Value get(jsi::Runtime& runtime, const jsi::PropNameID& propName) override { return create(runtime, propName); }

  /** The method map as JS functions: `module.get(rt, name)` is a Function that runs the host function (the generated `__hostFunction_*`). */
  virtual jsi::Value create(jsi::Runtime& runtime, const jsi::PropNameID& propName) {
    auto it = methodMap_.find(propName.utf8(runtime));
    if (it == methodMap_.end()) {
      return jsi::Value::undefined();
    }
    jsi::Object fn(runtime);
    MethodType invoker = it->second.invoker;
    TurboModule* self = this;
    fn.data()->callable = [self, invoker](jsi::Runtime& rt, const std::vector<jsi::Value>& args) { return invoker(rt, *self, args.data(), args.size()); };
    return jsi::Value(runtime, fn);
  }

  std::vector<jsi::PropNameID> getPropertyNames(jsi::Runtime& runtime) override {
    std::vector<jsi::PropNameID> out;
    for (auto& [name, _] : methodMap_) {
      out.push_back(jsi::PropNameID::forUtf8(runtime, name));
    }
    return out;
  }

  /** Every event emitted so far (through the invoker, so after a `drain`). */
  static std::vector<EmittedDeviceEvent>& emitted() {
    static std::vector<EmittedDeviceEvent> v;
    return v;
  }

  using ArgFactory = std::function<void(jsi::Runtime& rt, std::vector<jsi::Value>& args)>;

  /** RN 0.76: `emitDeviceEvent(eventName, argFactory)` — posts to the JS thread through `jsInvoker_`. */
  void emitDeviceEvent(const std::string& eventName, ArgFactory argFactory = nullptr) {
    jsInvoker_->invokeAsync([eventName, argFactory](jsi::Runtime& rt) -> void {
      std::vector<jsi::Value> args;
      if (argFactory) {
        argFactory(rt, args);
      }
      emitted().push_back(EmittedDeviceEvent{eventName, std::move(args)});
    });
  }

  const std::string name_;
  std::shared_ptr<CallInvoker> jsInvoker_;

 protected:
  std::unordered_map<std::string, MethodMetadata> methodMap_;
};

} // namespace facebook::react
