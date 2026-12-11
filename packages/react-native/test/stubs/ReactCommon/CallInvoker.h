/*
 * A stub of React Native's <ReactCommon/CallInvoker.h> for `test:cpp`:
 * the interface the module posts its JS-thread work through
 * (`invokeAsync(std::function<void(jsi::Runtime&)>)`, RN >= 0.74's shape;
 * the older `std::function<void()>` overload beside it), and a host
 * implementation that runs the queued calls on demand (`drain`) — what a
 * test main uses to settle promises and collect device events.
 */
#pragma once

#include <jsi/jsi.h>

#include <deque>
#include <functional>
#include <memory>
#include <mutex>

namespace facebook::react {

using CallFunc = std::function<void(jsi::Runtime&)>;

class CallInvoker {
 public:
  virtual ~CallInvoker() = default;
  virtual void invokeAsync(CallFunc&& func) noexcept = 0;
  virtual void invokeAsync(std::function<void()>&& func) noexcept {
    invokeAsync([f = std::move(func)](jsi::Runtime&) { f(); });
  }
  virtual void invokeSync(CallFunc&& func) = 0;
};

/** The host's invoker: calls queue until `drain(rt)` runs them, in order. */
class QueueCallInvoker : public CallInvoker {
 public:
  void invokeAsync(CallFunc&& func) noexcept override {
    std::lock_guard<std::mutex> lock(mutex_);
    queue_.push_back(std::move(func));
  }
  void invokeSync(CallFunc&& func) override { invokeAsync(std::move(func)); }
  /** Run everything queued so far; returns how many calls ran. */
  size_t drain(jsi::Runtime& rt) {
    size_t n = 0;
    for (;;) {
      CallFunc next;
      {
        std::lock_guard<std::mutex> lock(mutex_);
        if (queue_.empty()) {
          return n;
        }
        next = std::move(queue_.front());
        queue_.pop_front();
      }
      next(rt);
      n++;
    }
  }
  size_t pending() {
    std::lock_guard<std::mutex> lock(mutex_);
    return queue_.size();
  }

 private:
  std::mutex mutex_;
  std::deque<CallFunc> queue_;
};

} // namespace facebook::react
