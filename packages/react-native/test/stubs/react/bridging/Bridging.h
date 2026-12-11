/*
 * A stub of React Native's <react/bridging/Bridging.h> for `test:cpp`:
 * the conversions the generated spec calls —
 * `Bridging<T>::fromJs` / `toJs` for double, bool, std::string, the jsi
 * kinds, std::optional<T>, std::vector<T> (both ways: `NativeTxConfig.keyFiles`
 * comes in as an array of strings), AsyncPromise<T> — plus
 * `bridging::callFromJs<JSReturn>(rt, &T::method, jsInvoker, instance,
 * jsArgs...)`, which deduces the method's declared parameter types and
 * requires each JS argument to bridge into them and the result to bridge
 * to the JS return type (a method that takes `double` where the spec says
 * string, or returns a struct where the spec says number, fails here as it
 * fails in an app build), and `bridging::getParameterCount`.
 *
 * `AsyncPromise<T>` (`resolve(const T&)`, `reject(Error)`) and `Error`
 * (a message) are RN 0.76's; the promise settles through the invoker and
 * records itself in `AsyncPromiseState` so a host test can read the
 * outcome. What only the real header catches: the real overload set
 * (`Bridging<T>` for the many types this module does not use), the
 * `jsi::Promise` object behind `AsyncPromise`, and its thread rules.
 */
#pragma once

#include <ReactCommon/CallInvoker.h>
#include <jsi/jsi.h>

#include <condition_variable>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <type_traits>
#include <utility>
#include <vector>

namespace facebook::react {

/** A rejected promise's payload: a message, nothing else. */
class Error {
 public:
  Error(std::string message) : message_(std::move(message)) {}
  const std::string& message() const { return message_; }

 private:
  std::string message_;
};

/** Where a stub promise's outcome lands: resolved value (as a jsi::Value) or the rejection's message. */
struct AsyncPromiseState {
  std::mutex mutex;
  std::condition_variable settled;
  bool done = false;
  bool ok = false;
  jsi::Value value;
  std::string error;
  /** Blocks until the promise settled (the settle runs through the invoker: drain it from another thread, or use `settleNow`). */
  void wait() {
    std::unique_lock<std::mutex> lock(mutex);
    settled.wait(lock, [&] { return done; });
  }
  bool waitFor(int ms) {
    std::unique_lock<std::mutex> lock(mutex);
    return settled.wait_for(lock, std::chrono::milliseconds(ms), [&] { return done; });
  }
};

template <typename T, typename = void>
struct Bridging;

namespace bridging {

namespace detail {
template <typename T, typename Arg>
auto fromJsImpl(jsi::Runtime& rt, Arg&& arg, const std::shared_ptr<CallInvoker>& inv, int) -> decltype(Bridging<T>::fromJs(rt, std::forward<Arg>(arg), inv)) {
  return Bridging<T>::fromJs(rt, std::forward<Arg>(arg), inv);
}
template <typename T, typename Arg>
auto fromJsImpl(jsi::Runtime& rt, Arg&& arg, const std::shared_ptr<CallInvoker>&, long) -> decltype(Bridging<T>::fromJs(rt, std::forward<Arg>(arg))) {
  return Bridging<T>::fromJs(rt, std::forward<Arg>(arg));
}
template <typename T>
auto toJsImpl(jsi::Runtime& rt, const T& v, const std::shared_ptr<CallInvoker>& inv, int) -> decltype(Bridging<T>::toJs(rt, v, inv)) {
  return Bridging<T>::toJs(rt, v, inv);
}
template <typename T>
auto toJsImpl(jsi::Runtime& rt, const T& v, const std::shared_ptr<CallInvoker>&, long) -> decltype(Bridging<T>::toJs(rt, v)) {
  return Bridging<T>::toJs(rt, v);
}
} // namespace detail

/** `Bridging<T>::fromJs(rt, arg[, jsInvoker])`: the JS argument into the method's declared type. */
template <typename T, typename Arg>
auto fromJs(jsi::Runtime& rt, Arg&& arg, const std::shared_ptr<CallInvoker>& inv) {
  return detail::fromJsImpl<std::decay_t<T>>(rt, std::forward<Arg>(arg), inv, 0);
}

/** `Bridging<T>::toJs(rt, value[, jsInvoker])`: the method's result into its JS type. */
template <typename T>
auto toJs(jsi::Runtime& rt, const T& v, const std::shared_ptr<CallInvoker>& inv) {
  return detail::toJsImpl<std::decay_t<T>>(rt, v, inv, 0);
}
template <typename T>
auto toJs(jsi::Runtime& rt, const T& v) {
  return detail::toJsImpl<std::decay_t<T>>(rt, v, nullptr, 0);
}

} // namespace bridging

template <typename T>
class AsyncPromise {
 public:
  AsyncPromise(jsi::Runtime& rt, std::shared_ptr<CallInvoker> jsInvoker) : rt_(&rt), jsInvoker_(std::move(jsInvoker)), state_(std::make_shared<AsyncPromiseState>()) {}
  AsyncPromise(const AsyncPromise&) = default;
  AsyncPromise& operator=(const AsyncPromise&) = default;

  void resolve(const T& value) {
    auto st = state_;
    T copy = value;
    auto inv = jsInvoker_;
    inv->invokeAsync([st, copy, inv](jsi::Runtime& rt) {
      std::lock_guard<std::mutex> lock(st->mutex);
      st->done = true;
      st->ok = true;
      st->value = toValue(rt, bridging::toJs(rt, copy, inv));
      st->settled.notify_all();
    });
  }
  void reject(Error error) {
    auto st = state_;
    std::string message = error.message();
    jsInvoker_->invokeAsync([st, message](jsi::Runtime&) {
      std::lock_guard<std::mutex> lock(st->mutex);
      st->done = true;
      st->ok = false;
      st->error = message;
      st->settled.notify_all();
    });
  }
  std::shared_ptr<AsyncPromiseState> state() const { return state_; }
  jsi::Value get(jsi::Runtime& rt) const {
    jsi::Object o(rt);
    o.setProperty(rt, "__asyncPromise", true);
    return jsi::Value(rt, o);
  }

 private:
  static jsi::Value toValue(jsi::Runtime&, double d) { return jsi::Value(d); }
  static jsi::Value toValue(jsi::Runtime&, bool b) { return jsi::Value(b); }
  static jsi::Value toValue(jsi::Runtime& rt, const jsi::String& s) { return jsi::Value(rt, s); }
  static jsi::Value toValue(jsi::Runtime& rt, const jsi::Object& o) { return jsi::Value(rt, o); }
  static jsi::Value toValue(jsi::Runtime&, const jsi::Value& v) { return v; }
  jsi::Runtime* rt_;
  std::shared_ptr<CallInvoker> jsInvoker_;
  std::shared_ptr<AsyncPromiseState> state_;
};

template <>
struct Bridging<double> {
  static double fromJs(jsi::Runtime&, double v) { return v; }
  static double fromJs(jsi::Runtime&, const jsi::Value& v) { return v.asNumber(); }
  static double toJs(jsi::Runtime&, double v) { return v; }
};

template <>
struct Bridging<bool> {
  static bool fromJs(jsi::Runtime&, bool v) { return v; }
  static bool fromJs(jsi::Runtime&, const jsi::Value& v) { return v.asBool(); }
  static bool toJs(jsi::Runtime&, bool v) { return v; }
};

template <>
struct Bridging<std::string> {
  static std::string fromJs(jsi::Runtime& rt, const jsi::String& v) { return v.utf8(rt); }
  static std::string fromJs(jsi::Runtime& rt, const jsi::Value& v) { return v.asString(rt).utf8(rt); }
  static jsi::String toJs(jsi::Runtime& rt, const std::string& v) { return jsi::String::createFromUtf8(rt, v); }
};

template <>
struct Bridging<jsi::Value> {
  static jsi::Value fromJs(jsi::Runtime&, const jsi::Value& v) { return v; }
  static jsi::Value toJs(jsi::Runtime&, const jsi::Value& v) { return v; }
};

template <>
struct Bridging<jsi::Object> {
  static jsi::Object fromJs(jsi::Runtime&, const jsi::Object& v) { return v; }
  static jsi::Object fromJs(jsi::Runtime& rt, const jsi::Value& v) { return v.asObject(rt); }
  static jsi::Object toJs(jsi::Runtime&, const jsi::Object& v) { return v; }
};

template <>
struct Bridging<jsi::String> {
  static jsi::String fromJs(jsi::Runtime&, const jsi::String& v) { return v; }
  static jsi::String fromJs(jsi::Runtime& rt, const jsi::Value& v) { return v.asString(rt); }
  static jsi::String toJs(jsi::Runtime&, const jsi::String& v) { return v; }
};

template <>
struct Bridging<jsi::Array> {
  static jsi::Array toJs(jsi::Runtime&, const jsi::Array& v) { return v; }
};

template <typename T>
struct Bridging<std::optional<T>> {
  static std::optional<T> fromJs(jsi::Runtime& rt, const jsi::Value& v, const std::shared_ptr<CallInvoker>& inv) {
    if (v.isUndefined() || v.isNull()) {
      return std::nullopt;
    }
    return bridging_from<T>(rt, v, inv);
  }
  static std::optional<T> fromJs(jsi::Runtime& rt, const jsi::Value& v) { return fromJs(rt, v, nullptr); }
  template <typename U = T>
  static auto toJs(jsi::Runtime& rt, const std::optional<U>& v) -> std::optional<decltype(Bridging<U>::toJs(rt, *v))> {
    if (!v) {
      return std::nullopt;
    }
    return Bridging<U>::toJs(rt, *v);
  }

 private:
  template <typename U>
  static U bridging_from(jsi::Runtime& rt, const jsi::Value& v, const std::shared_ptr<CallInvoker>& inv) {
    if constexpr (std::is_same_v<U, double> || std::is_same_v<U, bool> || std::is_same_v<U, std::string>) {
      return Bridging<U>::fromJs(rt, v);
    } else {
      return Bridging<U>::fromJs(rt, v.asObject(rt), inv);
    }
  }
};

template <typename T>
struct Bridging<std::vector<T>> {
  // RN's react/bridging/Array.h: a JS array into a vector, element by element.
  static std::vector<T> fromJs(jsi::Runtime& rt, const jsi::Object& o, const std::shared_ptr<CallInvoker>& inv) {
    jsi::Array a = o.asArray(rt);
    std::vector<T> out;
    out.reserve(a.size(rt));
    for (size_t i = 0; i < a.size(rt); i++) {
      out.push_back(bridging::fromJs<T>(rt, a.getValueAtIndex(rt, i), inv));
    }
    return out;
  }
  static std::vector<T> fromJs(jsi::Runtime& rt, const jsi::Value& v, const std::shared_ptr<CallInvoker>& inv) {
    return fromJs(rt, v.asObject(rt), inv);
  }
  static jsi::Array toJs(jsi::Runtime& rt, const std::vector<T>& v, const std::shared_ptr<CallInvoker>& inv) {
    jsi::Array a(rt, v.size());
    for (size_t i = 0; i < v.size(); i++) {
      a.setValueAtIndex(rt, i, jsi::Value(rt, bridging::toJs(rt, v[i], inv)));
    }
    return a;
  }
};

template <typename T>
struct Bridging<AsyncPromise<T>> {
  static jsi::Value toJs(jsi::Runtime& rt, const AsyncPromise<T>& p) { return p.get(rt); }
};

namespace bridging {

template <typename R, typename C, typename... Args>
constexpr size_t getParameterCount(R (C::*)(Args...)) {
  return sizeof...(Args);
}
template <typename R, typename C, typename... Args>
constexpr size_t getParameterCount(R (C::*)(Args...) const) {
  return sizeof...(Args);
}

/**
 * The generated Delegate's call: the method's declared parameter types are
 * deduced from `fn`, each JS argument bridged into its slot, and the
 * result bridged to `JSReturn`. A signature the spec does not agree with
 * fails to compile here, as it does under codegen.
 */
template <typename JSReturn, typename Ret, typename C, typename... Args, typename... JSArgs>
JSReturn callFromJs(jsi::Runtime& rt, Ret (C::*fn)(jsi::Runtime&, Args...), const std::shared_ptr<CallInvoker>& inv, C* instance, JSArgs&&... args) {
  static_assert(sizeof...(Args) == sizeof...(JSArgs), "the spec's argument count and the method's differ");
  if constexpr (std::is_void_v<JSReturn>) {
    static_assert(std::is_void_v<Ret>, "the spec says void; the method returns a value");
    (instance->*fn)(rt, fromJs<Args>(rt, std::forward<JSArgs>(args), inv)...);
  } else {
    static_assert(!std::is_void_v<Ret>, "the spec expects a value; the method returns void");
    return JSReturn(toJs(rt, (instance->*fn)(rt, fromJs<Args>(rt, std::forward<JSArgs>(args), inv)...), inv));
  }
}

} // namespace bridging

} // namespace facebook::react
