/*
 * A stub of React Native's <jsi/jsi.h> for `test:cpp`:
 * enough of the JavaScript Interface for cpp/PartyNightProver.cpp to compile
 * against, and to RUN on the host without a JavaScript engine — a Value is
 * a variant, an Object a shared map, a String a std::string, the global an
 * Object whose `Error` is a Function that builds an object with `message`.
 *
 * What it covers: Runtime (concrete; `global()`), Value (undefined / null /
 * bool / number / String / Object, `asNumber` / `asBool` / `asString` /
 * `asObject`, the `is*` probes), Object (`setProperty` / `getProperty` /
 * `getPropertyAsFunction` / `asArray`), Array, Function
 * (`callAsConstructor`), String (`createFromUtf8`, `utf8`), PropNameID,
 * HostObject, JSError (`getMessage`, `value`). What only the real header
 * catches: its exact overload set and constness (the real `Object` is
 * move-only and `Value` is not copyable), `Runtime` being abstract, the
 * pointer / symbol / BigInt kinds, and every method this module does not
 * call.
 */
#pragma once

#include <cstddef>
#include <functional>
#include <map>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>
#include <variant>
#include <vector>

namespace facebook::jsi {

class Runtime;
class Value;
class Object;
class String;
class Array;
class Function;

class String {
 public:
  static String createFromUtf8(Runtime&, const std::string& s) { return String(s); }
  static String createFromAscii(Runtime&, const std::string& s) { return String(s); }
  std::string utf8(Runtime&) const { return s_; }
  const std::string& str() const { return s_; }
  String() = default;

 private:
  explicit String(std::string s) : s_(std::move(s)) {}
  std::string s_;
};

class PropNameID {
 public:
  static PropNameID forUtf8(Runtime&, const std::string& s) { return PropNameID(s); }
  static PropNameID forAscii(Runtime&, const std::string& s) { return PropNameID(s); }
  std::string utf8(Runtime&) const { return s_; }

 private:
  explicit PropNameID(std::string s) : s_(std::move(s)) {}
  std::string s_;
};

struct ObjectData;

class Object {
 public:
  explicit Object(Runtime&);
  Object(const Object&) = default;
  Object(Object&&) = default;
  Object& operator=(const Object&) = default;
  Object& operator=(Object&&) = default;
  virtual ~Object() = default;

  void setProperty(Runtime& rt, const char* name, const Value& v);
  void setProperty(Runtime& rt, const char* name, Value&& v);
  void setProperty(Runtime& rt, const char* name, double v);
  void setProperty(Runtime& rt, const char* name, bool v);
  void setProperty(Runtime& rt, const char* name, const String& v);
  void setProperty(Runtime& rt, const char* name, const Object& v);
  void setProperty(Runtime& rt, const std::string& name, const Value& v) { setProperty(rt, name.c_str(), v); }
  Value getProperty(Runtime& rt, const char* name) const;
  Value getProperty(Runtime& rt, const std::string& name) const;
  bool hasProperty(Runtime& rt, const char* name) const;
  Function getPropertyAsFunction(Runtime& rt, const char* name) const;
  bool isArray(Runtime&) const;
  bool isFunction(Runtime&) const;
  Array asArray(Runtime&) const;
  Function asFunction(Runtime&) const;
  std::shared_ptr<ObjectData> data() const { return data_; }

 protected:
  explicit Object(std::shared_ptr<ObjectData> d) : data_(std::move(d)) {}
  std::shared_ptr<ObjectData> data_;
};

class Value {
 public:
  Value() : v_(Undefined{}) {}
  Value(std::nullptr_t) : v_(Null{}) {}
  Value(double d) : v_(d) {}
  Value(int i) : v_(static_cast<double>(i)) {}
  Value(bool b) : v_(b) {}
  Value(Runtime&, const String& s) : v_(s) {}
  Value(Runtime&, const Object& o) : v_(o) {}
  Value(Runtime&, const Value& other) : v_(other.v_) {}
  Value(Runtime&, double d) : v_(d) {}
  Value(Runtime&, bool b) : v_(b) {}
  Value(String s) : v_(std::move(s)) {}
  Value(Object o) : v_(std::move(o)) {}
  Value(const Value&) = default;
  Value(Value&&) = default;
  Value& operator=(const Value&) = default;
  Value& operator=(Value&&) = default;

  static Value undefined() { return Value(); }
  static Value null() { return Value(nullptr); }

  bool isUndefined() const { return std::holds_alternative<Undefined>(v_); }
  bool isNull() const { return std::holds_alternative<Null>(v_); }
  bool isBool() const { return std::holds_alternative<bool>(v_); }
  bool isNumber() const { return std::holds_alternative<double>(v_); }
  bool isString() const { return std::holds_alternative<String>(v_); }
  bool isObject() const { return std::holds_alternative<Object>(v_); }

  double asNumber() const {
    if (!isNumber()) throw std::logic_error("jsi stub: not a number");
    return std::get<double>(v_);
  }
  double getNumber() const { return asNumber(); }
  bool asBool() const {
    if (!isBool()) throw std::logic_error("jsi stub: not a bool");
    return std::get<bool>(v_);
  }
  bool getBool() const { return asBool(); }
  String asString(Runtime&) const {
    if (!isString()) throw std::logic_error("jsi stub: not a string");
    return std::get<String>(v_);
  }
  String getString(Runtime& rt) const { return asString(rt); }
  Object asObject(Runtime&) const {
    if (!isObject()) throw std::logic_error("jsi stub: not an object");
    return std::get<Object>(v_);
  }
  Object getObject(Runtime& rt) const { return asObject(rt); }
  std::string toString(Runtime& rt) const;

 private:
  struct Undefined {};
  struct Null {};
  std::variant<Undefined, Null, bool, double, String, Object> v_;
};

struct ObjectData {
  std::map<std::string, Value> props;
  std::vector<Value> items;
  bool isArray = false;
  std::function<Value(Runtime&, const std::vector<Value>&)> callable;
};

class Array : public Object {
 public:
  Array(Runtime& rt, size_t length) : Object(rt) {
    data_->isArray = true;
    data_->items.resize(length);
  }
  size_t size(Runtime&) const { return data_->items.size(); }
  size_t length(Runtime& rt) const { return size(rt); }
  Value getValueAtIndex(Runtime&, size_t i) const { return data_->items.at(i); }
  void setValueAtIndex(Runtime&, size_t i, const Value& v) { data_->items.at(i) = v; }
  void setValueAtIndex(Runtime&, size_t i, double v) { data_->items.at(i) = Value(v); }

 private:
  friend class Object;
  explicit Array(std::shared_ptr<ObjectData> d) : Object(std::move(d)) {}
};

class Function : public Object {
 public:
  template <typename... Args>
  Value callAsConstructor(Runtime& rt, Args&&... args) const {
    std::vector<Value> v;
    (v.emplace_back(toValue(rt, std::forward<Args>(args))), ...);
    return data_->callable(rt, v);
  }
  template <typename... Args>
  Value call(Runtime& rt, Args&&... args) const {
    return callAsConstructor(rt, std::forward<Args>(args)...);
  }

 private:
  friend class Object;
  friend class Runtime;
  explicit Function(std::shared_ptr<ObjectData> d) : Object(std::move(d)) {}
  static Value toValue(Runtime&, const Value& v) { return v; }
  static Value toValue(Runtime& rt, const String& s) { return Value(rt, s); }
  static Value toValue(Runtime& rt, const Object& o) { return Value(rt, o); }
  static Value toValue(Runtime&, double d) { return Value(d); }
  static Value toValue(Runtime&, const char* s);
};

class Runtime {
 public:
  Runtime();
  virtual ~Runtime() = default;
  Object global() { return *global_; }

 private:
  std::shared_ptr<Object> global_;
};

class JSError : public std::exception {
 public:
  JSError(Runtime& rt, const std::string& message) : message_(message), value_(String::createFromUtf8(rt, message)) {}
  JSError(Runtime& rt, const char* message) : JSError(rt, std::string(message)) {}
  JSError(Runtime& rt, Value value) : value_(std::move(value)) {
    if (value_.isObject()) {
      Value m = value_.asObject(rt).getProperty(rt, "message");
      message_ = m.isString() ? m.asString(rt).utf8(rt) : "";
    } else if (value_.isString()) {
      message_ = value_.asString(rt).utf8(rt);
    }
  }
  const std::string& getMessage() const { return message_; }
  const Value& value() const { return value_; }
  const char* what() const noexcept override { return message_.c_str(); }

 private:
  std::string message_;
  Value value_;
};

class HostObject {
 public:
  virtual ~HostObject() = default;
  virtual Value get(Runtime&, const PropNameID&) { return Value::undefined(); }
  virtual void set(Runtime&, const PropNameID&, const Value&) {}
  virtual std::vector<PropNameID> getPropertyNames(Runtime&) { return {}; }
};

// ---- inline definitions ----

inline Object::Object(Runtime&) : data_(std::make_shared<ObjectData>()) {}
inline void Object::setProperty(Runtime&, const char* name, const Value& v) { data_->props[name] = v; }
inline void Object::setProperty(Runtime&, const char* name, Value&& v) { data_->props[name] = std::move(v); }
inline void Object::setProperty(Runtime&, const char* name, double v) { data_->props[name] = Value(v); }
inline void Object::setProperty(Runtime&, const char* name, bool v) { data_->props[name] = Value(v); }
inline void Object::setProperty(Runtime& rt, const char* name, const String& v) { data_->props[name] = Value(rt, v); }
inline void Object::setProperty(Runtime& rt, const char* name, const Object& v) { data_->props[name] = Value(rt, v); }
inline Value Object::getProperty(Runtime&, const char* name) const {
  auto it = data_->props.find(name);
  return it == data_->props.end() ? Value::undefined() : it->second;
}
inline Value Object::getProperty(Runtime& rt, const std::string& name) const { return getProperty(rt, name.c_str()); }
inline bool Object::hasProperty(Runtime&, const char* name) const { return data_->props.count(name) != 0; }
inline Function Object::getPropertyAsFunction(Runtime& rt, const char* name) const {
  Value v = getProperty(rt, name);
  if (!v.isObject() || !v.asObject(rt).data()->callable) throw std::logic_error(std::string("jsi stub: ") + name + " is not a function");
  return Function(v.asObject(rt).data());
}
inline bool Object::isArray(Runtime&) const { return data_->isArray; }
inline bool Object::isFunction(Runtime&) const { return static_cast<bool>(data_->callable); }
inline Array Object::asArray(Runtime&) const { return Array(data_); }
inline Function Object::asFunction(Runtime&) const { return Function(data_); }
inline std::string Value::toString(Runtime& rt) const {
  if (isString()) return asString(rt).utf8(rt);
  if (isNumber()) return std::to_string(asNumber());
  if (isBool()) return asBool() ? "true" : "false";
  if (isNull()) return "null";
  if (isObject()) return "[object Object]";
  return "undefined";
}
inline Value Function::toValue(Runtime& rt, const char* s) { return Value(rt, String::createFromUtf8(rt, s)); }
inline Runtime::Runtime() {
  global_ = std::make_shared<Object>(*this);
  // `new Error(message)`: an object with `message`, as the module's coded
  // errors build one.
  Object error(*this);
  error.data()->callable = [](Runtime& rt, const std::vector<Value>& args) {
    Object e(rt);
    e.setProperty(rt, "message", args.empty() ? Value(rt, String::createFromUtf8(rt, "")) : args[0]);
    return Value(rt, e);
  };
  global_->setProperty(*this, "Error", error);
}

} // namespace facebook::jsi
