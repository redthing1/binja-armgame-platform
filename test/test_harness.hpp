#pragma once

#include <exception>
#include <functional>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace armgame::test {

struct TestCase {
  std::string name;
  std::function<void()> fn;
};

inline std::vector<TestCase>& registry() {
  static std::vector<TestCase> cases;
  return cases;
}

inline int& failure_count() {
  static int count = 0;
  return count;
}

struct Registrar {
  Registrar(const char* name, std::function<void()> fn) {
    registry().push_back({name, std::move(fn)});
  }
};

struct RequireFailed : std::runtime_error {
  using std::runtime_error::runtime_error;
};

inline void record_failure(const char* file, int line, const char* expr, const std::string& detail = {}) {
  ++failure_count();
  std::cerr << "  FAIL " << file << ":" << line << ": " << expr;
  if (!detail.empty()) std::cerr << " (" << detail << ")";
  std::cerr << "\n";
}

inline int run_all(const std::string& filter = {}) {
  int ran = 0;
  int failed_cases = 0;
  for (const auto& tc : registry()) {
    if (!filter.empty() && tc.name.find(filter) == std::string::npos) continue;
    ++ran;
    const int before = failure_count();
    try {
      tc.fn();
    } catch (const RequireFailed&) {
      // Already recorded
    } catch (const std::exception& e) {
      record_failure("exception", 0, tc.name.c_str(), e.what());
    }
    if (failure_count() > before) {
      ++failed_cases;
      std::cerr << "[FAIL] " << tc.name << "\n";
    } else {
      std::cout << "[PASS] " << tc.name << "\n";
    }
  }
  std::cout << "\nSummary: " << (ran - failed_cases) << "/" << ran << " test cases passed";
  if (failure_count() > 0) std::cout << " (" << failure_count() << " assertion failures)";
  std::cout << "\n";
  return failure_count() == 0 ? 0 : 1;
}

} // namespace armgame::test

#define AG_CONCAT_IMPL(a, b) a##b
#define AG_CONCAT(a, b) AG_CONCAT_IMPL(a, b)

#define TEST_CASE(name_str)                                                                    \
  static void AG_CONCAT(ag_test_fn_, __LINE__)();                                              \
  static ::armgame::test::Registrar AG_CONCAT(ag_test_reg_, __LINE__)(                         \
      name_str, AG_CONCAT(ag_test_fn_, __LINE__));                                             \
  static void AG_CONCAT(ag_test_fn_, __LINE__)()

#define CHECK(expr)                                                                            \
  do {                                                                                         \
    if (!(expr)) ::armgame::test::record_failure(__FILE__, __LINE__, #expr);                   \
  } while (0)

#define CHECK_MSG(expr, msg)                                                                   \
  do {                                                                                         \
    if (!(expr)) {                                                                             \
      std::ostringstream _ag_oss;                                                              \
      _ag_oss << msg;                                                                          \
      ::armgame::test::record_failure(__FILE__, __LINE__, #expr, _ag_oss.str());               \
    }                                                                                          \
  } while (0)

#define REQUIRE(expr)                                                                          \
  do {                                                                                         \
    if (!(expr)) {                                                                             \
      ::armgame::test::record_failure(__FILE__, __LINE__, #expr);                              \
      throw ::armgame::test::RequireFailed(#expr);                                             \
    }                                                                                          \
  } while (0)
