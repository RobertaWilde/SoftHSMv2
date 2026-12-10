/*
 * Minimal assertion framework for the KeyBackupIntegrity test suite
 * (no CppUnit dependency in this environment).
 */
#ifndef KBI_TEST_FRAMEWORK_H
#define KBI_TEST_FRAMEWORK_H

#include <iostream>
#include <string>

namespace kbi_test {
extern int g_checks;
extern int g_failures;
}  // namespace kbi_test

#define KBI_CHECK(cond)                                                            \
    do {                                                                           \
        ++kbi_test::g_checks;                                                      \
        if (!(cond)) {                                                             \
            ++kbi_test::g_failures;                                                \
            std::cerr << "  CHECK FAILED " << __FILE__ << ":" << __LINE__          \
                      << " " #cond << "\n";                                        \
        }                                                                          \
    } while (0)

#define KBI_CHECK_EQ(a, b)                                                         \
    do {                                                                           \
        auto kbi_v_a_ = (a);                                                       \
        auto kbi_v_b_ = (b);                                                       \
        ++kbi_test::g_checks;                                                      \
        if (!(kbi_v_a_ == kbi_v_b_)) {                                             \
            ++kbi_test::g_failures;                                                \
            std::cerr << "  CHECK_EQ FAILED " << __FILE__ << ":" << __LINE__        \
                      << " " #a " vs " #b << "\n";                                 \
        }                                                                          \
    } while (0)

#define KBI_CHECK_OK(r)                                                            \
    do {                                                                           \
        const ::kbi::Result& kbi_r_ = (r);                                         \
        ++kbi_test::g_checks;                                                      \
        if (!kbi_r_.ok()) {                                                        \
            ++kbi_test::g_failures;                                                \
            std::cerr << "  EXPECTED OK but got "                                  \
                      << ::kbi::statusToString(kbi_r_.status) << ": "              \
                      << kbi_r_.detail << " at " << __FILE__ << ":" << __LINE__    \
                      << "\n";                                                     \
        }                                                                          \
    } while (0)

#define KBI_CHECK_STATUS(r, expected)                                              \
    do {                                                                           \
        const ::kbi::Result& kbi_r_ = (r);                                         \
        ++kbi_test::g_checks;                                                      \
        if (kbi_r_.status != (expected)) {                                         \
            ++kbi_test::g_failures;                                                \
            std::cerr << "  EXPECTED STATUS "                                      \
                      << ::kbi::statusToString(expected) << " but got "            \
                      << ::kbi::statusToString(kbi_r_.status) << ": "              \
                      << kbi_r_.detail << " at " << __FILE__ << ":" << __LINE__    \
                      << "\n";                                                     \
        }                                                                          \
    } while (0)

// Defined in OpenSslKeyScenarios.cpp; returns false if a scenario failed.
bool runOpenSslKeyScenarios();

#endif  // KBI_TEST_FRAMEWORK_H
