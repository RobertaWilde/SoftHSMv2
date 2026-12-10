# KeyBackupIntegrity - backup/restore integrity verification component.
#
# The core library is C++11 and has no crypto dependency (SHA-256/HMAC are
# implemented in BackupCrypto.h).  The OpenSSL key-pair scenario is compiled
# without KBI_WITH_OPENSSL here and self-skips; the CMake build enables it
# when OpenSSL is found.

AM_CPPFLAGS = -I$(srcdir)
AM_CXXFLAGS = -std=c++11 -Wall -Wextra

noinst_LTLIBRARIES = libsofthsm_backup_integrity.la

libsofthsm_backup_integrity_la_SOURCES = \
	KeyBackupIntegrity.h \
	BackupCrypto.h \
	KeyBackupIntegrity.cpp \
	DirectoryRestoreSink.cpp

libsofthsm_backup_integrity_la_LDFLAGS = -pthread

check_PROGRAMS = backup_integrity_tests

backup_integrity_tests_SOURCES = \
	test/TestFramework.h \
	test/BackupIntegrityTests.cpp \
	test/OpenSslKeyScenarios.cpp

backup_integrity_tests_LDADD = \
	libsofthsm_backup_integrity.la \
	-lpthread

TESTS = backup_integrity_tests

noinst_PROGRAMS = kbi_tool

kbi_tool_SOURCES = kbi_tool.cpp
kbi_tool_LDADD = libsofthsm_backup_integrity.la -lpthread

EXTRA_DIST = \
	CMakeLists.txt \
	README.md \
	VERIFICATION.md \
	build_and_test.sh \
	examples/softhsm_token_example.cpp
