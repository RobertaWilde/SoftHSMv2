MAINTAINERCLEANFILES = $(srcdir)/Makefile.in

AM_CPPFLAGS = -I$(srcdir)/..

check_PROGRAMS = key_rotation_tests
TESTS = key_rotation_tests

key_rotation_tests_SOURCES = KeyRotationTests.cpp
key_rotation_tests_LDADD = ../libsofthsm_keyrotation.la
key_rotation_tests_LDFLAGS = -pthread

EXTRA_DIST = CMakeLists.txt
