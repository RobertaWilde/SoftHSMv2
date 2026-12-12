MAINTAINERCLEANFILES = $(srcdir)/Makefile.in

AM_CPPFLAGS = -I$(srcdir)

lib_LTLIBRARIES = libsofthsm_keyrotation.la
libsofthsm_keyrotation_la_CPPFLAGS = $(AM_CPPFLAGS) -DSOFTHSM_KEYROTATION_BUILD
libsofthsm_keyrotation_la_SOURCES = KeyRotation.cpp \
                                    Sha256.cpp
libsofthsm_keyrotation_la_LDFLAGS = -avoid-version -no-undefined

bin_PROGRAMS = key_rotation_tool
key_rotation_tool_SOURCES = key_rotation_tool.cpp
key_rotation_tool_LDADD = libsofthsm_keyrotation.la
key_rotation_tool_LDFLAGS = -pthread

softhsm_includedir = $(includedir)/softhsm
softhsm_include_HEADERS = KeyRotation.h

noinst_HEADERS = Sha256.h

SUBDIRS = test

EXTRA_DIST = CMakeLists.txt \
             README.md \
             VERIFICATION.md
