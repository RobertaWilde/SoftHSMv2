/*
 * Copyright (c) 2026
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
 * NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

#include "KeyRotation.h"

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <fstream>
#include <iostream>
#include <map>
#include <sstream>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#include <vector>

using namespace softhsm::keyrotation;

namespace {

struct CommandLine
{
	std::string command;
	std::map<std::string, std::string> values;
	std::map<std::string, bool> switches;
};

void usage(const char* program)
{
	std::cout
		<< "Usage:\n"
		<< "  " << program << " init   --root DIR [--source DIR] [--max-ms N] [--no-fsync]\n"
		<< "  " << program << " rotate --root DIR --source DIR [--expected GEN] [--max-ms N]\n"
		<< "  " << program << " read   --root DIR --output DIR\n"
		<< "  " << program << " verify --root DIR\n"
		<< "  " << program << " current --root DIR\n"
		<< "  " << program << " rollback --root DIR [--to GEN]\n"
		<< "  " << program << " list   --root DIR\n";
}

bool parseCommandLine(int argc, char** argv, CommandLine& commandLine,
                      std::string& error)
{
	if (argc < 2)
	{
		error = "missing command";
		return false;
	}

	commandLine.command = argv[1];
	for (int i = 2; i < argc; ++i)
	{
		const std::string argument = argv[i];
		if (argument.compare(0, 2, "--") != 0)
		{
			error = "unexpected argument: " + argument;
			return false;
		}

		const std::string::size_type equal = argument.find('=');
		if (equal != std::string::npos)
		{
			commandLine.values[argument.substr(2, equal - 2)] =
				argument.substr(equal + 1);
			continue;
		}

		const std::string name = argument.substr(2);
		if (name == "no-fsync")
		{
			commandLine.switches[name] = true;
			continue;
		}
		if (i + 1 >= argc)
		{
			error = "missing value for " + argument;
			return false;
		}
		commandLine.values[name] = argv[++i];
	}
	return true;
}

bool isSafeFileName(const std::string& name)
{
	if (name.empty() || name[0] == '.') return false;
	for (std::size_t i = 0; i < name.size(); ++i)
	{
		const char c = name[i];
		if (!((c >= 'a' && c <= 'z') ||
		      (c >= 'A' && c <= 'Z') ||
		      (c >= '0' && c <= '9') ||
		      c == '.' || c == '-' || c == '_'))
		{
			return false;
		}
	}
	return true;
}

std::string joinPath(const std::string& left, const std::string& right)
{
	if (left.empty()) return right;
	if (left[left.size() - 1] == '/') return left + right;
	return left + "/" + right;
}

bool ensureDirectory(const std::string& path, std::string& error)
{
	if (path.empty())
	{
		error = "empty directory path";
		return false;
	}

	struct stat st;
	if (lstat(path.c_str(), &st) == 0)
	{
		if (S_ISDIR(st.st_mode)) return true;
		error = path + " exists and is not a directory";
		return false;
	}

	const std::string::size_type slash = path.find_last_of('/');
	if (slash != std::string::npos && slash > 0 &&
	    !ensureDirectory(path.substr(0, slash), error))
	{
		return false;
	}

	if (mkdir(path.c_str(), 0700) == 0) return true;
	if (errno == EEXIST && lstat(path.c_str(), &st) == 0 &&
	    S_ISDIR(st.st_mode))
	{
		return true;
	}
	error = std::string("mkdir ") + path + ": " + std::strerror(errno);
	return false;
}

bool readFile(const std::string& path,
              std::vector<unsigned char>& data,
              std::string& error)
{
	std::ifstream stream(path.c_str(), std::ios::binary);
	if (!stream)
	{
		error = "cannot open " + path;
		return false;
	}

	stream.seekg(0, std::ios::end);
	const std::streamoff size = stream.tellg();
	if (size < 0)
	{
		error = "cannot determine size of " + path;
		return false;
	}

	stream.seekg(0, std::ios::beg);
	data.resize(static_cast<std::size_t>(size));
	if (!data.empty())
	{
		stream.read(reinterpret_cast<char*>(&data[0]), size);
		if (!stream)
		{
			error = "failed to read " + path;
			return false;
		}
	}
	return true;
}

bool writeFile(const std::string& path,
               const std::vector<unsigned char>& data,
               std::string& error)
{
	const int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL
#ifdef O_CLOEXEC
	                    | O_CLOEXEC
#endif
	                    , 0600);
	if (fd < 0)
	{
		error = std::string("open ") + path + ": " + std::strerror(errno);
		return false;
	}

	std::size_t offset = 0;
	while (offset < data.size())
	{
		const ssize_t written = write(fd, &data[offset], data.size() - offset);
		if (written < 0)
		{
			if (errno == EINTR) continue;
			error = std::string("write ") + path + ": " +
			        std::strerror(errno);
			close(fd);
			return false;
		}
		offset += static_cast<std::size_t>(written);
	}

	if (fsync(fd) != 0)
	{
		error = std::string("fsync ") + path + ": " + std::strerror(errno);
		close(fd);
		return false;
	}
	close(fd);
	return true;
}

bool loadSource(const std::string& source,
                std::vector<KeyRecord>& keys,
                std::string& error)
{
	DIR* directory = opendir(source.c_str());
	if (directory == NULL)
	{
		error = "cannot open source directory " + source;
		return false;
	}

	std::vector<std::string> names;
	struct dirent* entry = NULL;
	while ((entry = readdir(directory)) != NULL)
	{
		if (!isSafeFileName(entry->d_name)) continue;
		const std::string name = entry->d_name;
		if (name == "generation" ||
		    (name.size() >= 5 &&
		     name.compare(name.size() - 5, 5, ".lock") == 0))
		{
			continue;
		}
		const std::string path = joinPath(source, entry->d_name);
		struct stat st;
		if (lstat(path.c_str(), &st) == 0 && S_ISREG(st.st_mode))
		{
			names.push_back(entry->d_name);
		}
	}
	closedir(directory);

	std::sort(names.begin(), names.end());
	keys.clear();
	for (std::size_t i = 0; i < names.size(); ++i)
	{
		KeyRecord key;
		key.id = names[i];
		key.keyType = "file";
		key.label = names[i];
		key.version = 1;
		if (!readFile(joinPath(source, names[i]), key.payload, error))
		{
			return false;
		}
		keys.push_back(key);
	}
	return true;
}

int printResult(const Result& result, bool quietSuccess = false)
{
	if (result.ok())
	{
		if (!quietSuccess)
		{
			std::cout << "OK generation=" << result.generation
			          << " previous=" << result.previousGeneration
			          << " latency_us=" << result.latencyMicros << "\n";
		}
		return 0;
	}

	std::cerr << statusName(result.status) << ": " << result.detail
	          << " (latency_us=" << result.latencyMicros << ")\n";
	return 1;
}

bool optionString(const CommandLine& commandLine,
                  const std::string& name,
                  std::string& value,
                  bool required,
                  std::string& error)
{
	std::map<std::string, std::string>::const_iterator it =
		commandLine.values.find(name);
	if (it == commandLine.values.end())
	{
		if (required)
		{
			error = "missing --" + name;
			return false;
		}
		return true;
	}
	value = it->second;
	return true;
}

bool makeOptions(const CommandLine& commandLine,
                 Options& options,
                 std::string& error)
{
	if (!optionString(commandLine, "root", options.stateRoot, true, error))
	{
		return false;
	}

	std::string maxMs;
	if (!optionString(commandLine, "max-ms", maxMs, false, error))
	{
		return false;
	}
	if (!maxMs.empty())
	{
		char* end = NULL;
		const long value = std::strtol(maxMs.c_str(), &end, 10);
		if (*end != '\0' || value <= 0 || value > 60000)
		{
			error = "invalid --max-ms";
			return false;
		}
		options.maxRotationLatency = std::chrono::milliseconds(value);
		options.lockTimeout = std::chrono::milliseconds(value);
	}

	options.durable = commandLine.switches.find("no-fsync") ==
		commandLine.switches.end();
	return true;
}

int run(const CommandLine& commandLine)
{
	Options options;
	std::string error;
	if (!makeOptions(commandLine, options, error))
	{
		std::cerr << error << "\n";
		return 2;
	}

	Manager manager(options);
	if (commandLine.command == "init")
	{
		std::string source;
		if (!optionString(commandLine, "source", source, false, error))
		{
			std::cerr << error << "\n";
			return 2;
		}

		Result result;
		if (source.empty())
		{
			result = manager.initialize();
		}
		else
		{
			std::vector<KeyRecord> keys;
			if (!loadSource(source, keys, error))
			{
				std::cerr << error << "\n";
				return 1;
			}
			result = manager.initialize(keys);
		}
		return printResult(result);
	}

	if (commandLine.command == "rotate")
	{
		std::string source;
		std::string expected;
		if (!optionString(commandLine, "source", source, true, error) ||
		    !optionString(commandLine, "expected", expected, false, error))
		{
			std::cerr << error << "\n";
			return 2;
		}

		std::vector<KeyRecord> keys;
		if (!loadSource(source, keys, error))
		{
			std::cerr << error << "\n";
			return 1;
		}
		return printResult(manager.rotate(keys, expected));
	}

	if (commandLine.command == "read")
	{
		std::string output;
		if (!optionString(commandLine, "output", output, true, error))
		{
			std::cerr << error << "\n";
			return 2;
		}

		ReadResult read = manager.read();
		if (!read.ok())
		{
			return printResult(read);
		}

		const std::string staging = output + ".tmp." + std::to_string(getpid());
		if (!ensureDirectory(staging, error))
		{
			std::cerr << error << "\n";
			return 1;
		}

		for (std::size_t i = 0; i < read.keys.size(); ++i)
		{
			if (!isSafeFileName(read.keys[i].id))
			{
				std::cerr << "key id is not a safe file name: "
				          << read.keys[i].id << "\n";
				return 1;
			}
			if (!writeFile(joinPath(staging, read.keys[i].id),
			               read.keys[i].payload, error))
			{
				std::cerr << error << "\n";
				return 1;
			}
		}

		if (rename(staging.c_str(), output.c_str()) != 0)
		{
			std::cerr << "rename " << staging << " -> " << output << ": "
			          << std::strerror(errno) << "\n";
			return 1;
		}

		read.generation = read.snapshot.generation;
		read.previousGeneration = read.snapshot.parentGeneration;
		return printResult(read);
	}

	if (commandLine.command == "verify")
	{
		return printResult(manager.verify());
	}

	if (commandLine.command == "current")
	{
		std::string generation;
		Result result = manager.current(generation);
		if (result.ok() && result.generation.empty())
		{
			result.generation = generation;
		}
		return printResult(result);
	}

	if (commandLine.command == "rollback")
	{
		std::string target;
		if (!optionString(commandLine, "to", target, false, error))
		{
			std::cerr << error << "\n";
			return 2;
		}
		return printResult(manager.rollback(target));
	}

	if (commandLine.command == "list")
	{
		std::vector<std::string> generations;
		Result result = manager.listGenerations(generations);
		if (!result.ok()) return printResult(result);
		for (std::size_t i = 0; i < generations.size(); ++i)
		{
			std::cout << generations[i] << "\n";
		}
		return 0;
	}

	std::cerr << "unknown command: " << commandLine.command << "\n";
	return 2;
}

} // namespace

int main(int argc, char** argv)
{
	CommandLine commandLine;
	std::string error;
	if (!parseCommandLine(argc, argv, commandLine, error))
	{
		std::cerr << error << "\n";
		usage(argv[0]);
		return 2;
	}

	return run(commandLine);
}
