# ABI Baseline Files

This directory contains ABI baseline dumps for Wireshark's public libraries,
used for automated ABI compatibility checking.

SPDX-License-Identifier: GPL-2.0-or-later

## Overview

Wireshark uses [libabigail](https://sourceware.org/libabigail/) to check ABI
compatibility between releases. This helps ensure that plugins and applications
built against older library versions continue to work with newer releases.

## Libraries Tracked

- **libwsutil** - Utility functions library
- **libwiretap** - Capture file I/O library
- **libwireshark** (epan) - Packet dissection engine

## ABI Compatibility Policy

| Release Type | ABI Must Be Compatible | Notes |
|--------------|------------------------|-------|
| Major (4.x -> 5.x) | No | Can break freely |
| Minor (4.6 -> 4.7) | Yes | Must maintain backward compatibility |
| Patch (4.7.0 -> 4.7.1) | Yes | Must maintain; can restore if previous patch broke |
| Security fix | Override | May break ABI with maintainer approval |

## Directory Structure

```
abi/
├── README.md           # This file
├── 4.6/               # Baseline for 4.6.x series
│   ├── libwsutil.abi
│   ├── libwiretap.abi
│   └── libwireshark.abi
├── 4.7/               # Baseline for 4.7.x series
│   ├── libwsutil.abi
│   ├── libwiretap.abi
│   └── libwireshark.abi
└── ...
```

## Creating Baselines

At each x.y.0 release, generate new baselines:

```bash
# Configure with ABI checking enabled
mkdir build && cd build
cmake -GNinja -DENABLE_ABI_CHECK=ON ..

# Build the libraries
ninja wsutil wiretap epan

# Generate ABI dumps
ninja abi-dump

# Copy to source tree
mkdir -p ../abi/X.Y/
cp abi/*.abi ../abi/X.Y/

# Commit the baseline
git add ../abi/X.Y/
git commit -m "Add ABI baseline for X.Y"
```

## Local ABI Checking

Developers can check ABI compatibility locally:

```bash
mkdir build && cd build
cmake -GNinja -DENABLE_ABI_CHECK=ON ..
ninja wsutil wiretap epan
ninja abi-check
```

## CI/CD Integration

The GitLab CI pipeline automatically runs ABI checks on merge requests:

1. Builds the libraries from the merge request
2. Compares against the baseline for the current major.minor version
3. Reports any ABI changes (additions, removals, modifications)
4. Fails the check if breaking changes are detected

The job is configured with `allow_failure: true`, enabling maintainers to
merge security fixes that intentionally break ABI.

## Requirements

- **libabigail** package installed (provides `abidiff`, `abidw`)
  - Ubuntu/Debian: `apt install abigail-tools`
  - Fedora: `dnf install libabigail`
  - macOS: `brew install libabigail`

- Libraries must be built with debug information:
  - `CMAKE_BUILD_TYPE=Debug` or `RelWithDebInfo` (default)

## Understanding ABI Reports

The `abidiff` tool reports several types of changes:

- **Removed functions/variables** - Breaking change, will cause link errors
- **Changed functions** - Breaking change if signature differs
- **Added functions/variables** - Compatible, new functionality

Example output:
```
Functions changes summary: 0 Removed, 2 Changed, 5 Added functions
Variables changes summary: 0 Removed, 0 Changed, 1 Added variable
```

## Suppressing False Positives

If `abidiff` reports changes that are known to be safe, you can create
suppression files. Contact the development team for guidance.

## References

- [Libabigail Documentation](https://sourceware.org/libabigail/manual/)
- [abidiff Manual](https://sourceware.org/libabigail/manual/abidiff.html)
- [abidw Manual](https://sourceware.org/libabigail/manual/abidw.html)
