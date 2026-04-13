#!/usr/bin/env python3
#
# Looks for registration routines in the source files
# and assembles C code to call all the routines.
#
# SPDX-License-Identifier: GPL-2.0-or-later
#

import sys
import re
import os
import tempfile

preamble = """\
/*
 * Do not modify this file. Changes will be overwritten.
 *
 * Generated automatically using \"make-regs.py\".
 */

"""

def gen_prototypes(funcs):
    output = ""
    for f in funcs:
        output += "void {}(void);\n".format(f)
    return output

def gen_array(funcs, name):
    output = "{}[] = {{\n".format(name)
    for f in funcs:
        output += "    {{ \"{0}\", {0} }},\n".format(f)
    output += "    { NULL, NULL }\n};\n"
    return output

def scan_files(infiles, regs):
    for path in infiles:
        if not os.path.isfile(path):
            # skip directories or missing files with a warning
            print(f"Warning: skipping non-file '{path}'", file=sys.stderr)
            continue
        try:
            # accept BOM and replace invalid sequences rather than failing
            with open(path, 'r', encoding='utf-8-sig', errors='replace') as f:
                source = f.read()
        except (OSError, UnicodeError) as e:
            print(f"Warning: could not read '{path}': {e}", file=sys.stderr)
            continue

        for array, regex in regs:
            matches = re.findall(regex, source)
            array.extend(matches)

def make_dissectors(outfile, infiles):
    protos = []
    protos_regex = r"void\s+(proto_register_[\w]+)\s*\(\s*void\s*\)\s*{"
    handoffs = []
    handoffs_regex = r"void\s+(proto_reg_handoff_[\w]+)\s*\(\s*void\s*\)\s*{"

    scan_files(infiles, [(protos, protos_regex), (handoffs, handoffs_regex)])

    # remove duplicates while preserving order, then sort
    protos = list(dict.fromkeys(protos))
    handoffs = list(dict.fromkeys(handoffs))

    if len(protos) < 1:
        sys.exit("No protocol registrations found.")

    protos.sort()
    handoffs.sort()

    output = preamble
    output += """\
#include "dissectors.h"

const unsigned long dissector_reg_proto_count = {0};
const unsigned long dissector_reg_handoff_count = {1};

""".format(len(protos), len(handoffs))

    output += gen_prototypes(protos)
    output += "\n"
    output += gen_array(protos, "dissector_reg_t const dissector_reg_proto")
    output += "\n"
    output += gen_prototypes(handoffs)
    output += "\n"
    output += gen_array(handoffs, "dissector_reg_t const dissector_reg_handoff")

    # write atomically to avoid partial files
    outdir = os.path.dirname(outfile) or '.'
    try:
        with tempfile.NamedTemporaryFile('w', encoding='utf-8', delete=False, dir=outdir) as tf:
            tf.write(output)
            tmpname = tf.name
        os.replace(tmpname, outfile)
    except OSError as e:
        sys.exit(f"Failed to write '{outfile}': {e}")

    print("Found {0} registrations and {1} handoffs.".format(len(protos), len(handoffs)))

def make_event_dissectors(outfile, infiles):
    protos = []
    protos_regex = r"void\s+(event_register_[\w]+)\s*\(\s*void\s*\)\s*{"
    handoffs = []
    handoffs_regex = r"void\s+(event_reg_handoff_[\w]+)\s*\(\s*void\s*\)\s*{"

    scan_files(infiles, [(protos, protos_regex), (handoffs, handoffs_regex)])

    # remove duplicates while preserving order, then sort
    protos = list(dict.fromkeys(protos))
    handoffs = list(dict.fromkeys(handoffs))

    if len(protos) < 1:
        sys.exit("No event registrations found.")

    protos.sort()
    handoffs.sort()

    output = preamble
    output += """\
#include "event-dissectors.h"

const unsigned long event_dissector_reg_proto_count = {0};
const unsigned long event_dissector_reg_handoff_count = {1};

""".format(len(protos), len(handoffs))

    output += gen_prototypes(protos)
    output += "\n"
    output += gen_array(protos, "dissector_reg_t const event_dissector_reg_proto")
    output += "\n"
    output += gen_prototypes(handoffs)
    output += "\n"
    output += gen_array(handoffs, "dissector_reg_t const event_dissector_reg_handoff")

    outdir = os.path.dirname(outfile) or '.'
    try:
        with tempfile.NamedTemporaryFile('w', encoding='utf-8', delete=False, dir=outdir) as tf:
            tf.write(output)
            tmpname = tf.name
        os.replace(tmpname, outfile)
    except OSError as e:
        sys.exit(f"Failed to write '{outfile}': {e}")

    print("Found {0} registrations and {1} handoffs.".format(len(protos), len(handoffs)))

def make_wtap_modules(outfile, infiles):
    wtap_modules = []
    wtap_modules_regex = r"void\s+(register_[\w]+)\s*\(\s*void\s*\)\s*{"

    scan_files(infiles, [(wtap_modules, wtap_modules_regex)])

    # remove duplicates while preserving order, then sort
    wtap_modules = list(dict.fromkeys(wtap_modules))

    if len(wtap_modules) < 1:
        sys.exit("No wiretap registrations found.")

    wtap_modules.sort()

    output = preamble
    output += """\
#include <glib.h>
#include "wtap_modules.h"

const unsigned wtap_module_count = {0};

""".format(len(wtap_modules))

    output += gen_prototypes(wtap_modules)
    output += "\n"
    output += gen_array(wtap_modules, "wtap_module_reg_t const wtap_module_reg")

    outdir = os.path.dirname(outfile) or '.'
    try:
        with tempfile.NamedTemporaryFile('w', encoding='utf-8', delete=False, dir=outdir) as tf:
            tf.write(output)
            tmpname = tf.name
        os.replace(tmpname, outfile)
    except OSError as e:
        sys.exit(f"Failed to write '{outfile}': {e}")

    print("Found {0} registrations.".format(len(wtap_modules)))

def make_taps(outfile, infiles):
    taps = []
    taps_regex = r"void\s+(register_tap_listener_[\w]+)\s*\(\s*void\s*\)\s*{"

    scan_files(infiles, [(taps, taps_regex)])

    # remove duplicates while preserving order, then sort
    taps = list(dict.fromkeys(taps))

    if len(taps) < 1:
        sys.exit("No tap registrations found.")

    taps.sort()

    output = preamble
    output += """\
#include "ui/taps.h"

const unsigned long tap_reg_listener_count = {0};

""".format(len(taps))

    output += gen_prototypes(taps)
    output += "\n"
    output += gen_array(taps, "tap_reg_t const tap_reg_listener")

    outdir = os.path.dirname(outfile) or '.'
    try:
        with tempfile.NamedTemporaryFile('w', encoding='utf-8', delete=False, dir=outdir) as tf:
            tf.write(output)
            tmpname = tf.name
        os.replace(tmpname, outfile)
    except OSError as e:
        sys.exit(f"Failed to write '{outfile}': {e}")

    print("Found {0} registrations.".format(len(taps)))


def print_usage():
    sys.exit("Usage: {0} <dissectors|event_dissectors|wtap_modules|taps> <outfile> <infiles...|@filelist>\n".format(sys.argv[0]))

if __name__ == "__main__":
    if len(sys.argv) < 4:
        print_usage()

    mode = sys.argv[1]
    outfile = sys.argv[2]
    if sys.argv[3].startswith("@"):
        listpath = sys.argv[3][1:]
        try:
            with open(listpath, 'r', encoding='utf-8-sig', errors='replace') as f:
                # ignore blank lines and comments
                infiles = [line.strip() for line in f.readlines() if line.strip() and not line.strip().startswith('#')]
        except OSError as e:
            sys.exit(f"Failed to read file list '{listpath}': {e}")
    else:
        infiles = sys.argv[3:]

    if mode == "dissectors":
        make_dissectors(outfile, infiles)
    elif mode == "event_dissectors":
        make_event_dissectors(outfile, infiles)
    elif mode == "wtap_modules":
        make_wtap_modules(outfile, infiles)
    elif mode == "taps":
        make_taps(outfile, infiles)
    else:
        print_usage()
