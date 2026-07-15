#!/usr/bin/env python3
#
# Copyright 2021, João Valverde <j@v6e.pt>
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
#
#
# Uses pyclibrary to parse C headers for enums and integer macro
# definitions. Exports that data to a C file for the introspection API.
#
# Requires: https://github.com/MatthieuDartiailh/pyclibrary
#

import os
import sys
from dataclasses import dataclass
import re
from pyclibrary import CParser

@dataclass
class LuaEnum():
    name: str
    value: int
    comment: str = ''

    def __lt__(a, b):
        return a.name < b.name

    def with_stripped_name(self, strip_length: int):
        return LuaEnum(self.name[strip_length:], self.value, self.comment)

def parse_files(infiles, outfile) -> 'list[LuaEnum]':

    print("Input: {}".format(infiles))
    print("Output: '{}'".format(outfile))
    pre_line_count = 0
    with open(outfile, 'r') as out_f:
        pre_line_count = len(out_f.read().splitlines())

    parser = CParser(infiles)

    source = """\
/*
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Generated automatically from %s. It can be re-created by running
 * "tools/make-enums.py" from the top source directory.
 *
 * It is fine to edit this file by hand. Particularly if a symbol
 * disappears from the API it can just be removed here. There is no
 * requirement to re-run the generator script.
 *
 */
""" % (os.path.basename(sys.argv[0]))

    file_contents = {}
    for f in infiles:
        source += '#include <{}>\n'.format(f)
        file_contents[os.path.basename(f)] = open(f).read()

    lua_enums: 'list[LuaEnum]' = []
    for filename, parsed_file in parser.file_defs.items():
        for symbol, value in parsed_file['values'].items():
            if isinstance(value, int):
                comment_match = re.search(r'\n\s*(?:#define\s*)?' + symbol + r',?(?:\s*[0-9a-fA-Fx]*)[ \t]*/\*+!?<?\s*([^*\n]+?)\s*\*/', file_contents[filename])
                comment = '' if comment_match is None else comment_match.group(1)
                lua_enums.append(LuaEnum(symbol, value, comment))

    source += """
#define ENUM(arg) { #arg, arg }

static ws_enum_t const all_enums[] = {
"""

    for lua_enum in sorted(lua_enums):
        source += '    ENUM({}),\n'.format(lua_enum.name)

    source += """\
    { NULL, 0 },
};
"""

    post_line_count = len(source.splitlines())
    if post_line_count < pre_line_count:
        sys.stderr.write(f"Can't shrink {outfile} from {pre_line_count} lines to {post_line_count} lines.\n")
        sys.exit(1)

    try:
        fh = open(outfile, 'w')
    except OSError:
        sys.exit('Unable to write ' + outfile + '.\n')

    fh.write(source)
    fh.close()

    return lua_enums

def make_enum_table(enum_name: str, lua_enums: 'list[LuaEnum]') -> str:
    result = f'---@enum {enum_name}\n'
    result += enum_name + ' = {\n'
    for lua_enum in lua_enums:
        result += '    '
        if '0' < lua_enum.name[0] < '9':
            result += '_'
        result += f'{lua_enum.name} = {lua_enum.value},'
        if lua_enum.comment != '':
            result += f' --- {lua_enum.comment}'
        result += '\n'
    result += '}\n'

    return result

def get_filtered_and_stripped_enums(enums: 'list[LuaEnum]', prefix: 'str') -> 'list[LuaEnum]':
    return sorted([
        lua_enum.with_stripped_name(len(prefix))
        for lua_enum in enums if lua_enum.name.startswith(prefix)
    ])

epan_files = [
    "epan/address.h",
    "epan/iana-info.h",
    "epan/ftypes/ftypes.h",
    "epan/proto.h",         # PyClibrary 0.3.0 needs this after ftypes.h
    "epan/stat_groups.h",
]
lua_dir = '/workspaces/wireshark-lua-addons/library/'
epan_lua_enums = parse_files(epan_files, "epan/introspection-enums.c")

# Taken from epan/wslua/init_wslua.c:wslua_add_introspection
with open(lua_dir + 'epan-constants.lua', 'w') as epan_constants_file:
    epan_constants_file.write('---@meta\n\n')

    base_table_members = sorted([
        lua_enum.with_stripped_name(len(prefix))
        for prefix in ['BASE_', 'SEP_', 'ABSOLUTE_TIME_']
        for lua_enum in epan_lua_enums if lua_enum.name.startswith(prefix)
    ])
    epan_constants_file.write(make_enum_table('base', base_table_members))

    frametype_table_members = get_filtered_and_stripped_enums(epan_lua_enums, 'FT_FRAMENUM_')
    epan_constants_file.write(make_enum_table('frametype', frametype_table_members))

    ftype_table_members = get_filtered_and_stripped_enums(filter(lambda enum: not enum.name.startswith('FT_FRAMENUM_'), epan_lua_enums), 'FT_')
    epan_constants_file.write(make_enum_table('ftypes', ftype_table_members))

    epan_constants_file.write('expert = {}\n')
    pi_severity_table_members = get_filtered_and_stripped_enums(filter(lambda enum: enum.value & 0x00F00000 != 0, epan_lua_enums), 'PI_')
    epan_constants_file.write(make_enum_table('expert.severity', pi_severity_table_members))
    pi_group_table_members = get_filtered_and_stripped_enums(filter(lambda enum: enum.value & 0x00F00000 == 0, epan_lua_enums), 'PI_')
    epan_constants_file.write(make_enum_table('expert.group', pi_group_table_members))

    epan_constants_file.write('\n')
    global_symbols = [
        lua_enum
        for prefix in ['ENC_', 'PI_']
        for lua_enum in epan_lua_enums if lua_enum.name.startswith(prefix)
    ] + [
        LuaEnum(lua_enum.name[len('REGISTER_'):].replace('_GROUP', ''), lua_enum.value, lua_enum.comment)
        for lua_enum in epan_lua_enums if lua_enum.name.startswith('REGISTER_')
    ]
    for global_symbol in sorted(global_symbols):
        epan_constants_file.write(f'{global_symbol.name} = {global_symbol.value}')
        if global_symbol.comment != '':
            epan_constants_file.write(f' --- {global_symbol.comment}')
        epan_constants_file.write('\n')

    epan_constants_file.write('\n')
    epan_constants_file.write(make_enum_table('_EPAN', sorted(epan_lua_enums)))

wtap_files = [
    "wiretap/wtap.h",
]
wtap_lua_enums = parse_files(wtap_files, "wiretap/introspection-enums.c")

with open(lua_dir + 'wtap-constants.lua', 'w') as wtap_constants_file:
    wtap_constants_file.write('---@meta\n\n')

    wtap_constants_file.write(make_enum_table(
        'wtap_encaps',
        get_filtered_and_stripped_enums(wtap_lua_enums, 'WTAP_ENCAP_')
    ))

    wtap_constants_file.write(make_enum_table(
        'wtap_tsprecs',
        get_filtered_and_stripped_enums(wtap_lua_enums, 'WTAP_TSPREC_')
    ))

    wtap_constants_file.write(make_enum_table(
        'wtap_comments',
        get_filtered_and_stripped_enums(wtap_lua_enums, 'WTAP_COMMENT_')
    ))

    wtap_constants_file.write(make_enum_table(
        'wtap_rec_types',
        get_filtered_and_stripped_enums(wtap_lua_enums, 'REC_TYPE_')
    ))

    wtap_constants_file.write(make_enum_table(
        'wtap_presence_flags',
        get_filtered_and_stripped_enums(wtap_lua_enums, 'WTAP_HAS_')
    ))

    wtap_constants_file.write('\n')
    wtap_constants_file.write(make_enum_table('_WTAP', sorted(wtap_lua_enums)))

#
# Editor modelines  -  https://www.wireshark.org/tools/modelines.html
#
# Local variables:
# c-basic-offset: 4
# indent-tabs-mode: nil
# End:
#
# vi: set shiftwidth=4 expandtab:
# :indentSize=4:noTabs=true:
#
