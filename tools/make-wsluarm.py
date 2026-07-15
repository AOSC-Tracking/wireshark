#!/usr/bin/env python3
#
# make-wsluarm.py
#
# By Gerald Combs <gerald@wireshark.org>
# Based on make-wsluarm.pl by Luis E. Garcia Onatnon <luis.ontanon@gmail.com> and Hadriel Kaplan
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
'''\
WSLUA's Reference Manual Generator

This reads Doxygen-style comments in C code and generates wslua API documentation
formatted as AsciiDoc.

Behavior as documented by Hadriel:
- Allows modules (i.e., WSLUA_MODULE) to have detailed descriptions
- Two (or more) line breaks in comments result in separate paragraphs
- Any indent with a single leading star '*' followed by space is a bulleted list item
  reducing indent or having an extra linebreak stops the list
- Any indent with a leading digits-dot followed by space, i.e. "1. ", is a numbered list item
  reducing indent or having an extra linebreak stops the list
'''

import argparse
from dataclasses import dataclass, field
import logging
import os
import re
import sys
from typing import Optional

# group 1: whole trailing comment (possibly empty), e.g. " /* foo */"
# group 2: any leading whitespace. XXX why is this not removed using (?:...)
# group 3: actual comment text, e.g. " foo ".
TRAILING_COMMENT_RE = r'((\s*|[\n\r]*)/\*(.*?)\*/)?'
IN_COMMENT_RE       = r'[\s\r\n]*((.*?)\s*\*/)?'
QUOTED_RE           = r'"([^"]*)"'

def parse_desc(description: str) -> str:
    '''\
Break up descriptions based on newlines and keywords. Some processing
is done for code blocks and lists, but the output is otherwise left
intact. Assumes the input has been stripped.
'''

    c_lines = description.strip().splitlines()

    if len(c_lines) < 1:
        return ''

    adoc_lines = []
    cli = iter(c_lines)
    for line in cli:
        raw_len = len(line)
        line = line.lstrip()
        indent = raw_len - len(line)

        # If we find "[source,...]" then treat it as a block
        if re.search(r'\[source.*\]', line):
            # The next line *should* be a delimiter...
            block_delim = next(cli).strip()
            line += f'\n{block_delim}\n'
            block_line = next(cli)
            # XXX try except StopIteration
            while block_line.strip() != block_delim:
                # Keep eating lines until the closing delimiter.
                # XXX Strip indent spaces?
                line += block_line + '\n'
                block_line = next(cli)
            line += block_delim + '\n'

            adoc_lines.append(line)
        elif re.match(r'^\s*$', line):
            # line is either empty or just whitespace, and we're not in a @code block
            # so it's the end of a previous paragraph, beginning of new one
            adoc_lines.append('')
        else:
            # We have a regular line, not in a @code block.
            # Add it as-is.

            # if line starts with "@version" or "@since", make it a "Since:"
            if re.match(r'^@(version|since)\s+', line):
                line = re.sub(r'^@(version|since)\s+', 'Since: ', line)
                adoc_lines.append(line)

            # If line starts with single "*" and space, leave it mostly intact.
            elif re.match(r'^\*\s', line):
                adoc_lines += ['', line]
                # keep eating until we find a blank line or end
                line = next(cli)
                try:
                    while not re.match(r'^\s*$', line):
                        raw_len = len(line)
                        line = line.lstrip()
                        # if this is less indented than before, break out
                        if raw_len - len(line) < indent:
                            break
                        adoc_lines += [line]
                        line = next(cli)
                except StopIteration:
                    pass
                adoc_lines.append('')

            # if line starts with "1." and space, leave it mostly intact.
            elif re.match(r'^1\.\s', line):
                adoc_lines += ['', line]
                # keep eating until we find a blank line or end
                line = next(cli)
                try:
                    while not re.match(r'^\s*$', line):
                        raw_len = len(line)
                        line = line.lstrip()
                        # if this is less indented than before, break out
                        if raw_len - len(line) < indent:
                            break
                        adoc_lines += [line]
                        line = next(cli)
                except StopIteration:
                    pass
                adoc_lines.append('')

            # Just a normal line, add it to array
            else:
                # Nested Lua arrays
                line = re.sub(r'\[\[(.*)\]\]', r'$$\1$$', line)
                adoc_lines += [line]

    # Strip out consecutive empty lines.
    # This isn't strictly necessary but makes the AsciiDoc output prettier.
    adoc_lines = '\n'.join(adoc_lines).splitlines()
    adoc_lines = [val for idx, val in enumerate(adoc_lines) if idx == 0 or not (val == '' and val == adoc_lines[idx - 1])]

    return '\n'.join(adoc_lines)

def make_lua_comment(text: str) -> str:
    '''\
Transform "abc\ndef\nghi" to "---abc\n---def\n---ghi"
'''
    return '\n'.join(f'---{line}' for line in text.splitlines())

def get_lua_type_from_check_function(check_function_name: str) -> str:
    '''\
Transform "checklstring" to "string", "integer" and "uint32" to "number".
'''
    conversions = {
        'lstring': 'string',
        'integer': 'number',
        'uint32': 'number',
    }

    return conversions[check_function_name] if check_function_name in conversions else check_function_name

def translate_adoc_to_md(text: str) -> str:
    '''
    >>> translate_adoc_to_md('Creates a new <<lua_class_ByteArray,`ByteArray`>> object.')
    'Creates a new [ByteArray](lua://ByteArray) object.'
    >>> print(translate_adoc_to_md("""First comment
    ... [source,lua]
    ... ----
    ... local test
    ... ----
    ... Second comment
    ... [source,python]
    ... ----
    ... def test()
    ... ----
    ... Third comment"""))
    First comment
    ```lua
    local test
    ```
    Second comment
    ```python
    def test()
    ```
    Third comment
    '''
    ADOC_LINK_RE = r'<<lua_[^,]+,`([^`]+)`>>'
    result = re.sub(ADOC_LINK_RE, r'[\1](lua://\1)', text, flags=re.MULTILINE|re.DOTALL)
    # Convert source code blocks
    result = re.sub(r'\[source,([a-zA-Z]+)]\n([^\n]+)(\n.*?\n)\2', r'```\1\3```', result, flags=re.MULTILINE|re.DOTALL)

    return result

@dataclass
class LuaFunctionArgument:
    name: str
    type: str
    description: str
    optional: bool

class LuaFunction:
    def __init__(self, c_file, id: str, start, name: str, raw_description: str, return_type: str = 'any'):
        self.c_file = c_file
        self.id = id
        self.start = start
        self.name = name
        if not raw_description:
            raw_description = ''
        self.description = parse_desc(raw_description)
        self.arguments: 'list[LuaFunctionArgument]' = []
        self.return_description: 'Optional[str]' = None
        self.return_type = return_type
        self.errors: 'list[str]' = [] # description
        logging.info(f'Created function {id} ({name}) at {start}')

    def add_argument(self, id: str, argument: LuaFunctionArgument):
        if id != self.id:
            logging.critical(f'Invalid argument ID {id} in function {self.id}')
            sys.exit(1)

        self.arguments.append(argument)

    def extract_buf(self, buf: str):
        "Extract arguments, errors, and return values from a function's buffer."

        # Splits "WSLUA_OPTARG_ProtoField_int8_NAME /* food */" into
        # "WSLUA_OPTARG_ProtoField_int8_NAME" (1)
        # "OPT" (2), "ProtoField_int8" (3), "NAME" (4), ..., ..., " food " (7)
        # Handles functions like "loadfile(filename)" too.
        for m in re.finditer(r'#define (WSLUA_(OPT)?ARG_((?:[A-Za-z0-9]+_)?[a-z0-9_]+)_([A-Z0-9_]+))\s+\d+' + TRAILING_COMMENT_RE, buf, re.MULTILINE|re.DOTALL):
            check_function_matches = re.findall(r'check([a-zA-Z0-9]+)\([^\n]*' + m.group(1), buf, re.DOTALL)
            type_matches = [get_lua_type_from_check_function(check_function_match) for check_function_match in check_function_matches]
            if len(type_matches) == 0:
                argument_type = 'any'
            else:
                argument_type = ' | '.join(set(type_matches))
            argument = LuaFunctionArgument(m.group(4).lower(), argument_type, parse_desc(m.group(7) or ''), m.group(2) == 'OPT')
            self.add_argument(m.group(3), argument)
            logging.info(f'Created arg {m.group(4)} for {self.id} at {m.start()}')

        # Same as above, except that there is no macro but a (multi-line) comment.
        for m in re.finditer(r'/\*\s*(WSLUA_(OPT)?ARG_((?:[A-Za-z0-9]+_)?[a-z0-9_]+)_([A-Z0-9_]+))\s*(.*?)\*/', buf, re.MULTILINE|re.DOTALL):
            argument = LuaFunctionArgument(m.group(4).lower(), 'any', parse_desc(m.group(5) or ''), m.group(2) == 'OPT')
            self.add_argument(m.group(3), argument)
            logging.info(f'Created arg {m.group(3)} for {self.id} at {m.start()}')

        for m in re.finditer(r'/\*\s+WSLUA_MOREARGS\s+([A-Za-z_]+)\s+(.*?)\*/', buf, re.MULTILINE|re.DOTALL):
            self.add_argument(m.group(1), LuaFunctionArgument('...', 'any', m.group(2), False))
            logging.info(f'Created morearg for {self.id}')

        for m in re.finditer(r'WSLUA_(FINAL_)?RETURN\(\s*.*?\s*\)\s*;' + TRAILING_COMMENT_RE, buf, re.MULTILINE|re.DOTALL):
            if m.group(4) and len(m.group(4)) > 0:
                self.return_description = m.group(4).strip()
                logging.info(f'Created return for {self.id} at {m.start()}')

        for m in re.finditer(r'/\*\s*_WSLUA_RETURNS_\s*(.*?)\*/', buf, re.MULTILINE|re.DOTALL):
            if m.group(1) and len(m.group(1)) > 0:
                self.return_description = m.group(1).strip()
                logging.info(f'Created return for {self.id} at {m.start()}')

        for m in re.finditer(r'WSLUA_ERROR\s*\(\s*(([A-Z][A-Za-z]+)_)?([a-z_]+),' + QUOTED_RE, buf, re.MULTILINE|re.DOTALL):
            self.errors.append(m.group(4).strip())
            logging.info(f'Created error {m.group(4)[:10]} for {self.id} at {m.start()}')

    def to_luals(self):
        luals_buf = make_lua_comment(translate_adoc_to_md(self.description)) + '\n'
        for argument in self.arguments:
            luals_buf += f'---@param {argument.name} {argument.type}' + ('?' if argument.optional else '') + f' {translate_adoc_to_md(argument.description).replace("\n", "\n---")}\n'
        if self.return_description is not None or self.return_type != 'any':
            luals_buf += f'---@return {self.return_type} result'
            if self.return_description is not None:
                luals_buf += ' ' + translate_adoc_to_md(self.return_description).replace("\n", "\n---")
            luals_buf += '\n'
        luals_buf += f'function {self.name}(' + ', '.join(argument.name for argument in self.arguments) + ') end\n\n'

        return luals_buf

    def to_adoc(self):
        # The Perl script wrapped optional args in '[]', joined them with ', ', and
        # converted non-alphabetic characters to underscores.
        mangled_names = [f'_{argument.name}_' if argument.optional else argument.name for argument in self.arguments]
        # For methods and metamethods, the doc uses lowercase class names.
        # For constructors, it uses the raw class names.
        name = self.name if ':' not in self.name else self.name.lower()
        section_name = re.sub('[^A-Za-z0-9]', '_', f'{name}_{"__".join(mangled_names)}_')
        opt_names = [f'[{argument.name}]' if argument.optional else argument.name for argument in self.arguments]
        adoc_buf = f'''
// {self.c_file}
[#lua_fn_{section_name}]
===== {name}({', '.join(opt_names)})

{self.description}
'''
        if len(self.arguments) > 0:
            adoc_buf += '''
[float]
===== Arguments
'''
        for argument in self.arguments:
            adoc_name = argument.name
            if argument.optional:
                adoc_name += ' (optional)'
            adoc_buf += f'\n{adoc_name}::\n'

            if len(argument.description) > 0:
                adoc_buf += f'\n{argument.description}\n'

            adoc_buf += f'\n// function_arg_footer: {adoc_name}'

        if len(self.arguments) > 0:
            adoc_buf += '\n// end of function_args\n'

        if self.return_description is not None:
            adoc_buf += f'''
[float]
===== Returns

{self.return_description}

// function_returns_footer: {name}'''

        if len(self.errors) > 0:
            adoc_buf += '''
[float]
===== Errors
'''
        for error_description in self.errors:
            adoc_buf += f'\n* {error_description}\n'

        if len(self.errors) > 0:
            adoc_buf += f'\n// function_errors_footer: {name}'

        adoc_buf += f'\n// function_footer: {section_name}\n'

        return adoc_buf

class LuaClassAttribute:
    def __init__(self, name: str, raw_description: str):
        self.name = name
        self.description = parse_desc(raw_description)

class LuaClass:
    def __init__(self, raw_description: str = ''):
        self.description = parse_desc(raw_description)
        self.constructors: 'list[LuaFunction]' = []
        self.methods: 'list[LuaFunction]' = []
        self.attributes: 'list[LuaClassAttribute]' = []

@dataclass
class CFile:
    name: str
    content: str

    def extract_class_definitions(self, classes: 'dict[str, LuaClass]'):
        for m in re.finditer(r'WSLUA_CLASS_DEFINE(?:_BASE)?\(\s*([A-Z][a-zA-Z0-9]+).*?\);' + TRAILING_COMMENT_RE, self.content, re.MULTILINE|re.DOTALL):
            raw_desc = m.group(4)
            if raw_desc is None:
                raw_desc = ''
            name = m.group(1)
            classes[name] = LuaClass(raw_desc)
            logging.info(f'Created class {name}')

    def extract_function_definitions(self, global_functions: 'list[LuaFunction]'):
        for m in re.finditer(r'WSLUA_FUNCTION\s+wslua_([a-z_0-9]+)[^\{]*\{' + TRAILING_COMMENT_RE, self.content, re.MULTILINE|re.DOTALL):
            id = m.group(1)
            global_functions.append(LuaFunction(self.name, id, m.start(), id, m.group(4)))

    def extract_constructor_definitions(self, classes: 'dict[str, LuaClass]'):
        for m in re.finditer(r'WSLUA_CONSTRUCTOR\s+([A-Za-z0-9]+)_([a-z0-9_]+).*?\{' + TRAILING_COMMENT_RE, self.content, re.MULTILINE|re.DOTALL):
            class_name = m.group(1)
            id = f'{class_name}_{m.group(2)}'
            name = f'{class_name}.{m.group(2)}'
            lua_function = LuaFunction(self.name, id, m.start(), name, m.group(5), class_name)
            classes[class_name].constructors.append(lua_function)

    def extract_constructor_markups(self, classes: 'dict[str, LuaClass]'):
        for m in re.finditer(r'_WSLUA_CONSTRUCTOR_\s+([A-Za-z0-9]+)_([a-z0-9_]+)\s*(.*?)\*/', self.content, re.MULTILINE|re.DOTALL):
            class_name = m.group(1)
            id = f'{class_name}_{m.group(2)}'
            name = f'{class_name}.{m.group(2)}'
            lua_function = LuaFunction(self.name, id, m.start(), name, m.group(3), class_name)
            classes[class_name].constructors.append(lua_function)

    def extract_method_definitions(self, classes: 'dict[str, LuaClass]'):
        for m in re.finditer(r'WSLUA_METHOD\s+([A-Za-z0-9]+)_([a-z0-9_]+)[^\{]*\{' + TRAILING_COMMENT_RE, self.content, re.MULTILINE|re.DOTALL):
            class_name = m.group(1)
            id = f'{class_name}_{m.group(2)}'
            name = f'{class_name}:{m.group(2)}'
            lua_function = LuaFunction(self.name, id, m.start(), name, m.group(5))
            classes[class_name].methods.append(lua_function)

    def extract_metamethod_definitions(self, classes: 'dict[str, LuaClass]'):
        for m in re.finditer(r'WSLUA_METAMETHOD\s+([A-Za-z0-9]+)(__[a-z0-9]+)[^\{]*\{' + TRAILING_COMMENT_RE, self.content, re.MULTILINE|re.DOTALL):
            class_name = m.group(1)
            id = f'{class_name}{m.group(2)}'
            name = f'{class_name}:{m.group(2)}'
            lua_function = LuaFunction(self.name, id, m.start(), name, m.group(5))
            classes[class_name].methods.append(lua_function)

    def extract_attribute_markups(self, classes: 'dict[str, LuaClass]'):
        for m in re.finditer(r'/\*\s+WSLUA_ATTRIBUTE\s+([A-Za-z0-9]+)_([a-z0-9_]+)\s+([A-Z]*)\s*(.*?)\*/', self.content, re.MULTILINE|re.DOTALL):
            class_name = m.group(1)
            name = f'{m.group(1)}.{m.group(2)}'
            mode = m.group(3)
            mode_desc = 'Mode: '
            if 'RO' in mode:
                mode_desc += 'Retrieve only.\n'
            elif 'WO' in mode:
                mode_desc += 'Assign only.\n'
            elif 'RW' in mode or 'WR' in mode:
                mode_desc += 'Retrieve or assign.\n'
            else:
                sys.stderr.write(f'Attribute does not have a RO/WO/RW mode {mode}\n')
                sys.exit(1)

            attribute = LuaClassAttribute(name, f'{mode_desc}\n{m.group(4)}')
            classes[class_name].attributes.append(attribute)
            logging.info(f'Created attribute {name} for class {class_name}')

    def extract_information(self, classes: 'dict[str, LuaClass]', global_functions: 'list[LuaFunction]'):
        class_extractors = [
            self.extract_class_definitions,
            self.extract_constructor_definitions,
            self.extract_constructor_markups,
            self.extract_method_definitions,
            self.extract_metamethod_definitions,
            self.extract_attribute_markups,
        ]
        for class_extractor in class_extractors:
            class_extractor(classes)

        self.extract_function_definitions(global_functions)

@dataclass
class LuaModule:
    file_base: str
    c_source_files: list[CFile]
    description: str = ''
    classes: dict[str, LuaClass] = field(default_factory=dict)
    global_functions: list[LuaFunction] = field(default_factory=list)

    def get_all_functions(self) -> list[LuaFunction]:
        all_functions = self.global_functions[:]
        for module_class in self.classes.values():
            all_functions += module_class.constructors
            all_functions += module_class.methods

        return all_functions

def main():
    parser = argparse.ArgumentParser(description="WSLUA's Reference Manual Generator")
    parser.add_argument("c_files", nargs='+', metavar='C file', help="C file")
    parser.add_argument('--output-directory', help='Output directory')
    parser.add_argument('--lua-ls-directory', help='Output directory for Lua LS addon')
    parser.add_argument('--verbose', action='store_true', help='Show more output')
    args = parser.parse_args()

    logging.basicConfig(format='%(levelname)s: %(message)s', level=logging.DEBUG if args.verbose else logging.WARNING)

    modules: 'dict[str, LuaModule]' = {}

    # Find every module name and source files
    for c_file_name in args.c_files:
        with open(c_file_name, encoding='utf-8') as c_f:
            c_file_content = c_f.read()

            # Peek for modules vs continuations.
            m = re.search(r'WSLUA_(|CONTINUE_)MODULE\s*(\w+)', c_file_content)
            if m:
                module_name = m.group(2)
                c_source_file = CFile(os.path.basename(c_file_name), c_file_content)
                try:
                    if m.group(1) == 'CONTINUE_':
                        modules[module_name].c_source_files.append(c_source_file)
                    else:
                        modules[module_name].c_source_files.insert(0, c_source_file)
                except KeyError:
                    modules[module_name] = LuaModule(os.path.splitext(c_source_file.name)[0], [c_source_file])
            else:
                logging.warning(f'No module found in {c_file_name}')

    for module_name in sorted(modules):
        module = modules[module_name]
        adoc_file = f'{module.file_base}.adoc'
        luals_file = f'{module.file_base}.lua'
        logging.info(f'Writing module {module_name} to {adoc_file} from {len(module.c_source_files)} input(s)')

        # Extract our module's description.
        m = re.search(r'WSLUA_MODULE\s*[A-Z][a-zA-Z0-9]+' + IN_COMMENT_RE, module.c_source_files[0].content, re.MULTILINE|re.DOTALL)
        if not m:
            return
        module.description = parse_desc(f'{m.group(2)}')

        # Extract module-level information from each file.
        for c_file in module.c_source_files:
            c_file.extract_information(module.classes, module.global_functions)

        # Extract function-level information from each file.
        for c_file in module.c_source_files:
            file_functions = filter(lambda function: function.c_file == c_file.name, module.get_all_functions())
            sorted_file_functions: list[LuaFunction] = sorted(file_functions, key=lambda function: function.start)
            current_function = sorted_file_functions.pop(0)
            for next_function in sorted_file_functions:
                current_function.extract_buf(c_file.content[current_function.start:next_function.start])
                current_function = next_function
            current_function.extract_buf(c_file.content[current_function.start:])

        with open(os.path.join(args.lua_ls_directory, luals_file), 'w', encoding='utf-8') as luals_f:
            luals_f.write('---@meta\n')
            luals_f.write(make_lua_comment(translate_adoc_to_md(module.description)))
            luals_f.write('\n\n')

            for class_name in sorted(module.classes.keys()):
                lua_class = module.classes[class_name]
                luals_f.write(make_lua_comment(translate_adoc_to_md(lua_class.description)))
                luals_f.write(f'\n---@class {class_name}\n')
                luals_f.write(f'{class_name} = {{}}\n\n')

                for constructor in sorted(lua_class.constructors, key=lambda constructor: constructor.start):
                    luals_f.write(constructor.to_luals() + '\n\n')

                for method in sorted(lua_class.methods, key=lambda method: method.start):
                    luals_f.write(method.to_luals() + '\n\n')

                for attribute in lua_class.attributes:
                    luals_f.write(make_lua_comment(translate_adoc_to_md(attribute.description)) + '\n')
                    luals_f.write('---@type any\n')
                    luals_f.write(f'{attribute.name} = nil\n\n')

            for global_function in sorted(module.global_functions, key=lambda function: function.start):
                luals_f.write(global_function.to_luals())

        with open(os.path.join(args.output_directory, adoc_file), 'w', encoding='utf-8') as adoc_f:
            adoc_f.write(f'''\
// {c_file.name}
[#lua_module_{module_name}]
=== {module.description}
''')
            for class_name in sorted(module.classes.keys()):
                lua_class = module.classes[class_name]
                adoc_f.write(f'''
// {c_file.name}
[#lua_class_{class_name}]
==== {class_name}
''')

                if not lua_class.description == '':
                    adoc_f.write(f'\n{lua_class.description}\n')

                for constructor in sorted(lua_class.constructors, key=lambda constructor: constructor.start):
                    adoc_f.write(constructor.to_adoc())

                for method in sorted(lua_class.methods, key=lambda method: method.start):
                    adoc_f.write(method.to_adoc())

                for attribute in lua_class.attributes:
                    attribute_id = re.sub('[^A-Za-z0-9]', '_', f'{attribute.name}').lower()
                    adoc_f.write(f'''
[#lua_class_attrib_{attribute_id}]
===== {attribute.name.lower()}

{attribute.description}

// End {attribute.name.lower()}
''')


                adoc_f.write(f'\n// class_footer: {class_name}\n')

            if len(module.global_functions) > 0:
                adoc_f.write(f'''\
[#global_functions_{module_name}]
==== Global Functions
''')

                for global_function in sorted(module.global_functions, key=lambda function: function.start):
                    adoc_f.write(global_function.to_adoc())

                adoc_f.write('// Global function\n')

            adoc_f.write('// end of module\n')

if __name__ == '__main__':
    main()
