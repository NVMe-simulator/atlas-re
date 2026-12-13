import os
import shutil
import unittest
from unittest.mock import patch

from atlas_re.dossier.pseudocode import logic_issues, parse_fragment


ASM = 'm000_fn_1000.asm#L3-L7'
NOTE = '// Возвращает число свободных блоков. | ' + ASM
TOOLS = all(shutil.which(name, path=os.defpath) for name in ('cpp', 'prlimit'))


class LocalCMacros(unittest.TestCase):
    @unittest.skipUnless(TOOLS, 'requires cpp and prlimit')
    def test_nested_field_macros_and_physical_prototype_lines(self):
        code = ('#include <stdint.h>\n'
                '#define FIELD(p) ((p)->count)\n'
                '#define ASSIGN(p, v) do { \\\n'
                '    FIELD(p) = (v); \\\n'
                '} while (0)\n'
                'typedef struct { uint32_t count; } Row;\n' + '\n' * 12 + NOTE + '\n'
                'uint32_t count_free(void);\n'
                'uint32_t update(Row *row) { ASSIGN(row, count_free()); return FIELD(row); }')
        self.assertEqual(logic_issues(code, {ASM}), [])
        roots, offset = parse_fragment(code, ())
        prototype = next(node for node in roots if node.name == 'count_free')
        self.assertEqual(prototype.coord.line - offset, code.splitlines().index('uint32_t count_free(void);') + 1)
        self.assertTrue(logic_issues(code.replace(NOTE, NOTE + '\n'), {ASM}))
        self.assertTrue(logic_issues(code.replace(NOTE, NOTE.replace('L3-L7', 'L8')), {ASM}))
        self.assertTrue(any('unreported' in issue for issue in logic_issues(
            code.replace('FIELD(p) = (v)', 'FIELD(p) = unreported(v)'), {ASM})))

    @unittest.skipUnless(TOOLS, 'requires cpp and prlimit')
    def test_statement_fragment_and_spliced_tokens(self):
        code = ('#inc\\\nlude <stdint.h>\n#define ID(x) (x)\n' + NOTE + '\n'
                'unsigned (*slot)(unsigned);\nreturn ID((*slot)(UINT32_C(7)));')
        self.assertEqual(logic_issues(code, {ASM}), [])
        declaration = '#define SIZE 32\nunsigned \\\ncapacity(void);\n'
        roots, offset = parse_fragment(declaration, ())
        self.assertEqual(roots[0].coord.line - offset, 3)

    @unittest.skipUnless(TOOLS, 'requires cpp and prlimit')
    def test_literals_and_comments_are_data(self):
        code = ('#define LABEL "_Pragma #include <text> ??!"\n'
                '/* %:include "table.h"\n#include "table.h" */\n'
                'return LABEL[0];')
        self.assertEqual(logic_issues(code, {ASM}), [])

    def test_only_local_directives_reach_preprocessing(self):
        disallowed = [
            '#include "table.h"', '#include <table.h>', '#include HEADER',
            '/* field */ # include <table.h>', '#inc\\\nlude <table.h>',
            '#include_next <table.h>', '#import "table.h"', '#line 55', '# 55 "diagram"',
            '#pragma pack(1)', '#if 1\n#endif', '%:include <table.h>', '??=include <table.h>',
            '#inc??/\nlude <table.h>',
            '#define JOIN(a,b) a ## b', '#define JOIN(a,b) a %:%: b',
            '#define STR(a) #a', '#define OPTION _Pra\\\ngma', '_Pragma("pack(1)")',
            'int present = __has_include("table.h");', '#include <stdint.h> extra',
            '"bad string\n#include <table.h>\n"', '\x00#include <table.h>',
        ]
        with patch('atlas_re.dossier.pseudocode.command') as run:
            for directive in disallowed:
                with self.subTest(directive=directive):
                    code = '#define FIELD(p) (p)\n' + directive + '\nreturn FIELD(2);'
                    self.assertTrue(logic_issues(code, {ASM}))
            run.assert_not_called()

    def test_previous_c_without_preprocessor_tools(self):
        code = '#include <stdint.h>\nunsigned value(void) { return UINT32_C(7); }'
        with patch('atlas_re.dossier.pseudocode.command', side_effect=FileNotFoundError('prlimit')) as run:
            self.assertEqual(logic_issues(code, {ASM}), [])
            run.assert_not_called()
            self.assertTrue(any('cpp' in issue for issue in logic_issues('#define V 4\nreturn V;', {ASM})))

    @unittest.skipUnless(TOOLS, 'requires cpp and prlimit')
    def test_expansion_output_limit(self):
        code = '#define FOUR(x) (x),(x),(x),(x)\nreturn (FOUR(FOUR(FOUR(FOUR(12345678)))));'
        with patch('atlas_re.dossier.pseudocode.PP_LIMIT', 512):
            self.assertTrue(any('предел вывода 512' in issue for issue in logic_issues(code, {ASM})))

    def test_trap_is_a_zero_argument_terminator_backed_by_asm(self):
        self.assertEqual(logic_issues('if (empty) __builtin_trap();', {ASM}), [])
        self.assertTrue(logic_issues('if (empty) __builtin_trap();', set()))
        for call in ('__builtin_trap(1)', '(*__builtin_trap)()', '__builtin_other()', 'report_empty()'):
            with self.subTest(call=call):
                self.assertTrue(logic_issues(call + ';', {ASM}))
