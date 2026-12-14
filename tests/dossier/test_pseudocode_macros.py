import os
import shutil
import unittest
from unittest.mock import patch

from atlas_re.dossier.pseudocode import logic_issues, parse_fragment
from atlas_re.dossier.symbols import check_names, display


ASM = 'm000_fn_1000.asm#L3-L7'
NOTE = '// Возвращает число свободных блоков. | ' + ASM
TOOLS = all(shutil.which(name, path=os.defpath) for name in ('cpp', 'prlimit'))


class LocalCMacros(unittest.TestCase):
    @unittest.skipUnless(TOOLS, 'requires cpp and prlimit')
    def test_presentation_expands_accessors_and_preserves_width_order_ties_and_callee(self):
        source = """#define B(a) (*(volatile uint8_t *)(uintptr_t)(uint32_t)(a))
#define H(a) (*(volatile uint16_t *)(uintptr_t)(uint32_t)(a))
#define W(a) (*(volatile uint32_t *)(uintptr_t)(uint32_t)(a))
// @state 0x1000 queue_head
// @state 0x2000 references
""" + NOTE + """
uint32_t count_free(void);
uint32_t choose(uint32_t i, uint32_t limit) {
    uint16_t oldest = H(0x1000);
    if (W(0x2000u + 4*i) < limit) B(0x3000)++;
    else if (limit) return count_free();
    return oldest;
}"""
        names = dict(addresses={'0x3000':'phase'}, operations={'gc':{'i':'candidate_id'}})
        view = display(source, (), 'gc', names)
        self.assertIn('u16 oldest = state.queue_head;', view.code)
        self.assertIn('if (state.references[candidate_id] < limit) {\n    state.phase++;', view.code)
        self.assertIn('} else if (limit) {', view.code)
        self.assertEqual(view.fields['0x3000'], ('phase', {8}))
        self.assertEqual(view.calls, [('count_free', 'count_free', 'Возвращает число свободных блоков.', ASM, None)])
        self.assertNotRegex(view.code, r'volatile|uintptr_t|#define|count_free\(void\)')
        self.assertEqual(logic_issues(source, {ASM}), [])

    def test_named_state_does_not_invent_alignment_or_replace_masks(self):
        code = """// @state 0x40000000 table
uint32_t lookup(uint32_t offset) {
    return *(uint32_t *)(0x40000000 + 2 * offset) & 0x40000000;
}"""
        view = display(code, (), 'gc', {})
        self.assertIn('mem32[&state.table + 2 * offset] & 0x40000000', view.code)
        self.assertNotIn('state.table[offset]', view.code)
        self.assertIn('mem16[0x4567]', display('return *(uint16_t *)0x4567;', (), 'gc', {}).code)

    def test_low_bases_distinguish_byte_offsets_from_element_indices(self):
        source = """uint32_t lookup(uint32_t index) {
    uint32_t first = *(uint32_t *)(0x1000 + (index << 2));
    uint32_t second = *(uint32_t *)(0x1000 + (index << 1) + 4);
    uint32_t length = 0x1000;
    return (first + second + length) & 0x1000;
}"""
        view = display(source, (), 'gc', {'addresses': {'0x1000': 'table'}})
        self.assertIn('first = state.table[index];', view.code)
        self.assertIn('second = mem32[&state.table + (index << 1) + 4];', view.code)
        self.assertIn('length = 0x1000;', view.code)
        self.assertIn('& 0x1000;', view.code)
        call = '// @state 0x1000 queue\nreturn drain(0x1000);'
        self.assertIn('drain(&state.queue)', display(call, (), 'gc', {}).code)

    def test_field_annotations_and_ambiguous_names_fail_before_publication(self):
        for field in ('0x1000', '0x1000 for', '0XBAD not-allowed', '0x2000 wrong',
                      '0x1000 first\n// @state 0x1000 second'):
            with self.subTest(field=field):
                source = f'// @state {field}\nreturn *(uint8_t *)0x1000;'
                self.assertTrue(logic_issues(source, {ASM}))
        for names in (dict(addresses={'0x10':' bad'}), dict(operations={'gc':{'id':'if'}}),
                      dict(calls={'gc':{'f':'two\nlines'}}), dict(operations={'slc_cache':{}})):
            with self.subTest(names=names), self.assertRaises(ValueError):
                check_names(names, {'gc'})
        with self.assertRaisesRegex(ValueError, 'ambiguous display'):
            display('return a + b;', (), 'gc', {'operations':{'gc':{'a':'b'}}})
        with self.assertRaisesRegex(ValueError, 'unused names'):
            display('return a;', (), 'gc', {'operations':{'gc':{'ab':'field'}}})

    def test_names_are_scoped_by_operation_and_indirect_calls_have_anchors(self):
        src = 'void run(void) {\n' + NOTE + '\nunsigned (*fn)(void) = ptr;\nfn();\n}'
        names = {'operations':{'slc.retry':{'fn':'poll_status'}},
                 'calls':{'slc.retry':{'fn':'Read a status value. The next step is unknown.'}}}
        self.assertIn('fn();', display(src, (), 'wear.retry', names).code)
        view = display(src, (), 'slc.retry', names)
        self.assertIn('poll_status();', view.code)
        self.assertEqual(view.calls[0][3:], (ASM, names['calls']['slc.retry']['fn']))
        with self.assertRaisesRegex(ValueError, 'unknown calls'):
            display('return 0;', (), 'gc', dict(calls={'gc':{'unknown':'Effect'}}))

    def test_one_prototype_with_two_call_sites_keeps_both_observations(self):
        first = 'm000_fn_1000.asm#L3-L4'
        last = 'm000_fn_1000.asm#L6-L7'
        source = (f'// First site. | {first}\n// Last site. | {last}\n'
                  'void notify(int);\nvoid call(void) { notify(0); notify(1); }')
        self.assertEqual(logic_issues(source, {ASM}), [])
        self.assertTrue(logic_issues(source, {last}))
        self.assertEqual([x[3] for x in display(source, (), 'gc', {}).calls], [first, last])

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
