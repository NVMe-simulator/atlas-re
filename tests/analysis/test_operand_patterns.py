"""Local graph tests require neither Ghidra nor a device."""
import unittest
from unittest.mock import patch

from atlas_re.analysis.operand_patterns import patterns, signal


def ref(node, bits=32):
    return dict(producer=node, bits=bits)


def constant(n, bits=32):
    return dict(constant=hex(n % (1 << bits)), bits=bits)


def var(register):
    return dict(live_in=register, bits=32)


def op(index, name, *inputs):
    return dict(id=index, pc=hex(0x1000+4*index), op=name, inputs=list(inputs))


def graph(*ops):
    return dict(operations=list(ops), roots=[0], clipped=[])


RAM = dict(space_id=12, bits=32)
PTR = var('r0')
LOAD = op(0, 'LOAD', RAM, PTR)


class OperandPatterns(unittest.TestCase):
    def test_masked_increment_requires_same_address_space_and_width(self):
        def match(address=PTR, space=RAM, mask=63, bits=32):
            return patterns(graph(LOAD, op(1, 'INT_ADD', constant(1), ref(0)),
                                  op(2, 'INT_AND', ref(1), constant(mask)),
                                  op(3, 'STORE', space, address, ref(2, bits))))
        row, = match()
        self.assertEqual((row['kind'], row['bits']), ('masked_increment', 32))
        self.assertEqual(row['local_cases'], [dict(value=62, stored=63), dict(value=63, stored=0)])
        self.assertEqual(row['sections'], ['scheduling'])
        self.assertEqual(row['mask'], '0x3f')
        self.assertFalse(match(var('r1')))
        self.assertFalse(match(space=dict(space_id=42, bits=32)))
        self.assertFalse(match(bits=16))
        self.assertFalse(match(mask=0x5f))
        self.assertFalse(match(mask=0))
        self.assertFalse(match(mask=0xffffffff))

    def test_decrement_requires_the_old_value_as_minuend(self):
        def match(update):
            return patterns(graph(LOAD, update, op(2, 'STORE', RAM, PTR, ref(1))))
        for update in (op(1, 'INT_SUB', ref(0), constant(1)),
                       op(1, 'INT_ADD', ref(0), constant(-1)),
                       op(1, 'INT_ADD', constant(-1), ref(0))):
            row, = match(update)
            self.assertEqual(row['kind'], 'decrement')
            self.assertEqual(row['local_cases'], [dict(value=0, stored=0xffffffff), dict(value=1, stored=0)])
        self.assertFalse(match(op(1, 'INT_SUB', constant(1), ref(0))))
        self.assertFalse(match(op(1, 'INT_SUB', ref(0), constant(1, 16))))
        self.assertFalse(match(op(1, 'INT_SUB', ref(0), constant(2))))

    def test_counter_cannot_join_unresolved_addresses_or_nonunit_steps(self):
        def match(address, step):
            return patterns(graph(op(0, 'LOAD', RAM, address), op(1, 'INT_ADD', ref(0), constant(step)),
                                  op(2, 'STORE', RAM, address, ref(1))))
        row, = match(PTR, 1)
        self.assertEqual(row['local_cases'], [dict(value=0xfffffffe, stored=0xffffffff), dict(value=0xffffffff, stored=0)])
        self.assertIn('wear_leveling', row['sections'])
        for address in (ref(None), ref(24)):
            self.assertFalse(match(address, 1))
        self.assertFalse(match(PTR, 2))

    def test_index_must_feed_address_and_preserve_width(self):
        term = op(0, 'INT_LEFT', var('r1'), constant(3))
        add = op(1, 'INT_ADD', var('r0'), ref(0))
        cast = op(2, 'CAST', ref(1))
        data = graph(term, add, cast, op(3, 'LOAD', RAM, ref(2)))
        result, = patterns(data)
        self.assertEqual((result['scale_bytes'], result['site'], result['address_node']), (8, '0x100c', 1))
        self.assertIn('ftl_mapping', result['sections'])
        self.assertFalse(patterns(graph(term, add, cast, op(3, 'STORE', RAM, PTR, ref(2)))))
        self.assertFalse(patterns(graph(term, add, cast, op(3, 'LOAD', RAM, ref(2, 16)))))
        self.assertFalse(patterns(graph(op(0, 'CAST', ref(0)), op(1, 'LOAD', RAM, ref(0)))))

    def test_ptradd_requires_a_known_dynamic_index(self):
        def match(index):
            return patterns(graph(op(0, 'PTRADD', PTR, index, constant(4)), op(1, 'LOAD', RAM, ref(0))))
        row, = match(var('r1'))
        self.assertEqual(row['scale_bytes'], 4)
        for index in (constant(3), ref(None), ref(22)):
            self.assertFalse(match(index))

    def test_threshold_uses_operand_order_and_signed_width(self):
        def match(name, left, right):
            return patterns(graph(LOAD, op(1, name, left, right)))
        signed, = match('INT_SLESS', constant(-1, 8), ref(0, 8))
        self.assertTrue(signed['signed'])
        self.assertEqual(signed['constant'], -1)
        self.assertEqual(signed['load_operand'], 1)
        self.assertEqual(signed['local_cases'], [dict(value=-2, predicate=False), dict(value=-1, predicate=False),
                                                 dict(value=0, predicate=True)])
        unsigned, = match('INT_LESSEQUAL', ref(0, 8), constant(0, 8))
        self.assertEqual(unsigned['local_cases'], [dict(value=0, predicate=True), dict(value=1, predicate=False)])
        self.assertFalse(match('INT_EQUAL', ref(0), constant(3)))
        self.assertFalse(match('INT_LESS', var('r3'), constant(3)))
        self.assertFalse(match('INT_LESS', ref(0, 16), constant(3, 32)))

    def test_running_value_requires_a_feedback_edge_and_the_current_read(self):
        def compare(previous, current):
            return patterns(graph(LOAD, op(1, 'MULTIEQUAL', constant(0), ref(2)),
                                  op(2, 'MULTIEQUAL', previous, current), op(3, 'COPY', ref(0)),
                                  op(4, 'INT_LESS', ref(0), ref(1))))
        hit, = compare(ref(1), ref(3))
        self.assertEqual((hit['kind'], hit['merge_node'], hit['load_node']), ('running_comparison', 1, 0))
        self.assertFalse(compare(var('r1'), ref(3)))
        self.assertFalse(compare(ref(1), ref(None)))
        self.assertFalse(compare(ref(1), var('r2')))

    def test_contributed_rule_only_annotates_the_graph(self):
        def extra(op, nodes):
            if op['op'] == 'INT_XOR' and op['inputs'][0].get('producer') in nodes:
                return signal(op, 'xor_input', ['rain'], 'Compare one-bit inputs.')
        with patch('atlas_re.analysis.operand_patterns.RULES', (extra,)):
            source = graph(LOAD, op(1, 'INT_XOR', ref(0), constant(48)))
            result, = patterns(source)
            self.assertEqual((result['kind'], result['status'], result['node']), ('xor_input', 'candidate', 1))
            self.assertEqual(source, graph(LOAD, op(1, 'INT_XOR', ref(0), constant(48))))
            self.assertFalse(patterns(graph(LOAD)))
