"""A display-only view of the same AST used for checking the author's C."""
from collections import Counter
import re
from typing import NamedTuple

from pycparser import c_ast as ast, c_generator

from ..model import require
from .pseudocode import declaration_notes, parse_fragment


IDENT = re.compile(r'[A-Za-z_][A-Za-z_0-9]*')
ADDRESS = re.compile(r'0x(?:0|[1-9a-f][0-9a-f]*)')
FIELD = re.compile(r'//\s*@state\s+(\S+)\s+(\S+)')
WIDTH = {f'{prefix}{bits}{suffix}': bits for bits in (8, 16, 32, 64)
         for prefix, suffix in (('uint', '_t'), ('u', ''))}
RESERVED = set('auto break case char const continue default do double else enum extern float for goto if inline '
               'int long register restrict return short signed sizeof static struct switch typedef union unsigned '
               'void volatile while state mem8 mem16 mem32 mem64'.split())


def _identifier(name):
    return isinstance(name, str) and IDENT.fullmatch(name) and name not in RESERVED


class Display(NamedTuple):
    code: str
    fields: dict
    calls: list


def check_names(names, keys):
    require(isinstance(names, dict) and names.keys() <= {'addresses', 'operations', 'calls'}, 'invalid symbol maps')
    for section in ('operations', 'calls'):
        groups = names.get(section, {})
        require(isinstance(groups, dict) and groups.keys() <= keys, f'unknown operation in {section}')
        for key, mapping in groups.items():
            require(isinstance(mapping, dict) and all(IDENT.fullmatch(k) or ADDRESS.fullmatch(k) for k in mapping),
                    'expected identifier or address in ' + key)
            if section == 'calls':
                require(all(isinstance(v, str) and v.strip() and v.isprintable() and len(v) <= 600
                            for v in mapping.values()), 'invalid call explanation in ' + key)
            else:
                require(all(_identifier(v) for v in mapping.values()),
                        'invalid display name in ' + key)
    addresses = names.get('addresses', {})
    require(isinstance(addresses, dict)
            and all(ADDRESS.fullmatch(k) and _identifier(v) for k, v in addresses.items()),
            'addresses must map lowercase hex to identifiers')


def _number(node):
    if isinstance(node, ast.Constant) and re.fullmatch(r'(?:0[xX][a-fA-F0-9]+|[1-9][0-9]*|0)[uUlL]*', node.value):
        return int(node.value.rstrip('uUlL'), 0)
    return None


def _type(node):
    return node.type.names[0] if isinstance(node, ast.TypeDecl) and isinstance(node.type, ast.IdentifierType) else None


class _DisplayC(c_generator.CGenerator):
    """Recognize fixed-width loads/stores, keeping unrecognized addresses explicit."""
    def __init__(self, names, key, code, offset):
        super().__init__(reduce_parentheses=True)
        self.fields = {}
        self.calls = []
        self.aliases = names.get('operations', {}).get(key, {})
        self.explanations = names.get('calls', {}).get(key, {})
        self.used = set()
        self.symbols = dict(names.get('addresses', {}))
        self.bases = set()
        self.annotations = {}
        self.lines = code.splitlines()
        for line in self.lines:
            if re.match(r'\s*//\s*@state\b', line):
                match = FIELD.fullmatch(line.strip())
                require(match and ADDRESS.fullmatch(match[1]) and _identifier(match[2]),
                        'expected // @state 0x1234 field_name')
                require(match[1] not in self.annotations, 'duplicate @state ' + match[1])
                self.annotations[match[1]] = match[2]
        self.symbols.update(self.annotations)
        self.symbols.update({k: v for k, v in self.aliases.items() if ADDRESS.fullmatch(k)})
        self.offset = offset

    def _field(self, addr, bits):
        key = hex(addr)
        name = self.symbols.get(key)
        if name:
            self.used.add(key)
            self.fields.setdefault(key, (name, set()))[1].add(bits)
            return 'state.' + name

    def _memory(self, node):
        if not isinstance(node, ast.Cast) or not isinstance(node.to_type.type, ast.PtrDecl):
            return None
        bits = WIDTH.get(_type(node.to_type.type.type))
        if not bits:
            return None
        expr = node.expr
        while isinstance(expr, ast.Cast) and _type(expr.to_type.type) in ('uintptr_t', 'uint32_t', 'u32'):
            expr = expr.expr
        if _number(expr) is not None:
            name = self._field(_number(expr), bits)
            if name:
                return name
        if isinstance(expr, ast.BinaryOp) and expr.op == '+' and _number(expr.left) is not None:
            # Only present an element index if the byte stride matches the access.
            offset = expr.right
            index = offset if bits == 8 else None
            if isinstance(offset, ast.BinaryOp) and offset.op == '*':
                if _number(offset.left) == bits // 8:
                    index = offset.right
                elif _number(offset.right) == bits // 8:
                    index = offset.left
            elif (isinstance(offset, ast.BinaryOp) and offset.op == '<<'
                  and _number(offset.right) == (bits // 8).bit_length() - 1):
                index = offset.left
            if index is not None:
                name = self._field(_number(expr.left), bits)
                if name:
                    return f'{name}[{self.visit(index)}]'
        # A low table address can also be a length or a flag in a different
        # expression. Mark just the base operand of this byte address.
        base = expr
        while isinstance(base, ast.BinaryOp) and base.op in ('+', '-'):
            base = base.left
        if isinstance(base, ast.Constant):
            self.bases.add(base)
        return f'mem{bits}[{self.visit(expr)}]'

    def visit_UnaryOp(self, node):
        if node.op == '*':
            field = self._memory(node.expr)
            if field:
                return field
        if node.op in ('p++', 'p--') and isinstance(node.expr, ast.UnaryOp) and node.expr.op == '*':
            field = self._memory(node.expr.expr)
            if field:
                return field + node.op[1:]
        return super().visit_UnaryOp(node)

    def visit_Decl(self, node, no_type=False):
        if isinstance(node.type, ast.PtrDecl) and isinstance(node.type.type, ast.FuncDecl):
            # Show the selected callback once, without the integer-to-function
            # cast used by the machine fragment for the table entry.
            if isinstance(node.init, ast.Cast) and isinstance(node.init.to_type.type, ast.PtrDecl):
                node.init = node.init.expr
                if isinstance(node.init, ast.Cast) and _type(node.init.to_type.type) == 'uintptr_t':
                    node.init = node.init.expr
        return super().visit_Decl(node, no_type)

    def visit_ArrayRef(self, node):
        if isinstance(node.name, ast.Cast):
            field = self._memory(node.name)
            if field and field.startswith('state.') and '[' not in field:
                return f'{field}[{self.visit(node.subscript)}]'
        return super().visit_ArrayRef(node)

    def visit_If(self, node):
        # A braced body also prevents a nested else from looking like a sibling.
        text = f'if ({self.visit(node.cond)}) ' + self.visit(node.iftrue).lstrip()
        if node.iffalse:
            text = text.rstrip() + ' else ' + self.visit(node.iffalse).lstrip()
        return text

    def visit_BinaryOp(self, node):
        # Keep the same grouping across pycparser releases. Make the operands
        # of masks, shifts and mixed boolean tests explicit, even if stronger.
        grouped = node.op in ('&', '|', '^', '<<', '>>', '&&', '||')

        def part(expr, right=False):
            if node.op not in ('+', '-') and _number(expr) is not None:
                return expr.value  # A literal mask is never an address.
            value = self.visit(expr)
            if isinstance(expr, ast.BinaryOp):
                if grouped:
                    parens = node.op != expr.op or node.op in ('<<', '>>')
                else:
                    parens = self.precedence_map[expr.op] < self.precedence_map[node.op] + int(right)
                return f'({value})' if parens else value
            if isinstance(expr, (ast.Assignment, ast.TernaryOp, ast.ExprList)):
                return f'({value})'
            return value

        left, right = part(node.left), part(node.right, True)
        if node.op in ('&&', '||') and len(left) + len(right) + self.indent_level > 92:
            return f'{left} {node.op}\n' + self._make_indent() + '    ' + right
        return f'{left} {node.op} {right}'

    def visit_TernaryOp(self, node):
        def branch(expr):
            value = self.visit(expr)
            return f'({value})' if isinstance(expr, (ast.Assignment, ast.TernaryOp, ast.ExprList)) else value

        cond, yes, no = map(branch, (node.cond, node.iftrue, node.iffalse))
        sep = '\n' + self._make_indent() + '    ' if len(cond + yes + no) > 80 else ' '
        return f'{cond}{sep}? {yes}{sep}: {no}'

    def visit_Cast(self, node):
        field = self._memory(node)
        return '&' + field if field else super().visit_Cast(node)

    def visit_Constant(self, node):
        number = _number(node)
        explicit = node.value.lower().startswith('0x') and number is not None and (
            number >= 65536 or hex(number) in self.annotations or hex(number) in self.aliases)
        if number is not None and (node in self.bases or explicit):
            name = self._field(number, 'base')
            if name:
                return '&' + name
        return node.value

    def visit_IdentifierType(self, node):
        text = super().visit_IdentifierType(node)
        return re.sub(r'\b(u?)int(8|16|32|64)_t\b', lambda m: (m[1] or 'i') + m[2], text)

    def rename(self, node):
        # The parser returns a private tree. Rename declarations and references
        # together. Never edit a numeric constant or a substring of a symbol.
        bodies = ()
        if isinstance(node, ast.If):
            bodies = ('iftrue', 'iffalse')
        elif isinstance(node, (ast.While, ast.DoWhile, ast.For)):
            bodies = ('stmt',)
        for attr in bodies:
            stmt = getattr(node, attr)
            if stmt and not isinstance(stmt, ast.Compound) and not (attr == 'iffalse' and isinstance(stmt, ast.If)):
                setattr(node, attr, ast.Compound([stmt]))
        if isinstance(node, ast.Decl):
            func_ptr = isinstance(node.type, ast.PtrDecl) and isinstance(node.type.type, ast.FuncDecl)
            if func_ptr or isinstance(node.type, ast.FuncDecl):
                i = node.coord.line - self.offset - 2
                for note in declaration_notes(self.lines, i):
                    self.calls.append((node.name, self.aliases.get(node.name, node.name),
                                       note['behavior'].strip(), note['ref'], self.explanations.get(node.name)))
        if isinstance(node, (ast.ID, ast.Decl, ast.TypeDecl, ast.Enumerator)):
            attr = 'declname' if isinstance(node, ast.TypeDecl) else 'name'
            name = getattr(node, attr)
            if name:
                self.used.add(name)
                setattr(node, attr, self.aliases.get(name, name))
        for _, child in node.children():
            self.rename(child)


def display(code, types, key, names, *, hints=None):
    roots, offset = parse_fragment(code, types)
    writer = _DisplayC(names, key, code, offset)
    body = []
    for node in roots:
        writer.rename(node)
        if isinstance(node, ast.Decl) and isinstance(node.type, ast.FuncDecl):
            continue  # The prototype is now a row with an ASM citation.
        if isinstance(node, ast.Typedef) and node.name in WIDTH and _type(node.type) in WIDTH:
            continue
        if isinstance(node, ast.FuncDef) and node.decl.name == 'atlas_fragment':
            body.extend(writer._generate_stmt(stmt) for stmt in node.body.block_items or [])
        else:
            body.append(writer._generate_stmt(node))
    used = writer.used
    expected = writer.aliases.keys() | writer.annotations.keys()
    require(expected <= used, f'{key}: unused names {sorted(expected-used)}')
    call_names = {x[0] for x in writer.calls}
    require(writer.explanations.keys() <= call_names, f'{key}: unknown calls {sorted(writer.explanations.keys()-call_names)}')
    for group in (used - writer.fields.keys(), writer.fields.keys()):
        labels = [writer.fields[k][0] if k in writer.fields else writer.aliases.get(k, k) for k in group]
        duplicates = sorted(name for name, count in Counter(labels).items() if count > 1)
        require(not duplicates, f'{key}: ambiguous display names {duplicates}')
    text = ''.join(body).strip()
    text = re.sub(r'\n *\{\n', ' {\n', text)
    text = re.sub(r'\n\n+(?= *\})', '\n', text)
    text = re.sub(r'\n{3,}', '\n\n', text)
    if hints is not None:
        # A caller may legitimately see only registers or a raw address. Offer
        # the author a short list to inspect instead of requiring a guess.
        unnamed = sorted(set(re.findall(r'\bmem(?:8|16|32|64)\[(0x[0-9a-fA-F]+)', text)))
        short = sorted(k for k in used if len(k) == 1 and k.islower())
        opaque = sorted(k for k in call_names if re.fullmatch(r'(?:call_|FUN_(?:ram_)?|f)[0-9a-fA-F]{4,}', k))
        advice = {'addresses': unnamed[:12], 'short_names': short[:12] if len(short) > 2 else [],
                  'calls': opaque[:12]}
        if any(advice.values()):
            hints[key] = {k: v for k, v in advice.items() if v}
    return Display(text, writer.fields, writer.calls)
