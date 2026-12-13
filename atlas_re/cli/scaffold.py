"""Create a registered reader and its synthetic tests in a source checkout."""
import ast
import fcntl
import keyword
import os
from pathlib import Path
import re
from string import Template
from tempfile import NamedTemporaryFile


_PACKAGE = """def size(data, start):
    if start + HEADER.size <= len(data):
        return HEADER.size + HEADER.unpack_from(data, start)[2]


READER = Format('{name}', parse, (Framing(MAGIC, 0, size),))"""

_PACKAGE_TEST = """
    def test_inside_unknown_file(self):
        from atlas_re.decoders.framing import embedded_updates

        wrapper = b'outer' + example(2) + b'end'
        self.assertEqual(embedded_updates(wrapper, builtins()), [(5, len(wrapper) - 3)])"""

_SECTION_TEST = """
    def test_requires_matching_parent(self):
        self.assertIsNone(builtins().identify(example(1)))"""


def _render(root, name, section, raw):
    def template(key, **params):
        src = root / 'examples' / 'decoder' / (key + '.py.in')
        return Template(src.read_text()).substitute(name=name, **params).rstrip() + '\n'

    if raw:
        return template('raw'), template('test_raw')
    if section:
        registration = f"READER = SectionFormat('{name}', ('{section}',), parse)"
        context = f", section=Section('{section}', '0' * 64, 'untested_span', 0x100, {{}}, {{}})"
        return (template('reader', imports='Layout, SectionFormat', parameter=', section',
                         registration=registration),
                template('test_reader', imports=', Section', argument=context, extra=_SECTION_TEST))
    return (template('reader', imports='Format, Framing, Layout', parameter='', registration=_PACKAGE.format(name=name)),
            template('test_reader', imports='', argument='', extra=_PACKAGE_TEST))


def _registered(directory, name):
    # Avoid importing Capstone, Python plugins or code from a half-edited checkout.
    for module in directory.glob('*.py'):
        try:
            tree = ast.parse(module.read_bytes(), filename=str(module))
        except SyntaxError as exc:
            raise ValueError(f'fix {module.name} line {exc.lineno} before adding another reader') from exc
        for node in ast.walk(tree):
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                    and node.func.id in ('Decoder', 'Format', 'SectionFormat') and node.args
                    and isinstance(node.args[0], ast.Constant) and node.args[0].value == name):
                return True
    return False


def _register(registry, name):
    symbol = name.upper() + '_READER'
    before = registry.read_bytes()
    source = before.decode()
    newline = '\r\n' if '\r\n' in source else '\n'
    imports = newline * 2 + '__all__ = '
    formats = 'FORMATS = (' + newline
    if source.count(imports) != 1 or source.count(formats) != 1 or re.search(rf'\b{symbol}\b', source):
        raise ValueError('unexpected decoder registry, check atlas_re/decoders/__init__.py')
    source = source.replace(imports, f'{newline}from .{name} import READER as {symbol}' + imports)
    source = source.replace(formats, formats + f'    {symbol},' + newline)
    return before, source.encode()


def create_reader(name, section=None, *, raw=False, root=None):
    if raw and section is not None:
        raise ValueError('choose either a raw program or a section reader')
    if not re.fullmatch('[a-z][a-z0-9_]{0,31}', name) or keyword.iskeyword(name):
        raise ValueError('use a lowercase Python module name, up to 32 letters, digits or underscores')
    if section is not None and not re.fullmatch('[a-z][a-z0-9_]{0,63}', section):
        raise ValueError('expected a parent container ID from inspect')
    root = root or Path(__file__).resolve().parents[2]
    modules = root / 'atlas_re' / 'decoders'
    registry = modules / '__init__.py'
    tests = root / 'tests' / 'decoders'
    if (not (root / 'examples/decoder/reader.py.in').is_file() or not tests.is_dir()
            or not registry.is_file() or any(p.is_symlink() for p in (tests.parent, tests, modules.parent, modules, registry))):
        raise ValueError('new-decoder requires a writable source checkout without redirected targets')
    reader = modules / (name + '.py')
    test = tests / f'test_decoder_{name}.py'
    # Lock the directory across atomic registry replacement and create files exclusively.
    fd = os.open(modules, os.O_DIRECTORY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        if (reader.exists() or test.exists() or (modules / name).exists()
                or name in ('demo', 'family', 'labimage', 'builtins') or _registered(modules, name)):
            raise ValueError(f'decoder or test name already in use: {name}')
        contents = _render(root, name, section, raw)
        before, after = _register(registry, name)
        files = list(zip((reader, test), contents))
        for path, data in [*files, (registry, after)]:
            compile(data, str(path), 'exec')
        created = []
        try:
            for path, data in files:
                with path.open('x') as stream:
                    created.append(path)
                    stream.write(data)
            with NamedTemporaryFile(dir=modules, delete=False) as tmp:
                staged = Path(tmp.name)
                created.append(staged)
                tmp.write(after)
            staged.chmod(registry.stat().st_mode & 0o777)
            if registry.read_bytes() != before:
                raise ValueError('decoder registry changed during generation, please retry')
            staged.replace(registry)
        except BaseException:
            for path in reversed(created):
                path.unlink(missing_ok=True)
            raise
    finally:
        os.close(fd)
    kind = 'raw' if raw else 'section' if section else 'structural'
    return dict(status='CREATED', id=name, kind=kind,
                files=[str(p.relative_to(root)) for p in (reader, test, registry)],
                check='./run.py check --quick ' + test.name,
                next='Replace the example signature, field checks and synthetic fixtures before submitting.')
