import struct
from pathlib import Path
from atlas_re.common import digest, read_json, write_json

BASE = 4096
CODE = bytes.fromhex('0100a0e31eff2fe1')


def validate_schema(name, instance):
    from jsonschema import Draft202012Validator
    from atlas_re.common import RESOURCES
    schema = read_json(RESOURCES/(name+'.schema.json'))
    Draft202012Validator.check_schema(schema)
    Draft202012Validator(schema).validate(instance)


def elf():
    ident = b'\x7fELF\x01\x01\x01' + b'\x00' * 9
    header = ident + struct.pack('<HHIIIIIHHHHHH', 2, 40, 1, BASE, 52, 0, 0x5000000, 52, 32, 1, 40, 0, 0)
    segment = struct.pack('<IIIIIIII', 1, BASE, BASE, BASE, len(CODE), len(CODE), 5, BASE)
    return (header + segment).ljust(BASE, b'\x00') + CODE


def export_for(work, binary, mid='m000'):
    work = Path(work); ev = work / 'evidence'; ev.mkdir(exist_ok=True)
    c = '// module: ' + mid + '; entry: 0x1000; function: get_one\nunsigned get_one(void) {\n    return 1;\n}\n'
    asm = '// module: ' + mid + '; entry: 0x1000; function: get_one\n0x1000: 0100a0e3  mov r0, #1\n0x1004: 1eff2fe1  bx lr\n'
    files = {f'{mid}_fn_1000.c': c, f'{mid}_fn_1000.asm': asm}
    evidence = {}
    for name, text in files.items():
        (ev / name).write_text(text)
        evidence[name] = {'module': mid, 'address': '0x1000', 'sha256': digest(text.encode()), 'lines': len(text.splitlines())}
    result = {'schema_version': 1, 'source_sha256': digest(Path(binary).read_bytes()), 'modules': {mid: {
        'sha256': digest(Path(binary).read_bytes()), 'size': Path(binary).stat().st_size, 'binary': str(binary),
        'language': 'ARM:LE:32:v7', 'base': BASE, 'endian': 'little', 'load_status': 'header_defined',
        'regions': [{'start': BASE, 'end': BASE+len(CODE), 'initialized': True, 'kind': 'unknown'}],
        'backed': [{'start': BASE, 'end': BASE+len(CODE), 'file_offset': BASE, 'sha256': digest(CODE)}],
        'functions': {'0x1000': {'name': 'get_one', 'ranges': [[BASE, BASE+len(CODE)]]}}}}, 'evidence': evidence}
    write_json(work / 'ghidra-export.json', result)
    return result


def mov_one(case, steps):
    """Stub the emulator only. The real planner, archive and comparison still run."""
    assert steps >= 1
    observed = dict(registers={'r0': 1}, memory={}, events=[])
    return dict(case, status='PASSED' if case['expect']['registers'] else 'OBSERVED',
                trace=['0x1000'], stop='0x1004', observed=observed, event_steps=[], barriers=[])


def unknown():
    return {'status': 'not_found', 'scope': 'Синтетический модуль не содержит SSD-логики.', 'summary': [],
            'logic': '', 'proofs': [], 'constants': [], 'structs': [], 'unknowns': ['Реализация не найдена.']}


def sample():
    c, asm = 'm000_fn_1000.c#L2-L4', 'm000_fn_1000.asm#L2-L3'
    return {'status': 'verified', 'scope': 'Только синтетическая функция get_one.',
            'summary': ['Возвращает 1.', 'Аргументов нет.', 'Память не изменяется.'],
            'logic': 'unsigned get_one(void) { return 1; }',
            'proofs': [{'claim': 'Возврат константы', 'module': 'm000', 'address': '0x1000', 'function': 'get_one', 'evidence': [c, asm]}],
            'constants': [{'name': 'gc_fixture_return', 'value': 1, 'unit': 'count', 'status': 'verified',
                           'origin': 'dataflow', 'module': 'm000', 'address': '0x1000', 'evidence': [c, asm]}],
            'structs': [], 'unknowns': []}


def make_verdict(draft, export):
    from atlas_re.common import canonical
    from atlas_re.model import claims
    return {'draft_sha256': digest(canonical(draft)), 'export_sha256': digest(canonical(export)),
            'reviews': [{'id': key, 'status': item['status'], 'dataflow_checked': item['status'] == 'verified',
                         'reason': 'Synthetic smoke fixture.',
                         'evidence': [r for p in item.get('proofs', []) for r in p['evidence'] if '.asm#' in r]
                         or [r for r in item.get('evidence', []) if '.asm#' in r]}
                        for key, item in claims(draft).items()]}
