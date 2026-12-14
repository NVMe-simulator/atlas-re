import argparse
import importlib.util
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from .common import SUBSYSTEMS, read_json
from .workflow.state import lifecycle_lock


def module_override(value):
    try:
        module, rest = value.split(':', 1)
        isa, base_text = rest.rsplit(':', 1)
        base = int(base_text, 0)
        if not re.fullmatch(r'm[0-9]{3,}', module) or not isa or base < 0:
            raise ValueError
        return module, isa, base
    except ValueError:
        raise argparse.ArgumentTypeError('expected MODULE:ISA:BASE') from None


def options(args):
    opts = {}
    if args.sha256:
        if not re.fullmatch('[0-9a-fA-F]{64}', args.sha256):
            raise ValueError('--sha256 requires a 64-digit hexadecimal digest')
        opts['expected_sha256'] = args.sha256.lower()
    if getattr(args, 'full_survey', False):
        opts['full_survey'] = True
    for key in ('function_budget', 'time_budget_minutes'):
        value = getattr(args, key, None)
        if value is not None:
            opts[key] = value
    if bool(args.isa) != (args.base is not None):
        opts['hint'] = dict(isa=args.isa, base=args.base, endian=args.endian)
    if args.entry is not None and not args.isa:
        raise ValueError('--entry requires --isa')
    if args.isa and args.base is not None:
        opts['override'] = dict(isa=args.isa, base=args.base, endian=args.endian, entry=args.entry)
    if args.module_override:
        if args.isa:
            raise ValueError('use global or per-module overrides')
        overrides = {}
        for module, isa, base in args.module_override:
            if module in overrides:
                raise ValueError('duplicate module override: ' + module)
            overrides[module] = dict(isa=isa, base=base, endian=args.endian)
        opts['module_overrides'] = overrides
    if args.decoded:
        opts['decoded'] = str(Path(args.decoded).resolve(strict=True))
    if getattr(args, 'decoded_dir', None):
        folder = Path(args.decoded_dir)
        if folder.is_symlink() or not folder.is_dir():
            raise ValueError('expected a directory created by extract --targets')
        opts['decoded_dir'] = str(folder.resolve(strict=True))
    if args.member:
        if not (args.decoded or args.decoder):
            raise ValueError('--member requires --decoded or --decoder')
        if not re.fullmatch(r'm[0-9]{3,}|[0-9a-f]{64}', args.member):
            raise ValueError('--member expects an artifact id or SHA-256 from inspect')
        opts['decode_member'] = args.member
    if args.key_file and not args.decoder:
        raise ValueError('--key-file requires --decoder')
    if args.decoder:
        command = [str(Path(args.decoder).resolve(strict=True))]
        if args.key_file:
            command.append(str(Path(args.key_file).resolve(strict=True)))
        opts['decoder'] = command
    return opts


def ghidra_dir():
    if os.getenv('ATLAS_NATIVE') == '0':
        return None
    for value in (os.getenv('GHIDRA_INSTALL_DIR'), '/opt/ghidra'):
        if value:
            props = Path(value) / 'Ghidra/application.properties'
            if props.is_file() and re.search(r'^application.version=12\.2$', props.read_text(), re.M):
                return str(Path(value).resolve())
    return None


def _installed_reader(args):
    """A pip install has readers and their dependencies, but no Compose project."""
    passive = args.command in ('inspect', 'extract', 'compare') or (
        args.command == 'batch' and args.inspect_only)
    return (passive and not getattr(args, 'decoder', None)
            and os.getenv('ATLAS_NATIVE') is None and not os.getenv('ATLAS_IMAGE')
            and not (Path(__file__).resolve().parents[1] / 'docker-compose.yml').is_file())


def docker_entry(argv):
    cwd = Path.cwd()
    if not (cwd / 'docker-compose.yml').is_file():
        raise ValueError('run the Docker backend from the atlas-re checkout')
    mapped = []
    for arg in argv:
        if Path(arg).is_absolute():
            try:
                arg = '/repo/' + Path(arg).relative_to(cwd).as_posix()
            except ValueError:
                raise ValueError('Docker input/output paths must be in the mounted checkout: ' + arg) from None
        mapped.append(arg)
    running = subprocess.run(['docker', 'compose', 'ps', '--status', 'running', '-q', 'atlas'],
                             check=True, stdout=subprocess.PIPE, text=True)
    if not running.stdout.strip():
        subprocess.run(['docker', 'compose', 'up', '--build', '-d', 'atlas'], check=True, stdout=sys.stderr)
    return subprocess.call(['docker', 'compose', 'exec', '-T', 'atlas', 'atlas-re', *mapped])


def source_options(p):
    p.add_argument('source', metavar='SOURCE', help='update file, raw bank, bank directory of one release or HTTP(S) URL')
    p.add_argument('--sha256', help='require this input digest before unpacking')
    mapping = p.add_argument_group('optional mapping hints')
    mapping.add_argument('--isa', help='architecture or Ghidra language, e.g. ARM:LE:32:v7')
    mapping.add_argument('--base', type=lambda v: int(v, 0), help='load address, decimal or 0x...')
    mapping.add_argument('--entry', type=lambda v: int(v, 0), help='entry address for an explicit map')
    mapping.add_argument('--endian', choices=['little', 'big'], default='little')
    mapping.add_argument('--module-override', type=module_override, action='append', metavar='ID:ISA:BASE')
    decoder = p.add_mutually_exclusive_group()
    decoder.add_argument('--decoded', help='user-supplied decoded payload')
    decoder.add_argument('--decoded-dir', help='directory from extract --targets with results in decoded/')
    decoder.add_argument('--decoder', help='trusted local executable taking INPUT OUTPUT [KEY_FILE]')
    p.add_argument('--member', help='decode this exact artifact id or SHA-256 from inspect (default m000)')
    p.add_argument('--key-file', help='optional local input to the trusted decoder')


def decompile_count(value):
    if value == 'all':
        return value
    if not re.fullmatch('[0-9]+', value):
        raise argparse.ArgumentTypeError('expected a nonnegative function count or all')
    return int(value)


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    parser = argparse.ArgumentParser(
        prog='atlas-re', usage='%(prog)s [scan] SOURCE [--out NEW_DIR] [options]\n       %(prog)s COMMAND [options]',
        description='Analyze an SSD update locally and build a portable simulator dossier.',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""From a checkout
  ./run.py doctor
  ./run.py examples/fixture.elf --out devices/demo --require-code
  ./run.py validate devices/demo
  ./run.py refresh devices/demo --out devices/demo_updated
  ./run.py validate devices/my_ssd --to-results
  ./run.py lookup devices/demo m000 0x1000 --size 8
  ./run.py check --example

Use "atlas-re scan --help" for input options. The agent workflow is in SKILL.md.""")
    sub = parser.add_subparsers(prog=parser.prog, dest='command', required=True, metavar='COMMAND')
    sub.add_parser('doctor', help='check the local runtime without downloading or building anything')
    new = sub.add_parser('new-decoder', help='create and register a reader with tests in this checkout')
    new.add_argument('name', help='unique lowercase Python identifier')
    form = new.add_mutually_exclusive_group()
    form.add_argument('--section', metavar='CONTAINER', help='parse only members of this parent container')
    form.add_argument('--raw', action='store_true', help='infer a program map with a synthetic ARM example')
    check = sub.add_parser('check', help='test this checkout and its decoder example without any firmware input')
    selection = check.add_mutually_exclusive_group()
    selection.add_argument('--quick', nargs='?', const='test*.py', metavar='GLOB',
                           help='run profile and unit checks only, optionally filtering test filenames')
    selection.add_argument('--example', action='store_true', help='only exercise the contributor example with Ghidra')
    inspect = sub.add_parser('inspect', help='show the artifact tree and candidate maps without starting Ghidra')
    inspect.add_argument('--summary', action='store_true', help='brief terminal report with next steps instead of JSON')
    compare = sub.add_parser('compare', help='compare two updates or the ASM of two dossier directories')
    compare.add_argument('source', metavar='LEFT')
    compare.add_argument('other', metavar='RIGHT')
    compare.add_argument('--left-member', help='id or SHA-256 from inspect, default single manifest payload or m000')
    compare.add_argument('--right-member', help='id or SHA-256 from inspect, default single manifest payload or m000')
    compare.add_argument('--find-shared', action='store_true',
                         help='locate shared bytes even at different offsets (up to 16 MiB per side)')
    focus = compare.add_mutually_exclusive_group()
    focus.add_argument('--claim', metavar='ID', help='compare the functions cited by this left dossier claim')
    focus.add_argument('--function', nargs=2, metavar=('MODULE', 'ENTRY'),
                       help='find matches for one left dossier function, e.g. m000 0x1000')
    compare.add_argument('--limit', type=int, help='maximum function rows for dossiers (0..200, default 20 or 200 for claims)')
    compare.add_argument('--require-same-code', action='store_true',
                         help='exit 3 unless both full dossiers have the same archived instruction and call catalog')
    extract = sub.add_parser('extract', help='export artifacts identified by inspect without running Ghidra')
    extract.add_argument('source')
    selection = extract.add_mutually_exclusive_group(required=True)
    selection.add_argument('--member', help='artifact id or SHA-256 from inspect')
    selection.add_argument('--targets', action='store_true', help='export every unresolved target and targets.json')
    extract.add_argument('--offset', type=lambda v: int(v, 0),
                         help='byte offset within the selected artifact (decimal or 0x...)')
    extract.add_argument('--size', type=lambda v: int(v, 0), help='bytes to copy, default through end of artifact')
    extract.add_argument('--out', required=True, type=Path, help='new file for --member or new directory for --targets')
    extract.add_argument('--sha256', help='expected SHA-256 of the outer package')
    scan = sub.add_parser('scan', help='analyze a file, bank directory or URL with Ghidra (default command)')
    scan.add_argument('--summary', action='store_true', help='show a short report and next steps instead of JSON')
    scan.add_argument('--progress', action=argparse.BooleanOptionalAction,
                      help='report stages and module numbers on stderr (default when stderr is a terminal)')
    tests = scan.add_mutually_exclusive_group()
    tests.add_argument('--include-tests', type=Path, help='archive JSON experiments and the tables they require')
    reuse = 'copy experiments from a checked dossier if code and tables match at the same addresses'
    tests.add_argument('--reuse-tests', type=Path, metavar='DOSSIER', help=reuse)
    batch = sub.add_parser('batch', help='process a directory once per SHA-256, with a resumable batch.json')
    batch.add_argument('directory', type=Path)
    batch.add_argument('--out', required=True, type=Path, help='new directory or previous output for --resume')
    batch.add_argument('--match', default='*', help='filename pattern, e.g. "*.cab" (nonrecursive)')
    batch.add_argument('--resume', action='store_true', help='validate and reuse previous folders in this batch')
    batch.add_argument('--baseline', type=Path, help='compare with a prior batch.json, exit 3 on lost inputs or coverage')
    batch.add_argument('--inspect-only', action='store_true', help='save inspect.json per input without running Ghidra')
    for action in (scan, batch):
        action.add_argument('--decompile', type=decompile_count, default=12, metavar='N|all',
                            help='C listings per module (default 12, 0 for assembly only)')
        action.add_argument('--require-code', action='store_true', help='exit 2 if any output lacks ASM')
        action.add_argument('--require-firmware', action='store_true',
                            help='exit 2 if any output lacks ASM outside the known boot loaders')
    p = sub.add_parser('prepare', help='start or resume the shared agent session')
    for action in (inspect, scan, p):
        source_options(action)
    for action in (scan, p):
        action.add_argument('--out', metavar='NEW_DIR', help='publish into a new directory (default devices/<name>)')
        action.add_argument('--model-name', help='optional SSD model label')
        action.add_argument('--controller', help='optional controller label')
    p.add_argument('--full-survey', action='store_true', help='require observations for every recognized function')
    p.add_argument('--function-budget', type=int, help='optional positive limit on distinct functions per subsystem')
    p.add_argument('--time-budget-minutes', type=int, help='advisory session duration in minutes (new runs default to 60)')
    ps = sub.add_parser('pass')
    ps.add_argument('--begin', required=True)
    ps.add_argument('--with-leads', action='store_true', help='include optional ranked starting points')
    cp = sub.add_parser('check-pass')
    cp.add_argument('--subsystem', required=True)
    record = sub.add_parser('record-pass', help='save a role response and check its evidence')
    record.add_argument('--subsystem', choices=(*SUBSYSTEMS, 'other', 'inventory'), required=True)
    record.add_argument('--result', required=True, help='response JSON file, or - for stdin')
    survey = sub.add_parser('survey', help='inspect the next batch of recognized functions')
    survey.add_argument('--record', type=Path)
    survey.add_argument('--page-size', type=int, default=8)
    queue_commands = [survey]
    for action in ('next-candidate', 'record-trace', 'amend-trace', 'synthesize'):
        q = sub.add_parser(action)
        q.add_argument('--subsystem', required=True, choices=(*SUBSYSTEMS, 'other'))
        if action in ('record-trace', 'amend-trace'):
            q.add_argument('--trace-file', required=True, type=Path)
        if action == 'synthesize':
            q.add_argument('--offset', type=int, default=0)
            q.add_argument('--limit', type=int, default=12)
        queue_commands.append(q)
    rm = sub.add_parser('remap')
    rm.add_argument('--module', required=True)
    rm_src = rm.add_mutually_exclusive_group(required=True)
    rm_src.add_argument('--hypothesis')
    rm_src.add_argument('--hypothesis-file', type=Path)
    plan = sub.add_parser('resume-plan', help='show the current pass or the next review action')
    restore = sub.add_parser('restore-worker', help='restore Ghidra in READY, FROZEN or REVISING')
    restore.add_argument('--legacy-project', type=Path, help='saved Ghidra directory for snapshots predating checkpoints')
    rv = sub.add_parser('revise')
    rv.add_argument('--review', required=True)
    m = sub.add_parser('mcp')
    g = m.add_mutually_exclusive_group()
    g.add_argument('--readonly', action='store_true')
    g.add_argument('--loader', action='store_true')
    f = sub.add_parser('freeze')
    f.add_argument('--allow-limited', action='store_true', help='record incomplete search and freeze explicitly')
    page = sub.add_parser('review-page', help='start or resume independent review in small scopes')
    page.add_argument('--limit', type=int, help='claims per new scope within a section (default 12)')
    decision = sub.add_parser('record-review', help='validate a page verdict and return the next scope')
    decision.add_argument('--result', required=True, help='scoped verdict JSON file, or - for stdin')
    end = sub.add_parser('finalize')
    end.add_argument('--out', required=True)
    group = end.add_mutually_exclusive_group(required=True)
    group.add_argument('--review')
    group.add_argument('--blocked', action='store_true')
    server = sub.add_parser('loader-server')
    ab = sub.add_parser('abort')
    for cmd in (p, ps, cp, record, rm, rv, plan, restore, m, f, page, decision, end, ab, server, *queue_commands):
        cmd.add_argument('--state', default='.atlas-re/current', type=Path)
    sub.add_parser('decoders', help='list registered file transforms and structural parsers')
    run_replay = sub.add_parser('replay', help='check a dossier and rerun its pinned behavior test without the source')
    run_replay.add_argument('folder', type=Path)
    experiment = run_replay.add_mutually_exclusive_group()
    experiment.add_argument('--template', nargs=3, metavar=('MODULE', 'ENTRY', 'END'),
                            help='create a JSON experiment for a half-open ASM interval')
    experiment.add_argument('--cases', type=Path,
                            help='run an experiment JSON file or a directory of JSON files')
    experiment.add_argument('--reuse-tests', type=Path, metavar='DOSSIER', help=reuse)
    experiment.add_argument('--recorded', action='store_true',
                            help='read archived instruction results without starting the emulator')
    model_io = run_replay.add_mutually_exclusive_group()
    model_io.add_argument('--model-inputs', action='store_true',
                          help='emit synthetic inputs and requested outputs without answers')
    model_io.add_argument('--check-model', metavar='RESULTS', type=Path,
                          help='compare simulator results in JSON with an instruction replay')
    run_replay.add_argument('--out', type=Path, help='save input cases and successful instruction traces in a new copy')
    run_replay.add_argument('--helper', nargs=2, action='append', metavar=('[MODULE:]ENTRY', 'END'),
                            help='with --template, allow another archived range such as m003:0x1000 0x1010')
    run_replay.add_argument('--table', nargs=2, action='append', metavar=('[MODULE:]ADDRESS', 'BYTES'),
                            help='with --template, pin a read-only table to an archived bank (repeatable)')
    replay = sub.add_parser('export-replay', help='package a bounded simulator replay for a pinned update')
    replay.add_argument('source')
    replay.add_argument('--test', action='store_true', help='also run the registered model before publishing')
    replay.add_argument('--out', required=True, type=Path)
    replay.add_argument('--base-dossier', type=Path, help='augment a copy of an existing reviewed dossier')
    refresh = sub.add_parser('refresh', help='rebuild a clean dossier from saved evidence without the firmware or Ghidra')
    refresh.add_argument('folder', type=Path)
    refresh.add_argument('--out', required=True, type=Path, help='new, separate output directory')
    refresh.add_argument('--names', type=Path, help='optional JSON symbol names for the Markdown view')
    refresh.add_argument('--unpack', action='store_true', help='write individual files for uncited listings')
    v = sub.add_parser('validate', help='check the integrity and schema of a published dossier')
    v.add_argument('folder')
    destination = v.add_mutually_exclusive_group()
    destination.add_argument('--export', dest='export_path')
    destination.add_argument('--to-results', nargs='?', type=Path, const=Path('../atlas-results'),
                             metavar='REPO', help='copy a verified dossier to a separate atlas-results checkout '
                             '(default ../atlas-results), without committing or pushing')
    sectors = sub.add_parser('check-sectors', help='test a candidate SK hynix image against tags saved in a dossier')
    sectors.add_argument('folder')
    sectors.add_argument('candidate', type=Path, help='logical bytes of one section or a range of sectors')
    sectors.add_argument('--member', required=True, help='hynix_sectors artifact ID or SHA-256')
    sectors.add_argument('--start-sector', type=lambda v: int(v, 0), help='first sector of a partial image (zero based)')
    q = sub.add_parser('lookup', help='read archived instructions, static bytes or transport fields')
    q.add_argument('folder')
    q.add_argument('module')
    q.add_argument('address', type=lambda v: int(v, 0))
    q.add_argument('--file-offset', action='store_true',
                   help='interpret MODULE ADDRESS as artifact ID and file offset, find all mapped VAs')
    q.add_argument('--size', default=16, type=int, help='number of bytes at each address (1..256)')
    if argv and argv[0] not in ('-h', '--help') and argv[0] not in sub.choices:
        argv.insert(0, 'scan')
    if not argv:
        parser.print_help()
        return 2
    a = parser.parse_args(argv)
    try:
        if a.command == 'scan' and a.progress is None:
            a.progress = sys.stderr.isatty()
        if a.command == 'doctor':
            from .cli.doctor import diagnose
            ghidra = ghidra_dir()
            report = diagnose(ghidra, isolated=os.getenv('ATLAS_NATIVE') != '1' and not ghidra)
            print(json.dumps(report, indent=2))
            return int(report['status'] == 'ERROR')
        if a.command == 'replay' and a.out and (a.recorded or a.template):
            raise ValueError('use --out without --recorded and --template')
        if a.command == 'replay' and a.helper and not a.template:
            raise ValueError('--helper requires --template')
        if a.command == 'replay' and a.table and not a.template:
            raise ValueError('--table requires --template')
        if a.command == 'replay' and (a.model_inputs or a.check_model) and (a.out or a.template):
            raise ValueError('use --model-inputs or --check-model without --out and --template')
        if a.command == 'extract' and a.targets and (a.offset is not None or a.size is not None):
            raise ValueError('--offset and --size require --member')
        if a.command == 'new-decoder':
            from .cli.scaffold import create_reader
            print(json.dumps(create_reader(a.name, a.section, raw=a.raw), indent=2))
            return 0
        if a.command == 'check':
            from .cli.contributor import check_checkout
            return check_checkout(a, isolated=os.getenv('ATLAS_NATIVE') != '1' and not ghidra_dir())
        if a.command == 'validate' and a.to_results is not None:
            from .cli.contributor import copy_result
            print(json.dumps(copy_result(Path(a.folder), a.to_results), ensure_ascii=False))
            return 0
        if a.command == 'batch' and a.inspect_only and (a.require_code or a.require_firmware or a.decompile != 12):
            raise ValueError('--require-code, --require-firmware and --decompile need Ghidra, omit --inspect-only')
        if os.getenv('ATLAS_NATIVE') != '1' and not ghidra_dir():
            offline = a.command == 'replay' and a.recorded
            standalone = a.command in ('scan', 'batch', 'inspect', 'compare', 'extract', 'export-replay', 'replay') and not offline
            missing = ((offline or a.command in ('validate', 'refresh', 'lookup', 'decoders', 'check-sectors')) and not getattr(a, 'export_path', None)
                       and any(importlib.util.find_spec(m) is None for m in ('yaml', 'capstone', 'pycparser')))
            if (standalone and not _installed_reader(a)) or missing:
                from .cli.launcher import run_isolated
                return run_isolated(a)
        if a.command == 'loader-server':
            from .workflow.loader_server import serve
            serve(a.state)
            return 0
        if a.command == 'mcp':
            from .mcp_bridge import serve
            serve(a.state, a.readonly, a.loader)
            return 0
        if a.command == 'batch':
            from .cli.batch import batch as batch_folder
            local = ghidra_dir()
            result = batch_folder(a.directory, a.out, inspect_only=a.inspect_only, pattern=a.match, resume=a.resume,
                                  baseline=a.baseline, decompile=a.decompile,
                                  ghidra={'install_dir': local} if local else {})
        elif a.command == 'compare':
            from .cli.launcher import comparing_dossiers
            if comparing_dossiers(a):
                from .dossier.compare_dossiers import compare_dossiers
                result = compare_dossiers(a.source, a.other, claim=a.claim, function=a.function, limit=a.limit)
            else:
                from .cli.compare import compare_sources
                result = compare_sources(a.source, a.other, a.left_member, a.right_member, find_shared=a.find_shared)
        elif a.command == 'extract':
            from .scan import extract_member, extract_targets
            expected = a.sha256.lower() if a.sha256 else None
            if a.targets:
                result = extract_targets(a.source, a.out, expected_sha256=expected)
            else:
                result = extract_member(a.source, a.member, a.out, offset=a.offset or 0, size=a.size,
                                        expected_sha256=expected)
        elif a.command in ('scan', 'inspect'):
            local = ghidra_dir()
            from .scan import scan as scan_source, inspect_source
            opts = options(a)
            if a.command == 'inspect':
                result = inspect_source(a.source, opts)
                if a.summary:
                    from .cli.inspection_summary import summary
                    print(summary(result, installed=_installed_reader(a)))
                    return 0
            else:
                result = scan_source(a.source, a.out, opts, model=a.model_name, controller=a.controller,
                                     ghidra={'install_dir': local} if local else {}, decompile=a.decompile,
                                     include_tests=a.include_tests, reuse_tests=a.reuse_tests, progress=a.progress)
        elif a.command == 'decoders':
            from .decoders import builtins
            result = builtins().describe()
        elif a.command == 'check-sectors':
            from .cli.sector_check import check_sectors
            result = check_sectors(a.folder, a.member, a.candidate, a.start_sector)
        elif a.command == 'lookup':
            from .dossier.lookup import lookup
            result = lookup(a.folder, a.module, a.address, a.size, file_offset=a.file_offset)
        elif a.command == 'replay':
            if a.template:
                from .simulation.experiments import template
                result = template(a.folder, *a.template, helpers=a.helper or (), tables=a.table or ())
                print(json.dumps(result, indent=2, ensure_ascii=False))
                return 0
            if a.recorded:
                from .simulation.recording import recorded
                result = recorded(a.folder)
            elif a.cases or a.reuse_tests or a.out:
                from .simulation.experiments import experiment
                result = experiment(a.folder, a.cases, a.out, reuse_tests=a.reuse_tests)
            else:
                from .simulation.replay_runner import replay_dossier
                result = replay_dossier(a.folder)
            if a.model_inputs or a.check_model:
                from .simulation.model_vectors import compare_model, model_inputs, read_predictions
                if result['status'] in ('INCOMPLETE', 'MISMATCH'):
                    print(json.dumps(dict(status=result['status'], error='instruction replay failed, run replay alone')))
                    return 2
                result = model_inputs(result) if a.model_inputs else compare_model(result, read_predictions(a.check_model))
        elif a.command == 'export-replay':
            from .simulation.replay_bundle import export_replay
            result = export_replay(a.source, a.out, a.base_dossier, test=a.test)
        elif a.command == 'refresh':
            from .cli.contributor import refresh_dossier
            result = refresh_dossier(a.folder, a.out, names=a.names, unpack=a.unpack)
        elif a.command == 'validate':
            from .validator import validate
            result = validate(a.folder, read_json(a.export_path) if a.export_path else None)
        else:
            local = ghidra_dir()
            if not local and os.getenv('ATLAS_NATIVE') != '1':
                return docker_entry(argv)
            from .flow import abort, begin_pass, check_pass, finalize, freeze, prepare, remap, revise
            with lifecycle_lock(a.state):
                if a.command == 'prepare':
                    result = prepare(a.source, a.out, a.state, options(a), a.model_name, a.controller,
                                     {'install_dir': local} if local else {})
                elif a.command == 'survey':
                    from .workflow.survey import survey
                    result = survey(a.state, a.record, a.page_size)
                elif a.command in ('next-candidate', 'record-trace', 'amend-trace', 'synthesize'):
                    from .workflow.candidates import command
                    result = command(a.state, a.subsystem, a.command, getattr(a, 'trace_file', None),
                                     getattr(a, 'offset', 0), getattr(a, 'limit', 12))
                elif a.command == 'pass':
                    result = begin_pass(a.state, a.begin, with_leads=a.with_leads)
                elif a.command == 'check-pass':
                    result = check_pass(a.state, a.subsystem)
                elif a.command == 'record-pass':
                    from .workflow.pass_result import record_pass
                    payload = json.load(sys.stdin) if a.result == '-' else read_json(a.result)
                    result = record_pass(a.state, a.subsystem, payload)
                elif a.command == 'remap':
                    hyp = a.hypothesis_file.read_text(encoding='utf-8') if a.hypothesis_file else a.hypothesis
                    result = remap(a.state, a.module, hyp, {'install_dir': local} if local else {})
                elif a.command == 'resume-plan':
                    from .workflow.checkpoint import resume_plan
                    result = resume_plan(a.state)
                elif a.command == 'restore-worker':
                    from .workflow.checkpoint import restore_worker
                    result = restore_worker(a.state, a.legacy_project)
                elif a.command == 'revise':
                    result = revise(a.state, a.review)
                elif a.command == 'freeze':
                    result = freeze(a.state, allow_limited=a.allow_limited)
                elif a.command == 'review-page':
                    from .workflow.review_pages import review_page
                    result = review_page(a.state, a.limit)
                elif a.command == 'record-review':
                    from .workflow.review_pages import review_page
                    payload = json.load(sys.stdin) if a.result == '-' else read_json(a.result)
                    result = review_page(a.state, result=payload)
                elif a.command == 'abort':
                    result = abort(a.state)
                else:
                    result = finalize(a.state, a.out, a.review, a.blocked)
        if a.command == 'scan' and a.summary:
            from .cli.inspection_summary import scan_summary
            print(scan_summary(result, read_json(result['index'])))
        else:
            print(json.dumps(result, ensure_ascii=False))
        if a.command == 'compare' and a.require_same_code and not result['same_archived_code']:
            return 3
        if a.command == 'check-sectors' and result['result'] != 'match':
            return 2
        if a.command == 'replay' and result.get('status') in ('INCOMPLETE', 'MISMATCH'):
            return 2
        if a.command == 'batch':
            if result['totals']['errors']:
                return 1
            delta = result.get('comparison', {})
            if delta.get('missing_inputs') or delta.get('regressions'):
                return 3
            if a.require_code and result['totals']['with_asm'] != result['unique']:
                return 2
            if a.require_firmware and result['totals']['with_asm_outside_known_loaders'] != result['unique']:
                return 2
        if a.command == 'scan' and a.require_code and not result['validation']['asm_instructions']:
            return 2
        if a.command == 'scan' and a.require_firmware and not result['asm_outside_known_loaders']:
            return 2
        return 0
    except (ValueError, RuntimeError, OSError, TypeError, KeyError, subprocess.SubprocessError) as exc:
        print(json.dumps({'status': 'ERROR', 'error': str(exc)}, ensure_ascii=False))
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
