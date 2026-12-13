"""File transforms and bank parsers. Ghidra independently tests suggested maps."""
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
import hashlib
from pathlib import Path
import re

from ..common import IntegrityError
from ..mapping.load_map import normalize, region as region


def program_map(size, language, regions, entry_points, *, reason, pointer_targets=(), thumb_entries=()):
    """Build a checked Ghidra hypothesis for a Bank, using offsets within that bank.

    All entry addresses have their ISA mode bit cleared. Pass actual pointer
    destinations (from a validated structure) separately from other seeds.
    No caller-supplied flag can promote a hypothesis to a verified map.
    """
    if (type(size) is not int or size <= 0 or not isinstance(reason, str) or not reason.strip()
            or not isinstance(language, str) or not re.fullmatch(r'[^: ]+:(LE|BE):(16|24|32|64):[^: ]+', language)):
        raise ValueError('expected bank size, Ghidra language ID and placement evidence')
    isa, order, *_ = language.split(':')
    entries = list(entry_points)
    modes = list(thumb_entries)
    targets = list(pointer_targets)
    if (not entries or any(type(a) is not int for a in entries + modes + targets)
            or len(set(entries)) != len(entries) or not set(modes) <= set(entries)
            or modes and isa != 'ARM'):
        raise ValueError('invalid program entries or Thumb modes')
    if isa == 'ARM' and any(a & 1 for a in entries + targets):
        raise ValueError('clear ARM address bit 0 and use thumb_entries for mode')
    candidate = dict(language=language, isa=isa, endian='little' if order == 'LE' else 'big',
                     entry_points=entries, regions=list(regions), pointer_targets=sorted(set(targets)),
                     anchors=len(set(targets)), reason=reason, score=1.0)
    if isa == 'ARM':
        candidate['isa_mode'] = 'thumb' if entries[0] in modes else 'arm'
        candidate['entry_modes'] = {str(a): 'thumb' if a in modes else 'arm' for a in entries}
        if any(a % 4 for a in entries if a not in modes):
            raise ValueError('A32 entry is not word aligned')
    try:
        mapped = normalize(candidate, size)
    except (KeyError, TypeError) as exc:
        raise ValueError('invalid program region, use region(offset, size, va)') from exc
    for a in candidate['pointer_targets']:
        if not any('x' in r['permissions'] and r['va'] <= a < r['va']+r['file_size'] for r in mapped['regions']):
            raise ValueError('pointer target outside file-backed code')
    return mapped


@dataclass(frozen=True)
class Member:
    name: str                  # normalized output (not the transport filename)
    size: int
    sha256: str


@dataclass(frozen=True)
class Transform:
    """Version-independent decode with size and digest read from a package directory.

    The callback receives only the encoded extent and the declared output size.
    It must enforce this bound during decoding, including for compressed input.
    """
    size: int
    sha256: str
    decode: Callable[[bytes, int], bytes]


@dataclass(frozen=True)
class Part:
    """One original directory row in a contiguous bank. File offset is derived."""
    table_offset: int
    size: int
    tag: int


@dataclass(frozen=True)
class Bank:
    offset: int                # always relative to the normalized member
    size: int
    name: str
    candidate: dict | None = None  # None keeps this extent unplaced unless autodetect is set
    table_offset: int | None = None
    transport_address: int | None = None
    autodetect: bool = False   # recurse into a byte-for-byte slice (ELF, archive, raw, ...)
    transform: Transform | str | None = None
    checksum: str | None = None  # optional directory reference: sha256:HEX or sha384:HEX
    parts: tuple[Part, ...] = ()

    def directory_entry(self, data):
        """Report file coordinates and checksum evidence before applying any transform."""
        row = dict(offset=self.offset, size=self.size)
        if self.table_offset is not None:
            row['table_offset'] = self.table_offset
        if self.transport_address is not None:
            row['transport_address'] = self.transport_address
        if self.checksum:
            stored = memoryview(data)[self.offset:self.offset+self.size]
            row.update(reference_hash=self.checksum, stored_hash=stored_checksum(self.checksum, stored))
        if self.parts:
            row['parts'] = []
            offset = self.offset
            for part in self.parts:
                body = memoryview(data)[offset:offset+part.size]
                row['parts'].append(dict(offset=offset, size=part.size, tag=part.tag,
                                         table_offset=part.table_offset, sha256=hashlib.sha256(body).hexdigest()))
                offset += part.size
        return row


@dataclass(frozen=True)
class Layout:
    container: str
    banks: tuple[Bank, ...]    # sorted by file offset, no overlaps
    directory: bool = False
    code_scope: str | None = None

    def check(self, length):
        if (not re.fullmatch(r'[a-z][a-z0-9_]{0,63}', self.container) or not 1 <= len(self.banks) <= 1024
                or self.code_scope not in (None, 'boot_loader')):
            raise ValueError('invalid normalized directory')
        end = 0
        for bank in self.banks:
            if (not _name(bank.name) or type(bank.offset) is not int or type(bank.size) is not int or
                    bank.offset < end or not 0 < bank.size <= length-bank.offset or
                    type(bank.autodetect) is not bool or bank.autodetect and bank.size == length and not bank.transform or
                    bank.candidate is not None and (not isinstance(bank.candidate, dict) or not bank.candidate or bank.autodetect) or
                    bank.table_offset is not None and (type(bank.table_offset) is not int or not 0 <= bank.table_offset < length) or
                    bank.transport_address is not None and
                    (type(bank.transport_address) is not int or not 0 <= bank.transport_address < 2**64)):
                raise ValueError('invalid normalized bank extent')
            op = bank.transform
            if bank.parts and (not self.directory or bank.size == length or op is not None
                    or not 2 <= len(bank.parts) <= 1024
                    or any(not isinstance(p, Part) or type(p.table_offset) is not int
                           or not 0 <= p.table_offset < length or type(p.size) is not int or p.size <= 0
                           or type(p.tag) is not int or not 0 <= p.tag < 2**64 for p in bank.parts)
                    or len({p.table_offset for p in bank.parts}) != len(bank.parts)
                    or sum(p.size for p in bank.parts) != bank.size
                    or bank.table_offset != bank.parts[0].table_offset):
                raise ValueError('invalid contiguous bank parts')
            if bank.checksum is not None and (not self.directory or bank.size == length
                    or not valid_checksum(bank.checksum)):
                raise ValueError('invalid stored checksum or missing directory')
            if bank.size == length and op is None and not bank.candidate:
                raise ValueError('untransformed whole-file bank requires a map')
            if isinstance(op, Transform):
                if (not bank.autodetect or type(op.size) is not int or op.size <= 0 or
                        not isinstance(op.sha256, str) or not re.fullmatch('[a-f0-9]{64}', op.sha256)
                        or not callable(op.decode)):
                    raise ValueError('invalid checked transform')
            elif op is not None and (op != 'swap32' or bank.size % 4 or not bank.candidate or bank.size > 16 << 20):
                raise ValueError('invalid normalized bank transform')
            end = bank.offset + bank.size


def valid_checksum(value):
    return isinstance(value, str) and bool(re.fullmatch(r'sha256:[a-f0-9]{64}|sha384:[a-f0-9]{96}', value))


def stored_checksum(reference, raw):
    if not valid_checksum(reference):
        raise ValueError('invalid checksum reference')
    algorithm = reference.partition(':')[0]
    return algorithm + ':' + hashlib.new(algorithm, raw).hexdigest()


def swap32(raw):
    """Reversible conversion of transport words, independent of host byte order."""
    if len(raw) % 4:
        raise ValueError('incomplete 32-bit word')
    out = bytearray(len(raw))
    for i in range(4):
        out[i::4] = raw[3-i::4]
    return bytes(out)


@dataclass(frozen=True)
class Framing:
    """Find a package inside a larger file. Size is called with (file, proposed_start)."""
    marker: bytes
    offset: int
    size: Callable[[bytes, int], int | None]

    def __post_init__(self):
        if (type(self.marker) is not bytes or not 4 <= len(self.marker) <= 128 or len(set(self.marker)) < 2
                or type(self.offset) is not int or self.offset < 0 or not callable(self.size)):
            raise ValueError('invalid embedded format marker or size reader')


@dataclass(frozen=True)
class Format:
    """Content-based parser for a family of packages with identifiable member extents.

    Return None on non-match. After recognizing the family, raise ValueError on
    malformed input. Never run code from the input or choose a parser by filename.
    """
    id: str
    parse: Callable[[bytes], Layout | None]
    framing: tuple[Framing, ...] = ()
    fallback: bool = False  # descriptive slices after normal readers, archives and raw maps decline


@dataclass(frozen=True)
class Section:
    """Context of a stored slice. Offsets and descriptors refer to the direct parent."""
    container: str
    parent_sha256: str
    method: str
    offset: int
    metadata: Mapping
    descriptor: Mapping
    tags: bytes | None = None
    parent_size: int = 0
    # Read a bounded byte range of the same transport, e.g. a dispatch table
    # located in a sibling bank. Never interpret these coordinates as VAs.
    read_parent: Callable[[int, int], bytes] | None = field(default=None, repr=False, compare=False)
    # Sibling coordinates from the same parsed directory, with all artifact
    # identifiers removed. Several banks can legitimately use the same VA.
    directory: tuple[Mapping, ...] = ()


@dataclass(frozen=True)
class SectionFormat:
    """Reader for a payload whose format is specified by its enclosing directory."""
    id: str
    containers: tuple[str, ...]
    parse: Callable[[bytes, Section], Layout | None]


@dataclass(frozen=True)
class Decoder:
    id: str
    members: Mapping[str, Member]  # transport SHA-256 -> expected normalized output
    decode: Callable[[bytes, Member, Path], bytes]
    layout: Callable[[bytes, str], Layout | None] | None = None
    package_depths: Mapping[str, int] = field(default_factory=dict)  # outer package SHA, not member SHA


def _name(value):
    return isinstance(value, str) and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}', value)


class Registry:
    def __init__(self, decoders=(), *, formats=()):
        self.inputs = {}
        self.methods = {}
        self.formats = {}
        self.section_parents = set()
        self.package_depths = {}
        digest = re.compile('[0-9a-f]{64}')
        for decoder in decoders:
            method = decoder.id + '_normalize'
            if (not re.fullmatch('[a-z][a-z0-9_]{0,31}',decoder.id) or method in self.methods or not decoder.members):
                raise ValueError('invalid or duplicate decoder id')
            self.methods[method] = decoder
            for package, depth in decoder.package_depths.items():
                if (not digest.fullmatch(package) or type(depth) is not int or not 1 <= depth <= 8
                        or self.package_depths.get(package, depth) != depth):
                    raise ValueError('invalid or conflicting pinned package depth')
                self.package_depths[package] = depth
            for key, out in decoder.members.items():
                if (not digest.fullmatch(key) or not digest.fullmatch(out.sha256) or key == out.sha256 or
                        type(out.size) is not int or out.size <= 0 or not _name(out.name) or key in self.inputs):
                    raise ValueError('invalid or ambiguous pinned member')
                self.inputs[key] = (decoder, out)
        for fmt in formats:
            if (not isinstance(fmt, (Format, SectionFormat))
                    or not re.fullmatch('[a-z][a-z0-9_]{0,31}', fmt.id) or not callable(fmt.parse)
                    or fmt.id in self.formats or fmt.id+'_normalize' in self.methods):
                raise ValueError('invalid or duplicate format id')
            if isinstance(fmt, SectionFormat):
                if (not isinstance(fmt.containers, tuple) or not fmt.containers or
                        not all(isinstance(s, str) and re.fullmatch('[a-z][a-z0-9_]{0,63}', s)
                                for s in fmt.containers)):
                    raise ValueError('expected parent container names')
                self.section_parents.update(fmt.containers)
            elif (not isinstance(fmt.framing, tuple) or not all(isinstance(f, Framing) for f in fmt.framing)
                    or type(fmt.fallback) is not bool or fmt.fallback and fmt.framing):
                raise ValueError('invalid format framing')
            self.formats[fmt.id] = fmt

    def identify(self, data, *, section=None, fallback=False):
        found = None
        for fmt in self.formats.values():
            if fallback != (isinstance(fmt, Format) and fmt.fallback):
                continue
            try:
                if isinstance(fmt, SectionFormat):
                    if section is None or section.container not in fmt.containers:
                        continue
                    layout = fmt.parse(data, section)
                else:
                    layout = fmt.parse(data)
                if layout is None:
                    continue
                if not isinstance(layout, Layout):
                    raise ValueError('expected a Layout')
                layout.check(len(data))
                if fallback and (layout.directory or layout.code_scope or any(
                        b.autodetect or b.candidate or b.transform or b.transport_address is not None
                        or b.table_offset is not None for b in layout.banks)):
                    raise ValueError('fallback readers can only report unplaced file slices')
            except IntegrityError as exc:
                raise IntegrityError(f'{fmt.id}: {exc}') from exc
            except ValueError as exc:
                raise ValueError(f'{fmt.id}: {exc}') from exc
            if found:
                raise ValueError(f'ambiguous formats {found.container} and {layout.container}')
            found = layout
        return found

    def describe(self):
        return ([dict(id=d.id, kind='pinned', inputs=len(d.members), outputs=sorted(m.name for m in d.members.values()))
                 for d in self.methods.values()] + [
                dict(id=f.id, kind='section', containers=list(f.containers))
                if isinstance(f, SectionFormat) else dict(id=f.id, kind='fallback' if f.fallback else 'structural')
                for f in self.formats.values()])
