"""Several independent processors can share one gap after SMI vector banks."""
from dataclasses import replace

from . import mcs51, smi_ech, smi_extension, smi_multi
from .api import Layout, SectionFormat


def parse(data, section):
    if section.method != 'untested_span':
        return None
    layouts = [layout for read in (smi_ech.overlay_group, smi_extension.gap)
               if (layout := read(data, section))]
    if len(layouts) > 1:
        raise ValueError('conflicting SMI slot layouts')
    primary = layouts[0] if layouts else None
    extra = smi_multi.banks(data)
    if aux := mcs51.embedded(data):
        extra.append(aux)
    extra = [bank for bank in extra if bank.size < len(data)]
    if not extra:
        return primary
    if not primary:
        return Layout('smi_auxiliary', tuple(sorted(extra, key=lambda bank: bank.offset)))
    # Layout.check rejects any overlap. Keep the enclosing section's
    # local coordinates and give each program its own language and base.
    banks = tuple(sorted((*primary.banks, *extra), key=lambda bank: bank.offset))
    return replace(primary, banks=banks)


SMI_TAIL = SectionFormat('smi_tail', ('vector_banks',), parse)
