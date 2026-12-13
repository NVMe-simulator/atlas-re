"""Built-ins are explicitly registered here, never discovered in an input or a CWD."""
from functools import lru_cache

from .api import Bank, Decoder, Format, Framing, Layout, Member, Part, Registry, Section, SectionFormat, Transform
from .api import program_map, region
from .envelopes import CL4, OPAQUE_FOOTER, PS13
from .hiur import HIUR
from .kioxia import KIOXIA, TOSHIBA
from .maxio import MAXIO_PAGES
from .mcs51 import MCS51
from .samsung import samsung_decoders
from .samsung_meta import SAMSUNG_META
from .sector_tags import compare_sector_tags
from .smi import SMI_DUAL
from .smi_boot import SMI_BOOT
from .smi_ech import ECH_SLOT
from .smi_extension import SMI_EXTENSION
from .smi_multi import SMI_MULTI
from .smi_service import SMI_SERVICE
from .smi_stored import SMI_STORED
from .smi_tail import SMI_TAIL
from .micron import MICRON_WORD_SUM
from .nvm import NVM_RECORDS
from .pm9b1 import PM9B1
from .records import ADDRESS_RECORDS

__all__ = ['Bank', 'Decoder', 'Format', 'Framing', 'Layout', 'Member', 'Part', 'Registry', 'Section', 'SectionFormat', 'Transform',
           'builtins', 'compare_sector_tags', 'program_map', 'region']

# Register readers from reviewed project modules only.
FORMATS = (
    ADDRESS_RECORDS,
    CL4,
    ECH_SLOT,
    HIUR,
    KIOXIA,
    MAXIO_PAGES,
    MCS51,
    MICRON_WORD_SUM,
    NVM_RECORDS,
    OPAQUE_FOOTER,
    PM9B1,
    PS13,
    SAMSUNG_META,
    SMI_BOOT,
    SMI_DUAL,
    SMI_EXTENSION,
    SMI_MULTI,
    SMI_SERVICE,
    SMI_STORED,
    SMI_TAIL,
    TOSHIBA,
)
DECODERS = (
    *samsung_decoders(),
)


@lru_cache(maxsize=1)
def builtins():
    return Registry(DECODERS, formats=FORMATS)
