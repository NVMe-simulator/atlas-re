"""Publish typed package observations only when their evidence is independently recoverable."""
from . import firmware_properties, phison_nvme, phison_parameters, power_states, transport_headers
from ..model import require


def _phison(record):
    return record.get('container') == 'phison_code_blocks'


# Field in the artifact record -> (source predicate, reader module). No input-side code.
READERS = {
    'nvme_psd': (_phison, power_states),
    'phison_parameters': (_phison, phison_parameters),
    'phison_nvme': (_phison, phison_nvme),
    'firmware_properties': (firmware_properties.applies, firmware_properties),
    'transport_headers': (transport_headers.applies, transport_headers),
}


def collect(data, record):
    return {field: tables for field, (applies, reader) in READERS.items()
            if applies(record) and (tables := reader.find_tables(data, record))}


def observations(record):
    results = []
    for field, (applies, reader) in READERS.items():
        if field in record:
            require(applies(record), 'unexpected observation source')
            results.extend(reader.observations(record))
    return results


def descriptions(records):
    return [reader.DESCRIPTION for field, (_, reader) in READERS.items() if any(field in r for r in records)]
