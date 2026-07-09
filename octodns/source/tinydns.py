
import logging
import textwrap
from collections import defaultdict
from ipaddress import ip_address
from os import listdir
from os.path import join

from ..record import Record
from .base import BaseSource


def _unique(values):
    try:
        return list(set(values))
    except TypeError:
        pass
    return [dict(s) for s in set(frozenset(v.items()) for v in values)]


class TinyDnsBaseSource(BaseSource):
    SUPPORTS_GEO = False
    SUPPORTS_DYNAMIC = False

    def __init__(self, id, default_ttl=3600):
        super().__init__(id)
        self.default_ttl = default_ttl








    _records_for_amp = _records_for_dot







    SYMBOL_MAP = {
        '=': _records_for_equal,  # A
        '^': _records_for_caret,  # PTR
        '.': _records_for_dot,  # NS
        'C': _records_for_C,  # CNAME
        '+': _records_for_plus,  # A
        '@': _records_for_at,  # MX
        '&': _records_for_amp,  # NS
        '\'': _records_for_quote,  # TXT
        '3': _records_for_three,  # AAAA
        'S': _records_for_S,  # SRV
        ':': _records_for_colon,  # arbitrary
        '6': _records_for_six,  # AAAA
    }

    def _process_lines(self, zone, lines):
        data = defaultdict(lambda: defaultdict(list))
        for line in lines:
            symbol = line[0]

            line = line[1:].split('#', 1)[0]
            line = [p.strip() for p in line.split(':')]
            data[symbol][line[0]].append(line)

        return data

    def _process_symbols(self, zone, symbols, arpa):
        types = defaultdict(lambda: defaultdict(list))
        ttls = defaultdict(dict)
        for symbol, names in symbols.items():
            records_for = self.SYMBOL_MAP.get(symbol, None)
            if not records_for:
                self.log.info(
                    'skipping type %s, not supported/interested', symbol
                )
                continue

            for name, lines in names.items():
                for _type, name, ttl, values in records_for(
                    self, zone, name, lines, arpa=arpa
                ):
                    name = zone.hostname_from_fqdn(name)
                    types[_type][name].extend(values)
                    if ttl != self.default_ttl:
                        ttls[_type][name] = ttl

        return types, ttls

    def populate(self, zone, target=False, lenient=False):
        self.log.debug(
            'populate: name=%s, target=%s, lenient=%s',
            zone.name,
            target,
            lenient,
        )

        before = len(zone.records)


        symbols = self._process_lines(zone, self._lines())

        zone_name = zone.name
        arpa = zone_name.endswith('in-addr.arpa.') or zone_name.endswith(
            'ip6.arpa.'
        )
        types, ttls = self._process_symbols(zone, symbols, arpa)

        for _type, names in types.items():
            for name, values in names.items():
                data = {
                    'ttl': ttls[_type].get(name, self.default_ttl),
                    'type': _type,
                }
                if len(values) > 1:
                    data['values'] = _unique(values)
                else:
                    data['value'] = values[0]
                record = Record.new(zone, name, data, lenient=lenient)
                zone.add_record(record, lenient=lenient)

        self.log.info(
            'populate:   found %s records', len(zone.records) - before
        )


class TinyDnsFileSource(TinyDnsBaseSource):

    def __init__(self, id, directory, default_ttl=3600):
        self.log = logging.getLogger(f'TinyDnsFileSource[{id}]')
        self.log.debug(
            '__init__: id=%s, directory=%s, default_ttl=%d',
            id,
            directory,
            default_ttl,
        )
        super().__init__(id, default_ttl)
        self.directory = directory
        self._cache = None

    def _lines(self):
        if self._cache is None:
            lines = []
            for filename in listdir(self.directory):
                if filename[0] == '.':
                    continue
                with open(join(self.directory, filename), 'r') as fh:
                    lines += [l for l in fh.read().split('\n') if l]

            self._cache = lines

        return self._cache
