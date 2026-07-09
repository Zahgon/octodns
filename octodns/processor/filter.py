
from ipaddress import ip_address, ip_network
from itertools import product
from logging import getLogger
from re import compile as re_compile

from ..record.exception import ValidationError
from .base import BaseProcessor


class _FilterProcessor(BaseProcessor):
    def __init__(self, name, include_target=True, **kwargs):
        super().__init__(name, **kwargs)
        self.include_target = include_target

    def process_source_zone(self, desired, sources, lenient=False):
        return self._process(desired, sources, lenient=lenient)

    def process_target_zone(self, existing, target, lenient=False):
        if self.include_target:
            return self._process(existing, target, lenient=lenient)
        return existing


class AllowsMixin:
    def matches(self, zone, record):
        pass

    def doesnt_match(self, zone, record):
        zone.remove_record(record)


class RejectsMixin:
    def matches(self, zone, record):
        zone.remove_record(record)

    def doesnt_match(self, zone, record):
        pass


class _TypeBaseFilter(_FilterProcessor):
    def __init__(self, name, _list, **kwargs):
        super().__init__(name, **kwargs)
        self._list = set(_list)

    def _process(self, zone, sources_or_target, lenient=False):
        for record in zone.records:
            if record._type in self._list:
                self.matches(zone, record)
            else:
                self.doesnt_match(zone, record)

        return zone


class TypeAllowlistFilter(_TypeBaseFilter, AllowsMixin):

    def __init__(self, name, allowlist, **kwargs):
        super().__init__(name, allowlist, **kwargs)


class TypeRejectlistFilter(_TypeBaseFilter, RejectsMixin):

    def __init__(self, name, rejectlist, **kwargs):
        super().__init__(name, rejectlist, **kwargs)


class _NameBaseFilter(_FilterProcessor):
    def __init__(self, name, _list, **kwargs):
        super().__init__(name, **kwargs)
        exact = set()
        regex = []
        for pattern in _list:
            if pattern.startswith('/'):
                regex.append(re_compile(pattern[1:-1]))
            else:
                exact.add(pattern)
        self.exact = exact
        self.regex = regex

    def _process(self, zone, sources_or_target, lenient=False):
        for record in zone.records:
            name = record.name
            if name in self.exact:
                self.matches(zone, record)
                continue
            elif any(r.search(name) for r in self.regex):
                self.matches(zone, record)
                continue

            self.doesnt_match(zone, record)

        return zone


class NameAllowlistFilter(_NameBaseFilter, AllowsMixin):

    def __init__(self, name, allowlist, **kwargs):
        super().__init__(name, allowlist, **kwargs)


class NameRejectlistFilter(_NameBaseFilter, RejectsMixin):

    def __init__(self, name, rejectlist, **kwargs):
        super().__init__(name, rejectlist, **kwargs)


class _ValueBaseFilter(_FilterProcessor):
    def __init__(self, name, _list, **kwargs):
        super().__init__(name, **kwargs)
        exact = set()
        regex = []
        for pattern in _list:
            if pattern.startswith('/'):
                regex.append(re_compile(pattern[1:-1]))
            else:
                exact.add(pattern)
        self.exact = exact
        self.regex = regex

    def _process(self, zone, sources_or_target, lenient=False):
        for record in zone.records:
            values = []
            if hasattr(record, 'values'):
                values = [value.rdata_text for value in record.values]
            elif record.value is not None:
                values = [record.value.rdata_text]
            else:
                self.log.warning(
                    'value for %s is NoneType, ignoring', record.fqdn
                )

            if any(value in self.exact for value in values):
                self.matches(zone, record)
                continue
            elif any(r.search(value) for r in self.regex for value in values):
                self.matches(zone, record)
                continue

            self.doesnt_match(zone, record)

        return zone


class ValueAllowlistFilter(_ValueBaseFilter, AllowsMixin):

    def __init__(self, name, allowlist, **kwargs):
        self.log = getLogger(f'ValueAllowlistFilter[{name}]')
        super().__init__(name, allowlist, **kwargs)


class ValueRejectlistFilter(_ValueBaseFilter, RejectsMixin):

    def __init__(self, name, rejectlist, **kwargs):
        self.log = getLogger(f'ValueRejectlistFilter[{name}]')
        super().__init__(name, rejectlist, **kwargs)


class _NetworkValueBaseFilter(BaseProcessor):
    def __init__(self, name, _list, **kwargs):
        super().__init__(name, **kwargs)
        self.networks = []
        for value in _list:
            try:
                self.networks.append(ip_network(value))
            except ValueError:
                raise ValueError(f'{value} is not a valid CIDR to use')

    def _process(self, zone, *args, **kwargs):
        for record in zone.records:
            if record._type not in ['A', 'AAAA']:
                continue

            ips = [ip_address(value) for value in record.values]
            if any(
                ip in network for ip, network in product(ips, self.networks)
            ):
                self.matches(zone, record)
            else:
                self.doesnt_match(zone, record)

        return zone

    process_source_zone = _process
    process_target_zone = _process


class NetworkValueAllowlistFilter(_NetworkValueBaseFilter, AllowsMixin):

    def __init__(self, name, allowlist, **kwargs):
        super().__init__(name, allowlist, **kwargs)


class NetworkValueRejectlistFilter(_NetworkValueBaseFilter, RejectsMixin):

    def __init__(self, name, rejectlist, **kwargs):
        super().__init__(name, rejectlist, **kwargs)


class IgnoreRootNsFilter(BaseProcessor):

    def _process(self, zone, *args, **kwargs):
        for record in zone.records:
            if record._type == 'NS' and not record.name:
                zone.remove_record(record)

        return zone

    process_source_zone = _process
    process_target_zone = _process


class ExcludeRootNsChanges(BaseProcessor):

    def __init__(self, name, error=True, **kwargs):
        self.log = getLogger(f'ExcludeRootNsChanges[{name}]')
        super().__init__(name, **kwargs)
        self.error = error



class ZoneNameFilter(_FilterProcessor):

    def __init__(self, name, error=True, **kwargs):
        super().__init__(name, **kwargs)
        self.error = error

    def _process(self, zone, sources_or_target, lenient=False):
        zone_name_with_dot = zone.name
        zone_name_without_dot = zone_name_with_dot[:-1]
        for record in zone.records:
            name = record.name
            if name.endswith(zone_name_with_dot) or name.endswith(
                zone_name_without_dot
            ):
                if self.error:
                    raise ValidationError(
                        record.fqdn,
                        ['record name ends with zone name'],
                        record.context,
                    )
                else:
                    zone.remove_record(record)

        return zone
