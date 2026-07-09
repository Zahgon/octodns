

import logging
from collections import defaultdict
from os import listdir, makedirs
from os.path import isdir, isfile, join

from ..deprecation import deprecated
from ..record import Record
from ..yaml import safe_dump, safe_load
from . import ProviderException
from .base import BaseProvider


class YamlProvider(BaseProvider):
    SUPPORTS_GEO = True
    SUPPORTS_DYNAMIC = True
    SUPPORTS_POOL_VALUE_STATUS = True
    SUPPORTS_DYNAMIC_SUBNETS = True
    SUPPORTS_MULTIVALUE_PTR = True

    CATCHALL_RECORD_NAMES = ('*', '')

    def __init__(
        self,
        id,
        directory,
        default_ttl=3600,
        enforce_order=True,
        order_mode='natural',
        populate_should_replace=False,
        supports_root_ns=True,
        split_extension=False,
        split_catchall=True,
        shared_filename=False,
        disable_zonefile=False,
        escaped_semicolons=None,
        ignore_missing_zones=False,
        *args,
        **kwargs,
    ):
        if escaped_semicolons is None:
            deprecated(
                'YamlProvider: escaped_semicolons currently defaults to True, default value is DEPRECATED and will default to False in 2.0. Please explicitly set escaped_semicolons to True or False in your configuration to avoid behavior changes.',
                stacklevel=2,
            )
            escaped_semicolons = True

        klass = self.__class__.__name__
        self.log = logging.getLogger(f'{klass}[{id}]')
        self.log.debug(
            '__init__: id=%s, directory=%s, default_ttl=%d, enforce_order=%d, order_mode=%s, populate_should_replace=%s, supports_root_ns=%s, split_extension=%s, split_catchall=%s, shared_filename=%s, disable_zonefile=%s, escaped_semicolons=%s, ignore_missing_zones=%s',
            id,
            directory,
            default_ttl,
            enforce_order,
            order_mode,
            populate_should_replace,
            supports_root_ns,
            split_extension,
            split_catchall,
            shared_filename,
            disable_zonefile,
            escaped_semicolons,
            ignore_missing_zones,
        )
        super().__init__(id, *args, **kwargs)
        self.directory = directory
        self.default_ttl = default_ttl
        self.enforce_order = enforce_order
        self.order_mode = order_mode
        self.populate_should_replace = populate_should_replace
        self.supports_root_ns = supports_root_ns
        self.split_extension = split_extension
        self.split_catchall = split_catchall
        self.shared_filename = shared_filename
        self.disable_zonefile = disable_zonefile
        self.escaped_semicolons = escaped_semicolons
        self.ignore_missing_zones = ignore_missing_zones

    def copy(self):
        kwargs = dict(self.__dict__)
        kwargs['id'] = f'{kwargs["id"]}-copy'
        del kwargs['log']
        return YamlProvider(**kwargs)


    def supports(self, record):
        return True


    def list_zones(self):
        self.log.debug('list_zones:')
        zones = set()

        extension = self.split_extension
        if extension:
            trim = len(extension) - 1
            self.log.debug(
                'list_zones:   looking for split zones, trim=%d', trim
            )
            for dirname in listdir(self.directory):
                not_ends_with = not dirname.endswith(extension)
                not_dir = not isdir(join(self.directory, dirname))
                if not_dir or not_ends_with:
                    continue
                if trim:
                    dirname = dirname[:-trim]
                zones.add(dirname)

        if not self.disable_zonefile:
            self.log.debug('list_zones:   looking for zone files')
            for filename in listdir(self.directory):
                not_ends_with = not filename.endswith('.yaml')
                too_few_dots = filename.count('.') < 2
                not_file = not isfile(join(self.directory, filename))
                if not_file or not_ends_with or too_few_dots:
                    continue
                zones.add(filename[:-4])

        return sorted(zones)

    def _split_sources(self, zone):
        ext = self.split_extension
        utf8 = join(self.directory, f'{zone.decoded_name[:-1]}{ext}')
        idna = join(self.directory, f'{zone.name[:-1]}{ext}')
        directory = None
        if isdir(utf8):
            if utf8 != idna and isdir(idna):
                raise ProviderException(
                    f'Both UTF-8 "{utf8}" and IDNA "{idna}" exist for {zone.decoded_name}'
                )
            directory = utf8
        elif isdir(idna):
            directory = idna
        else:
            return []

        for filename in listdir(directory):
            if filename.endswith('.yaml'):
                yield join(directory, filename)

    def _zone_sources(self, zone):
        utf8 = join(self.directory, f'{zone.decoded_name}yaml')
        idna = join(self.directory, f'{zone.name}yaml')
        if isfile(utf8):
            if utf8 != idna and isfile(idna):
                raise ProviderException(
                    f'Both UTF-8 "{utf8}" and IDNA "{idna}" exist for {zone.decoded_name}'
                )
            return utf8
        elif isfile(idna):
            return idna

        return None

    def _populate_from_file(self, filename, zone, lenient):
        with open(filename, 'r') as fh:
            yaml_data = safe_load(
                fh, enforce_order=self.enforce_order, order_mode=self.order_mode
            )
            if yaml_data:
                for name, data in yaml_data.items():
                    if not isinstance(data, list):
                        data = [data]
                    for d in data:
                        _type = d.get('type')
                        if not self.escaped_semicolons and _type in (
                            'SPF',
                            'TXT',
                        ):
                            if 'value' in d and d['value'] is not None:
                                d['value'] = d['value'].replace(';', '\\;')
                            if 'values' in d:
                                d['values'] = [
                                    (
                                        v.replace(';', '\\;')
                                        if v is not None
                                        else v
                                    )
                                    for v in d['values']
                                ]
                        if 'ttl' not in d:
                            d['ttl'] = self.default_ttl
                        record = Record.new(
                            zone, name, d, source=self, lenient=lenient
                        )
                        zone.add_record(
                            record,
                            lenient=lenient,
                            replace=self.populate_should_replace,
                        )
            self.log.debug(
                '_populate_from_file: successfully loaded "%s"', filename
            )

    def populate(self, zone, target=False, lenient=False):
        self.log.debug(
            'populate: name=%s, target=%s, lenient=%s',
            zone.decoded_name,
            target,
            lenient,
        )

        before = len(zone.records)

        sources = []

        split_extension = self.split_extension
        if split_extension:
            sources.extend(self._split_sources(zone))

        if not self.disable_zonefile:
            source = self._zone_sources(zone)
            if source:
                sources.append(source)

        if self.shared_filename:
            sources.append(join(self.directory, self.shared_filename))

        if not sources and not target and not self.ignore_missing_zones:
            raise ProviderException(f'no YAMLs found for {zone.decoded_name}')

        sources.sort()

        for source in sources:
            self._populate_from_file(source, zone, lenient)

        exists = len(sources) > 0
        self.log.info(
            'populate:   found %s records, exists=%s',
            len(zone.records) - before,
            exists,
        )
        return exists

    def _apply(self, plan):
        copy = plan.existing.copy()
        changes = plan.changes
        self.log.debug(
            '_apply: zone=%s, len(changes)=%d', copy.decoded_name, len(changes)
        )

        copy.apply(changes)

        records = sorted(copy.records)
        data = defaultdict(list)
        for record in records:
            d = record.data
            d['type'] = record._type
            if record.ttl == self.default_ttl:
                del d['ttl']
            if not self.escaped_semicolons and record._type in ('SPF', 'TXT'):
                if 'value' in d:
                    d['value'] = d['value'].replace('\\;', ';')
                if 'values' in d:
                    d['values'] = [v.replace('\\;', ';') for v in d['values']]
            data[record.decoded_name].append(d)

        for k in data.keys():
            if len(data[k]) == 1:
                data[k] = data[k][0]

        if not isdir(self.directory):
            self.log.debug('_apply: creating directory=%s', self.directory)
            makedirs(self.directory)

        if self.split_extension:
            decoded_name = copy.decoded_name[:-1]
            directory = join(
                self.directory, f'{decoded_name}{self.split_extension}'
            )

            if not isdir(directory):
                self.log.debug('_apply: creating split directory=%s', directory)
                makedirs(directory)

            catchall = {}
            for record, config in data.items():
                if self.split_catchall and record in self.CATCHALL_RECORD_NAMES:
                    catchall[record] = config
                    continue
                filename = join(directory, f'{record}.yaml')
                self.log.debug('_apply:   writing filename=%s', filename)

                with open(filename, 'w') as fh:
                    record_data = {record: config}
                    safe_dump(record_data, fh, order_mode=self.order_mode)

            if catchall:
                filename = join(directory, f'${decoded_name}.yaml')
                self.log.debug(
                    '_apply:   writing catchall filename=%s', filename
                )
                with open(filename, 'w') as fh:
                    safe_dump(catchall, fh, order_mode=self.order_mode)

        else:
            filename = join(self.directory, f'{copy.decoded_name}yaml')
            self.log.debug('_apply:   writing filename=%s', filename)
            with open(filename, 'w') as fh:
                safe_dump(
                    dict(data),
                    fh,
                    allow_unicode=True,
                    order_mode=self.order_mode,
                )


class SplitYamlProvider(YamlProvider):

    def __init__(self, id, directory, *args, extension='.', **kwargs):
        kwargs.update(
            {
                'split_extension': extension,
                'split_catchall': True,
                'disable_zonefile': True,
            }
        )
        super().__init__(id, directory, *args, **kwargs)
        deprecated(
            'SplitYamlProvider is DEPRECATED, use YamlProvider with split_extension, split_catchall, and disable_zonefile instead, will go away in v2.0',
            stacklevel=99,
        )
