
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from fnmatch import filter as fnmatch_filter
from hashlib import sha256
from importlib import import_module
from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as module_version
from json import dumps
from logging import INFO, getLogger
from re import compile as re_compile
from sys import stdout

from . import __version__
from .deprecation import deprecated
from .idna import IdnaDict, idna_decode, idna_encode
from .processor.arpa import AutoArpa
from .processor.meta import MetaProcessor
from .provider.base import BaseProvider
from .provider.plan import Plan
from .provider.yaml import SplitYamlProvider, YamlProvider
from .record import Record
from .record.exception import RecordException
from .record.validator import RecordValidator, ValueValidator
from .secret.environ import EnvironSecrets
from .yaml import safe_load
from .zone import Zone
from .zone.exception import ZoneException
from .zone.validator import ZoneValidator


class _AggregateTarget(object):
    id = 'aggregate'

    def __init__(self, targets):
        self.targets = targets
        self.SUPPORTS = targets[0].SUPPORTS
        for target in targets[1:]:
            self.SUPPORTS = self.SUPPORTS & target.SUPPORTS

    def supports(self, record):
        for target in self.targets:
            if not target.supports(record):
                return False
        return True

    def __getattr__(self, name):
        if name.startswith('SUPPORTS_'):
            for target in self.targets:
                if not getattr(target, name):
                    return False
            return True
        klass = self.__class__.__name__
        raise AttributeError(f'{klass} object has no attribute {name}')


class MakeThreadFuture(object):
    def __init__(self, func, args, kwargs):
        self.func = func
        self.args = args
        self.kwargs = kwargs

    def result(self):
        return self.func(*self.args, **self.kwargs)


class MainThreadExecutor(object):

    def submit(self, func, *args, **kwargs):
        return MakeThreadFuture(func, args, kwargs)


class ManagerException(Exception):
    pass


class Manager(object):
    log = getLogger('Manager')
    plan_log = getLogger('Plan')


    def __init__(
        self,
        config_file,
        max_workers=None,
        include_meta=False,
        auto_arpa=False,
        enable_checksum=False,
    ):
        version = self._try_version('octodns', version=__version__)
        self.log.info(
            '__init__: config_file=%s, (octoDNS %s)', config_file, version
        )

        self._configured_sub_zones = None

        with open(config_file, 'r') as fh:
            self.config = safe_load(fh, enforce_order=False)

        zones = self.config['zones']
        self.config['zones'] = self._config_zones(zones)

        manager_config = self.config.get('manager') or {}
        self._executor = self._config_executor(manager_config, max_workers)
        self.include_meta = self._config_include_meta(
            manager_config, include_meta
        )
        self.enable_checksum = self._config_enable_checksum(
            manager_config, enable_checksum
        )

        self.secret_handlers = {'env': EnvironSecrets('env')}
        secret_handlers_config = self.config.get('secret_handlers') or {}
        self.secret_handlers.update(
            self._config_secret_handlers(secret_handlers_config)
        )

        self.auto_arpa = self._config_auto_arpa(manager_config, auto_arpa)

        self.global_processors = manager_config.get('processors') or []
        self.log.info('__init__: global_processors=%s', self.global_processors)

        self.global_post_processors = (
            manager_config.get('post_processors') or []
        )
        self.log.info(
            '__init__: global_post_processors=%s', self.global_post_processors
        )

        providers_config = self.config['providers']
        self.providers = self._config_providers(providers_config)

        processors_config = self.config.get('processors') or {}
        self.processors = self._config_processors(processors_config)

        validators_config = self.config.get('validators') or {}
        self._config_validators(validators_config)
        self._configure_validators(manager_config)

        if self.auto_arpa:
            self.log.info(
                '__init__: adding auto-arpa to processors and providers, prepending it to global_post_processors list'
            )
            kwargs = self.auto_arpa if isinstance(self.auto_arpa, dict) else {}
            auto_arpa = AutoArpa('auto-arpa', **kwargs)
            self.providers[auto_arpa.name] = auto_arpa
            self.processors[auto_arpa.name] = auto_arpa
            self.global_post_processors = [
                auto_arpa.name
            ] + self.global_post_processors

        if self.include_meta:
            self.log.info(
                '__init__: adding meta to processors and providers, appending it to global_post_processors list'
            )
            meta = MetaProcessor(
                'meta',
                record_name='octodns-meta',
                include_time=False,
                include_provider=True,
            )
            self.processors[meta.id] = meta
            self.global_post_processors.append(meta.id)

        plan_outputs_config = manager_config.get('plan_outputs') or {
            '_logger': {
                'class': 'octodns.provider.plan.PlanLogger',
                'level': 'info',
            }
        }
        self.plan_outputs = self._config_plan_outputs(plan_outputs_config)
















    def configured_sub_zones(self, zone_name):
        '''
        Accepts either UTF-8 or IDNA encoded zone name and returns the list of
        any configured sub-zones in IDNA form. E.g. for the following

        Configured zones:
          - some.com.
          - other.some.com.
          - deep.thing.some.com.

        It would return
          - other
          - deep.thing

        '''
        if self._configured_sub_zones is None:

            configured_sub_zones = IdnaDict()

            zones = sorted(
                self.config['zones'].keys(), key=lambda z: len(z), reverse=True
            )
            zones = deque(zones)
            while zones:
                zone = zones.pop()
                dotted = f'.{zone}'
                trimmer = len(dotted)
                subs = set()
                for candidate in zones:
                    if candidate.endswith(dotted):
                        subs.add(candidate[:-trimmer])

                configured_sub_zones[zone] = subs

            self._configured_sub_zones = configured_sub_zones

        return self._configured_sub_zones.get(zone_name, set())


    def _get_sources(self, decoded_zone_name, config, eligible_sources):
        try:
            sources = config['sources'] or []
        except KeyError:
            raise ManagerException(
                f'Zone {decoded_zone_name} is missing sources'
            )

        if eligible_sources and not [
            s for s in sources if s in eligible_sources
        ]:
            return None

        self.log.info('_get_sources:     sources=%s', sources)

        try:
            collected = []
            for source in sources:
                collected.append(self.providers[source])
            sources = collected
        except KeyError:
            raise ManagerException(
                f'Zone {decoded_zone_name}, unknown source: {source}'
            )

        return sources

    def _get_processors(self, decoded_zone_name, config):
        processors = (
            self.global_processors
            + (config.get('processors') or [])
            + self.global_post_processors
        )

        try:
            collected = []
            for processor in processors:
                collected.append(self.processors[processor])
            processors = collected
        except KeyError:
            raise ManagerException(
                f'Zone {decoded_zone_name}, unknown processor: {processor}'
            )

        return processors

    def _preprocess_zones(self, zones, eligible_sources=None, sources=None):
        '''
        This may modify the passed in zone object, it should be ignored after
        the call and the zones returned from this function should be used
        instead.
        '''

        source_zones = {}

        for name, config in list(zones.items()):
            if name[0] != '*':
                continue

            found_sources = sources or self._get_sources(
                name, config, eligible_sources
            )
            self.log.info(
                '_preprocess_zones: dynamic zone=%s, sources=%s',
                name,
                list(s.id for s in found_sources),
            )
            candidates = set()
            for source in found_sources:
                if source.id not in source_zones:
                    if not hasattr(source, 'list_zones'):
                        raise ManagerException(
                            f'dynamic zone={name} includes a source, {source.id}, that does not support `list_zones`'
                        )
                    listed_zones = set(source.list_zones())
                    source_zones[source.id] = listed_zones
                    self.log.debug(
                        '_preprocess_zones: source=%s, list_zones=%s',
                        source.id,
                        listed_zones,
                    )
                candidates |= source_zones[source.id]

            self.log.debug(
                '_preprocess_zones: name=%s, candidates=%s', name, candidates
            )

            candidates -= set(zones.keys())

            if glob := config.pop('glob', None):
                self.log.debug(
                    '_preprocess_zones: name=%s, glob=%s', name, glob
                )
                candidates = set(fnmatch_filter(candidates, glob))
            elif regex := config.pop('regex', None):
                self.log.debug(
                    '_preprocess_zones: name=%s, regex=%s', name, regex
                )
                regex = re_compile(regex)
                self.log.debug(
                    '_preprocess_zones: name=%s, compiled=%s', name, regex
                )
                candidates = set(z for z in candidates if regex.search(z))
            else:
                self.log.debug(
                    '_preprocess_zones: name=%s, old semantics, catch all', name
                )

            self.log.debug(
                '_preprocess_zones: name=%s, matches=%s', name, candidates
            )

            for match in candidates:
                zones[match] = config

            del zones[name]

        return zones

    def sync(
        self,
        eligible_zones=[],
        eligible_sources=[],
        eligible_targets=[],
        dry_run=True,
        force=False,
        plan_output_fh=stdout,
        checksum=None,
    ):
        self.log.info(
            'sync: eligible_zones=%s, eligible_targets=%s, dry_run=%s, force=%s, plan_output_fh=%s, checksum=%s',
            eligible_zones,
            eligible_targets,
            dry_run,
            force,
            getattr(plan_output_fh, 'name', plan_output_fh.__class__.__name__),
            checksum,
        )

        zones = self.config['zones']

        zones = self._preprocess_zones(zones, eligible_sources)

        if eligible_zones:
            zones = IdnaDict({n: zones.get(n) for n in eligible_zones})

        includes_arpa = any(e.endswith('arpa.') for e in zones.keys())
        if self.auto_arpa and includes_arpa:
            if any(e.endswith('arpa.') for e in eligible_zones):
                raise ManagerException(
                    'ARPA zones cannot be synced during partial runs when auto_arpa is enabled'
                )
            if eligible_sources:
                raise ManagerException(
                    'eligible_sources is incompatible with auto_arpa'
                )
            if eligible_targets:
                raise ManagerException(
                    'eligible_targets is incompatible with auto_arpa'
                )

        aliased_zones = {}
        delayed_arpa = []
        futures = []

        for zone_name, config in zones.items():
            if config is None:
                raise ManagerException(
                    f'Requested zone "{zone_name}" not found in config'
                )
            decoded_zone_name = idna_decode(zone_name)
            self.log.info('sync:   zone=%s', decoded_zone_name)
            if 'alias' in config:
                source_zone = config['alias']

                if source_zone not in self.config['zones']:
                    msg = f'Invalid alias zone {decoded_zone_name}: source zone {idna_decode(source_zone)} does not exist'
                    self.log.error(msg)
                    raise ManagerException(msg)

                if 'alias' in self.config['zones'][source_zone]:
                    msg = f'Invalid alias zone {decoded_zone_name}: source zone {idna_decode(source_zone)} is an alias zone'
                    self.log.error(msg)
                    raise ManagerException(msg)

                aliased_zones[zone_name] = source_zone
                continue

            lenient = config.get('lenient', False)

            sources = self._get_sources(
                decoded_zone_name, config, eligible_sources
            )

            try:
                targets = config['targets'] or []
            except KeyError:
                raise ManagerException(
                    f'Zone {decoded_zone_name} is missing targets'
                )

            processors = self._get_processors(decoded_zone_name, config)
            self.log.info('sync:     processors=%s', [p.id for p in processors])

            if not sources:
                self.log.info('sync:   no eligible sources, skipping')
                continue

            if eligible_targets:
                targets = [t for t in targets if t in eligible_targets]

            if not targets:
                self.log.info('sync:   no eligible targets, skipping')
                continue

            self.log.info('sync:     targets=%s', targets)

            try:
                trgs = []
                for target in targets:
                    trg = self.providers[target]
                    if not isinstance(trg, BaseProvider):
                        raise ManagerException(
                            f'{trg} - "{target}" does not support targeting'
                        )
                    trgs.append(trg)
                targets = trgs
            except KeyError:
                raise ManagerException(
                    f'Zone {decoded_zone_name}, unknown ' f'target: {target}'
                )

            kwargs = {
                'zone_name': zone_name,
                'processors': processors,
                'sources': sources,
                'targets': targets,
                'lenient': lenient,
            }

            if self.auto_arpa and zone_name.endswith('arpa.'):
                delayed_arpa.append(kwargs)
            else:
                futures.append(
                    self._executor.submit(self._populate_and_plan, **kwargs)
                )

        plans = []
        desired = {}
        for future in futures:
            ps, d = future.result()
            desired[d.name] = d
            for plan in ps:
                plans.append(plan)

        futures = []
        for zone_name, zone_source in aliased_zones.items():
            source_config = self.config['zones'][zone_source]
            try:
                desired_config = desired[zone_source]
            except KeyError:
                raise ManagerException(
                    f'Zone {idna_decode(zone_name)} cannot be synced without zone {zone_source} sinced it is aliased'
                )
            futures.append(
                self._executor.submit(
                    self._populate_and_plan,
                    zone_name,
                    processors,
                    [],
                    [self.providers[t] for t in source_config['targets']],
                    desired=desired_config,
                    lenient=lenient,
                )
            )

        plans += [p for f in futures for p in f.result()[0]]

        if delayed_arpa:
            self.log.info(
                'sync: processing %d delayed arpa zones', len(delayed_arpa)
            )
            futures = [
                self._executor.submit(self._populate_and_plan, **kwargs)
                for kwargs in delayed_arpa
            ]
            plans += [p for f in futures for p in f.result()[0]]

        plans.sort(key=self._plan_keyer, reverse=True)

        for output in self.plan_outputs.values():
            output.run(plans=plans, log=self.plan_log, fh=plan_output_fh)

        computed_checksum = None
        if plans and self.enable_checksum:
            data = [p[1].data for p in plans]
            data = dumps(data)
            csum = sha256()
            csum.update(data.encode('utf-8'))
            computed_checksum = csum.hexdigest()
            checksum_log = getLogger('Checksum')
            checksum_log.setLevel(INFO)
            checksum_log.info('checksum=%s', computed_checksum)

        if not force:
            self.log.debug('sync:   checking safety')
            for target, plan in plans:
                plan.raise_if_unsafe()

        if dry_run and not checksum:
            return 0
        elif computed_checksum and computed_checksum != checksum:
            raise ManagerException(
                f'checksum={checksum} does not match computed={computed_checksum}'
            )

        total_changes = 0
        self.log.debug('sync:   applying')
        zones = self.config['zones']
        for target, plan in plans:
            zone_name = plan.existing.decoded_name
            if zones[zone_name].get('always-dry-run', False):
                self.log.info(
                    'sync: zone=%s skipping always-dry-run', zone_name
                )
                continue
            total_changes += target.apply(plan)

        self.log.info('sync:   %d total changes', total_changes)
        return total_changes

    def compare(self, a, b, zone):
        '''
        Compare zone data between 2 sources.

        Note: only things supported by both sources will be considered
        '''
        self.log.info('compare: a=%s, b=%s, zone=%s', a, b, zone)

        try:
            a = [self.providers[source] for source in a]
            b = [self.providers[source] for source in b]
        except KeyError as e:
            raise ManagerException(f'Unknown source: {e.args[0]}')

        za = self.get_zone(zone)
        for source in a:
            source.populate(za)
        za.validate()

        zb = self.get_zone(zone)
        for source in b:
            source.populate(zb)
        zb.validate()

        return zb.changes(za, _AggregateTarget(a + b))

    def dump(
        self,
        zone,
        output_dir,
        sources,
        lenient=False,
        split=False,
        output_provider=None,
    ):
        '''
        Dump zone data from the specified source
        '''
        self.log.info(
            'dump: zone=%s, output_dir=%s, output_provider=%s, lenient=%s, split=%s, sources=%s',
            zone,
            output_dir,
            output_provider,
            lenient,
            split,
            sources,
        )

        try:
            sources = [self.providers[s] for s in sources]
        except KeyError as e:
            raise ManagerException(f'Unknown source: {e.args[0]}')

        if output_provider:
            self.log.info(
                'dump: using specified output_provider=%s', output_provider
            )
            try:
                target = self.providers[output_provider]
            except KeyError as e:
                raise ManagerException(f'Unknown output_provider: {e.args[0]}')
            if not hasattr(target, 'directory'):
                msg = f'output_provider={output_provider}, does not support directory property'
                raise ManagerException(msg)
            if target.directory != output_dir:
                if not hasattr(target, 'copy'):
                    msg = f'output_provider={output_provider}, does not support copy method'
                    raise ManagerException(msg)
                target = target.copy()
                self.log.info(
                    'dump: setting directory of output_provider copy to %s',
                    output_dir,
                )
                target.directory = output_dir
        else:
            self.log.info('dump: using custom YamlProvider')
            clz = YamlProvider
            if split:
                clz = SplitYamlProvider
            target = clz('dump', output_dir)

        zones = self.config['zones']
        zones = self._preprocess_zones(zones, sources=sources)

        if '*' in zone:
            zones = zones.items()
        else:
            try:
                zones = [(zone, zones[zone])]
            except KeyError:
                raise ManagerException(
                    f'Requested zone "{zone}" not found in config'
                )

        for zone_name, config in zones:
            decoded_zone_name = idna_decode(zone_name)
            self.log.info('dump:   zone=%s', decoded_zone_name)

            processors = self._get_processors(decoded_zone_name, config)
            self.log.info('dump:     processors=%s', [p.id for p in processors])

            zone = self.get_zone(zone_name)
            for source in sources:
                source.populate(zone, lenient=lenient)

            for processor in processors:
                try:
                    zone = processor.process_source_zone(
                        zone, sources=sources, lenient=lenient
                    )
                except TypeError as e:
                    if "unexpected keyword argument 'lenient'" not in str(e):
                        raise
                    deprecated(
                        f'`process_source_zone` method does not support the `lenient` param, fallback is DEPRECATED. Will be removed in 2.0. Class {processor.__class__.__name__}',
                        stacklevel=99,
                    )
                    self.log.warning(
                        'processor %s does not accept lenient param',
                        processor.__class__.__name__,
                    )
                    zone = processor.process_source_zone(zone, sources=sources)

            zone.validate(lenient=lenient)

            plan = target.plan(zone)
            if plan is None:
                plan = Plan(zone, zone, [], False)
            target.apply(plan)

    def validate_configs(self, lenient=False):

        zones = self.config['zones']
        zones = self._preprocess_zones(zones)

        for zone_name, config in zones.items():
            decoded_zone_name = idna_decode(zone_name)
            zone = self.get_zone(zone_name)

            source_zone = config.get('alias')
            if source_zone:
                if source_zone not in self.config['zones']:
                    self.log.exception('Invalid alias zone')
                    raise ManagerException(
                        f'Invalid alias zone {decoded_zone_name}: source zone {source_zone} does not exist'
                    )

                if 'alias' in self.config['zones'][source_zone]:
                    self.log.exception('Invalid alias zone')
                    raise ManagerException(
                        f'Invalid alias zone {decoded_zone_name}: source zone {source_zone} is an alias zone'
                    )

                source_zone = source_zone
                continue

            try:
                sources = config['sources']
            except KeyError:
                raise ManagerException(
                    f'Zone {decoded_zone_name} is missing sources'
                )

            try:
                collected = []
                for source in sources:
                    collected.append(self.providers[source])
                sources = collected
            except KeyError:
                raise ManagerException(
                    f'Zone {decoded_zone_name}, unknown source: ' + source
                )

            zone_lenient = lenient or config.get('lenient', False)
            for source in sources:
                if isinstance(source, YamlProvider):
                    source.populate(zone, lenient=zone_lenient)

            zone.validate(lenient=zone_lenient)

            processors = config.get('processors') or []
            try:
                for processor in processors:
                    collected.append(self.processors[processor])
            except KeyError:
                raise ManagerException(
                    f'Zone {decoded_zone_name}, unknown processor: {processor}'
                )

    def get_zone(self, zone_name):
        if not zone_name[-1] == '.':
            raise ManagerException(
                f'Invalid zone name {idna_decode(zone_name)}, missing ending dot'
            )

        zone = self.config['zones'].get(zone_name)
        if zone is not None:
            sub_zones = self.configured_sub_zones(zone_name)
            update_pcent_threshold = zone.get("update_pcent_threshold", None)
            delete_pcent_threshold = zone.get("delete_pcent_threshold", None)
            ignore_subzone_adds = zone.get("ignore_subzone_adds", False)
            context = getattr(zone, 'context', None)
            validators = zone.get('validators')

            return Zone(
                idna_encode(zone_name),
                sub_zones,
                update_pcent_threshold,
                delete_pcent_threshold,
                ignore_subzone_adds=ignore_subzone_adds,
                context=context,
                validators=validators,
            )

        raise ManagerException(f'Unknown zone name {idna_decode(zone_name)}')
