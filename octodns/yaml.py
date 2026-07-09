
from os.path import dirname, expanduser, isabs, join

from natsort import natsort_keygen
from yaml import SafeDumper, SafeLoader, compose, dump, load
from yaml.constructor import ConstructorError
from yaml.representer import SafeRepresenter

from .context import ContextDict

_natsort_key = staticmethod(natsort_keygen())


class ContextLoader(SafeLoader):

    pass

    pass

    def construct_mapping(self, node, deep=False):
        pass


    @classmethod
    def add_flattener(cls, tag, flattener):
        if not 'yaml_flatteners' in cls.__dict__:
            cls.yaml_flatteners = {}
        cls.yaml_flatteners[tag] = flattener

    pass

    pass

    pass


ContextLoader.add_flattener(
    'tag:yaml.org,2002:seq', ContextLoader.flatten_yaml_seq
)
ContextLoader.add_flattener(
    'tag:yaml.org,2002:map', ContextLoader.flatten_yaml_map
)

ContextLoader.add_constructor(
    ContextLoader.DEFAULT_MAPPING_TAG, ContextLoader.construct_mapping
)
ContextLoader.add_constructor('!include', ContextLoader.construct_include)
ContextLoader.add_flattener('!include', ContextLoader.flatten_include)


class SortEnforcingLoader(ContextLoader):

    pass


class NaturalSortEnforcingLoader(SortEnforcingLoader):
    KEYGEN = _natsort_key


NaturalSortEnforcingLoader.add_constructor(
    SortEnforcingLoader.DEFAULT_MAPPING_TAG,
    NaturalSortEnforcingLoader.construct_mapping,
)


class SimpleSortEnforcingLoader(SortEnforcingLoader):
    KEYGEN = lambda _, s: s


SimpleSortEnforcingLoader.add_constructor(
    SortEnforcingLoader.DEFAULT_MAPPING_TAG,
    SimpleSortEnforcingLoader.construct_mapping,
)


_loaders = {
    'natural': NaturalSortEnforcingLoader,
    'simple': SimpleSortEnforcingLoader,
}


class InvalidOrder(Exception):

    def __init__(self, order_mode):
        options = '", "'.join(_loaders.keys())
        super().__init__(
            f'Invalid order_mode, "{order_mode}", options are "{options}"'
        )


def safe_load(stream, enforce_order=True, order_mode='natural'):
    if enforce_order:
        try:
            loader = _loaders[order_mode]
        except KeyError as e:
            raise InvalidOrder(order_mode) from e
    else:
        loader = ContextLoader

    return load(stream, loader)


class SortingDumper(SafeDumper):

    pass


SortingDumper.add_representer(dict, SortingDumper._representer)
SortingDumper.add_multi_representer(str, SafeRepresenter.represent_str)
SortingDumper.add_multi_representer(dict, SortingDumper._representer)


class NaturalSortingDumper(SortingDumper):
    KEYGEN = _natsort_key


class SimpleSortingDumper(SortingDumper):
    KEYGEN = lambda _, s: s


_dumpers = {'natural': NaturalSortingDumper, 'simple': SimpleSortingDumper}


def safe_dump(data, fh, order_mode='natural', **options):
    kwargs = {
        'canonical': False,
        'indent': 2,
        'default_style': '',
        'default_flow_style': False,
        'explicit_start': True,
    }
    kwargs.update(options)
    try:
        dumper = _dumpers[order_mode]
    except KeyError as e:
        raise InvalidOrder(order_mode) from e
    dump(data, fh, dumper, **kwargs)
