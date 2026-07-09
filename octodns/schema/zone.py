

from ..record import Record
from ..record.base import ValueMixin
from ..record.dynamic import _DynamicMixin
from ..record.geo import _GeoMixin

_DEFAULT_VALUE_SCHEMA = True


_THIRD_PARTY_TYPE_PATTERN = r'^[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*/[A-Za-z_]\w*$'


_NAME_SCHEMA = {
    'if': {'type': 'string'},
    'then': {
        'allOf': [
            {'not': {'const': '@'}},
            {'not': {'pattern': r'\.\.'}},
            {'not': {'pattern': r'\.$'}},
            {'not': {'pattern': r'[^.]{64}'}},
        ]
    },
}


_OCTODNS_META = {
    'type': 'object',
    'additionalProperties': True,
    'properties': {
        'ignored': {'type': 'boolean'},
        'lenient': {'type': 'boolean'},
        'excluded': {'type': 'array', 'items': {'type': 'string'}},
        'included': {'type': 'array', 'items': {'type': 'string'}},
        'healthcheck': {
            'type': 'object',
            'additionalProperties': True,
            'properties': {
                'protocol': {
                    'type': 'string',
                    'enum': ['HTTP', 'HTTPS', 'ICMP', 'TCP', 'UDP'],
                },
                'host': {'type': ['string', 'null']},
                'path': {'type': 'string'},
                'port': {'type': 'integer', 'minimum': 0, 'maximum': 65535},
            },
        },
    },
}


def _value_schema(value_type):
    schema_fn = getattr(value_type, '_schema', None)
    if schema_fn is None:
        return _DEFAULT_VALUE_SCHEMA
    return schema_fn()


def _value_props(record_class):
    value_schema = _value_schema(record_class._value_type)
    if issubclass(record_class, ValueMixin):
        props = {'value': value_schema}
    else:
        props = {
            'value': value_schema,
            'values': {'type': 'array', 'items': value_schema, 'minItems': 1},
        }
    if issubclass(record_class, _DynamicMixin):
        props['dynamic'] = _DynamicMixin._schema(value_schema)
    if issubclass(record_class, _GeoMixin):
        props['geo'] = _GeoMixin._schema(value_schema)
    return props


def _type_branch(type_name, record_class):
    return {
        'if': {
            'properties': {'type': {'const': type_name}},
            'required': ['type'],
        },
        'then': {'properties': _value_props(record_class)},
    }


def _third_party_branch():
    return {
        'if': {
            'properties': {'type': {'pattern': _THIRD_PARTY_TYPE_PATTERN}},
            'required': ['type'],
        },
        'then': {
            'properties': {
                'value': True,
                'values': True,
                'dynamic': True,
                'geo': True,
            }
        },
    }


def _record_def():
    types = sorted(Record.registered_types().keys())
    return {
        'type': 'object',
        'required': ['type'],
        'properties': {
            'type': {
                'type': 'string',
                'anyOf': [
                    {'enum': types},
                    {'pattern': _THIRD_PARTY_TYPE_PATTERN},
                ],
            },
            'ttl': {'type': 'integer', 'minimum': 0},
            'octodns': {'$ref': '#/$defs/octodns_meta'},
        },
        'unevaluatedProperties': False,
        'allOf': [
            _type_branch(t, c)
            for t, c in sorted(Record.registered_types().items())
        ]
        + [_third_party_branch()],
    }


def build_zone_schema():
    '''Return a dict describing the JSON Schema for an octoDNS zone file.'''
    return {
        '$schema': 'https://json-schema.org/draft/2020-12/schema',
        'title': 'octoDNS zone file',
        'description': 'Schema for an octoDNS zone YAML file: a mapping of record names to a record or list of records.',
        'type': 'object',
        'propertyNames': _NAME_SCHEMA,
        'additionalProperties': {
            'oneOf': [
                {'$ref': '#/$defs/record'},
                {
                    'type': 'array',
                    'items': {'$ref': '#/$defs/record'},
                    'minItems': 1,
                },
            ]
        },
        '$defs': {'record': _record_def(), 'octodns_meta': _OCTODNS_META},
    }
