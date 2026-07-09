
import re

from ..equality import EqualityTupleMixin
from ..idna import idna_encode
from .base import Record, ValuesMixin, unquote
from .rr import RrParseError
from .validator import RecordValidator, ValidationReason, ValueValidator


class UriNameValidator(RecordValidator):

    _name_re = re.compile(r'^(\*|_[^\.]+)\.[^\.]+')

    def validate(self, record_cls, name, fqdn, data, disabled=None):
        if not self._name_re.match(name):
            return [
                ValidationReason(
                    'invalid name for URI record', validator_id=self.id
                )
            ]
        return []


class UriValueValidator(ValueValidator):

    def validate(self, value_cls, data, _type):
        reasons = []
        for value in data:
            try:
                int(value['priority'])
            except KeyError:
                reasons.append(
                    ValidationReason('missing priority', validator_id=self.id)
                )
            except ValueError:
                reasons.append(
                    ValidationReason(
                        f'invalid priority "{value["priority"]}"',
                        validator_id=self.id,
                    )
                )
            try:
                int(value['weight'])
            except KeyError:
                reasons.append(
                    ValidationReason('missing weight', validator_id=self.id)
                )
            except ValueError:
                reasons.append(
                    ValidationReason(
                        f'invalid weight "{value["weight"]}"',
                        validator_id=self.id,
                    )
                )
            try:
                target = value['target']
                if not target:
                    reasons.append(
                        ValidationReason('missing target', validator_id=self.id)
                    )
                    continue
            except KeyError:
                reasons.append(
                    ValidationReason('missing target', validator_id=self.id)
                )
        return reasons


class UriValueRfcValidator(ValueValidator):

    def validate(self, value_cls, data, _type):
        reasons = []
        for value in data:
            for field in ('priority', 'weight'):
                if field not in value:
                    reasons.append(
                        ValidationReason(
                            f'missing {field}', validator_id=self.id
                        )
                    )
                else:
                    try:
                        int_val = int(value[field])
                        if not 0 <= int_val <= 65535:
                            reasons.append(
                                ValidationReason(
                                    f'invalid {field} "{int_val}"; must be 0-65535',
                                    validator_id=self.id,
                                )
                            )
                    except (ValueError, TypeError):
                        reasons.append(
                            ValidationReason(
                                f'invalid {field} "{value[field]}"',
                                validator_id=self.id,
                            )
                        )
            if 'target' not in value:
                reasons.append(
                    ValidationReason('missing target', validator_id=self.id)
                )
        return reasons


class UriValue(EqualityTupleMixin, dict):
    VALIDATORS = [
        UriValueValidator('uri-value', sets={'legacy'}),
        UriValueRfcValidator('uri-value-rfc', sets={'strict'}),
    ]

    @classmethod
    def _schema(cls):
        return {
            'type': 'object',
            'required': ['priority', 'weight', 'target'],
            'properties': {
                'priority': {'type': 'integer', 'minimum': 0, 'maximum': 65535},
                'weight': {'type': 'integer', 'minimum': 0, 'maximum': 65535},
                'target': {'type': 'string'},
            },
        }



    def __init__(self, value):
        super().__init__(
            {
                'priority': int(value['priority']),
                'weight': int(value['weight']),
                'target': idna_encode(value['target']),
            }
        )









    def template(self, params):
        if '{' not in self.target:
            return self
        new = self.__class__(self)
        new.target = new.target.format(**params)
        return new

    def __hash__(self):
        return hash(self.__repr__())


    def __repr__(self):
        return f"'{self.priority} {self.weight} \"{self.target}\"'"


class UriNameRfcValidator(RecordValidator):

    _max_len = 15

    @classmethod
    def _is_valid_service_name(cls, body):
        if not body or len(body) > cls._max_len:
            return False
        if not body[0].isalpha():
            return False
        if not body[-1].isalnum():
            return False
        if '--' in body:
            return False
        return all(c.isalnum() or c == '-' for c in body)

    def validate(self, record_cls, name, fqdn, data, disabled=None):
        labels = name.split('.') if name else []
        if len(labels) < 2:
            return [
                ValidationReason(
                    'URI name must have at least two labels (_service._proto)',
                    validator_id=self.id,
                )
            ]

        reasons = []
        service, proto = labels[0], labels[1]
        if service != '*' and not (
            service.startswith('_') and self._is_valid_service_name(service[1:])
        ):
            reasons.append(
                ValidationReason(
                    f'invalid URI service label "{service}"',
                    validator_id=self.id,
                )
            )
        if not (
            proto.startswith('_') and self._is_valid_service_name(proto[1:])
        ):
            reasons.append(
                ValidationReason(
                    f'invalid URI proto label "{proto}"', validator_id=self.id
                )
            )
        return reasons


class UriRecord(ValuesMixin, Record):
    REFERENCES = ('https://datatracker.ietf.org/doc/html/rfc7553',)
    _type = 'URI'
    _value_type = UriValue
    VALIDATORS = [
        UriNameValidator('uri-name', sets={'legacy'}),
        UriNameRfcValidator('uri-name-rfc', sets={'strict'}),
    ]


Record.register_type(UriRecord)
