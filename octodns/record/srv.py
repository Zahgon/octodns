
import re

from ..equality import EqualityTupleMixin
from ..idna import idna_encode
from .base import Record, ValuesMixin, unquote
from .rr import RrParseError
from .target import (
    _check_target_format,
    _check_target_not_ip,
    _check_target_trailing_dot,
)
from .validator import RecordValidator, ValidationReason, ValueValidator


class SrvNameValidator(RecordValidator):

    _name_re = re.compile(r'^(\*|_[^\.]+)\.[^\.]+')

    def validate(self, record_cls, name, fqdn, data, disabled=None):
        if not self._name_re.match(name):
            return [
                ValidationReason(
                    'invalid name for SRV record', validator_id=self.id
                )
            ]
        return []


class SrvValueValidator(ValueValidator):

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
                int(value['port'])
            except KeyError:
                reasons.append(
                    ValidationReason('missing port', validator_id=self.id)
                )
            except ValueError:
                reasons.append(
                    ValidationReason(
                        f'invalid port "{value["port"]}"', validator_id=self.id
                    )
                )
            try:
                target = value['target']
                reasons += _check_target_format(
                    target, _type, 'target', validator_id=self.id
                )
            except KeyError:
                reasons.append(
                    ValidationReason('missing target', validator_id=self.id)
                )
        return reasons


class SrvNameRfcValidator(RecordValidator):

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
                    'SRV name must have at least two labels (_service._proto)',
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
                    f'invalid SRV service label "{service}"',
                    validator_id=self.id,
                )
            )
        if not (
            proto.startswith('_') and self._is_valid_service_name(proto[1:])
        ):
            reasons.append(
                ValidationReason(
                    f'invalid SRV proto label "{proto}"', validator_id=self.id
                )
            )
        return reasons


class SrvValueRfcValidator(ValueValidator):

    @staticmethod
    def _as_int(value, field):
        try:
            return int(value[field])
        except (KeyError, ValueError, TypeError):
            return None

    def validate(self, value_cls, data, _type):
        reasons = []
        for value in data:
            fields = {
                name: self._as_int(value, name)
                for name in ('priority', 'weight', 'port')
            }
            for name, v in fields.items():
                if v is not None and not 0 <= v <= 65535:
                    reasons.append(
                        ValidationReason(
                            f'{name} "{v}" out of range 0-65535',
                            validator_id=self.id,
                        )
                    )
            target = value.get('target')
            if target == '.':
                for name, v in fields.items():
                    if v is not None and v != 0:
                        reasons.append(
                            ValidationReason(
                                f'{name} must be 0 when target is "."',
                                validator_id=self.id,
                            )
                        )
            elif target and fields['port'] == 0:
                reasons.append(
                    ValidationReason(
                        'port 0 is reserved; must be > 0 when target is not "."',
                        validator_id=self.id,
                    )
                )
        return reasons


class SrvValueBestPracticeValidator(ValueValidator):

    def validate(self, value_cls, data, _type):
        reasons = []
        for value in data:
            target = value.get('target')
            if target:
                reasons += _check_target_trailing_dot(
                    target, _type, 'target', validator_id=self.id
                )
        return reasons


class SrvValueNotIpValidator(ValueValidator):

    def validate(self, value_cls, data, _type):
        reasons = []
        for value in data:
            target = value.get('target')
            if target:
                reasons += _check_target_not_ip(
                    target, _type, 'target', validator_id=self.id
                )
        return reasons


class SrvValue(EqualityTupleMixin, dict):
    VALIDATORS = [
        SrvValueValidator('srv-value', sets={'legacy'}),
        SrvValueRfcValidator('srv-value-rfc', sets={'strict'}),
        SrvValueNotIpValidator(
            'srv-value-not-ip', sets={'strict', 'best-practice'}
        ),
        SrvValueBestPracticeValidator(
            'srv-value-best-practice', sets={'best-practice'}
        ),
    ]

    @classmethod
    def _schema(cls):
        return {
            'type': 'object',
            'required': ['priority', 'weight', 'port', 'target'],
            'properties': {
                'priority': {'type': 'integer', 'minimum': 0, 'maximum': 65535},
                'weight': {'type': 'integer', 'minimum': 0, 'maximum': 65535},
                'port': {'type': 'integer', 'minimum': 0, 'maximum': 65535},
                'target': {'type': 'string'},
            },
        }



    def __init__(self, value):
        super().__init__(
            {
                'priority': int(value['priority']),
                'weight': int(value['weight']),
                'port': int(value['port']),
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
        return f"'{self.priority} {self.weight} {self.port} {self.target}'"


class SrvRecord(ValuesMixin, Record):
    REFERENCES = (
        'https://datatracker.ietf.org/doc/html/rfc2782',
        'https://datatracker.ietf.org/doc/html/rfc6335',
    )
    _type = 'SRV'
    _value_type = SrvValue
    VALIDATORS = [
        SrvNameValidator('srv-name', sets={'legacy'}),
        SrvNameRfcValidator('srv-name-rfc', sets={'strict'}),
    ]


Record.register_type(SrvRecord)
