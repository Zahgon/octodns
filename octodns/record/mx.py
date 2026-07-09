
from ..equality import EqualityTupleMixin
from ..idna import idna_encode
from .base import Record, ValuesMixin, unquote
from .rr import RrParseError
from .target import (
    _check_target_format,
    _check_target_not_ip,
    _check_target_trailing_dot,
)
from .validator import ValidationReason, ValueValidator


class MxValueValidator(ValueValidator):

    def validate(self, value_cls, data, _type):
        reasons = []
        for value in data:
            try:
                try:
                    int(value['preference'])
                except KeyError:
                    int(value['priority'])
            except KeyError:
                reasons.append(
                    ValidationReason('missing preference', validator_id=self.id)
                )
            except ValueError:
                reasons.append(
                    ValidationReason(
                        f'invalid preference "{value["preference"]}"',
                        validator_id=self.id,
                    )
                )
            exchange = None
            try:
                exchange = value.get('exchange') or value['value']
                reasons += _check_target_format(
                    exchange, _type, 'exchange', validator_id=self.id
                )
            except KeyError:
                reasons.append(
                    ValidationReason('missing exchange', validator_id=self.id)
                )
        return reasons


class MxValueRfcValidator(ValueValidator):

    def validate(self, value_cls, data, _type):
        reasons = []
        for value in data:
            preference = None
            if 'preference' in value or 'priority' in value:
                raw = value.get('preference', value.get('priority'))
                try:
                    preference = int(raw)
                    if not 0 <= preference <= 65535:
                        reasons.append(
                            ValidationReason(
                                f'preference "{preference}" out of range 0-65535',
                                validator_id=self.id,
                            )
                        )
                except (ValueError, TypeError):
                    reasons.append(
                        ValidationReason(
                            f'invalid preference "{raw}"', validator_id=self.id
                        )
                    )
            else:
                reasons.append(
                    ValidationReason('missing preference', validator_id=self.id)
                )

            exchange = value.get('exchange') or value.get('value')
            if not exchange:
                reasons.append(
                    ValidationReason('missing exchange', validator_id=self.id)
                )
            elif exchange == '.':
                if preference is not None and preference != 0:
                    reasons.append(
                        ValidationReason(
                            'preference must be 0 for null MX (exchange ".")',
                            validator_id=self.id,
                        )
                    )
            else:
                reasons += _check_target_format(
                    exchange, _type, 'exchange', validator_id=self.id
                )
        return reasons


class MxValueBestPracticeValidator(ValueValidator):

    def validate(self, value_cls, data, _type):
        reasons = []
        for value in data:
            exchange = value.get('exchange') or value.get('value')
            if exchange:
                reasons += _check_target_trailing_dot(
                    exchange, _type, 'exchange', validator_id=self.id
                )
        return reasons


class MxValueNotIpValidator(ValueValidator):

    def validate(self, value_cls, data, _type):
        reasons = []
        for value in data:
            exchange = value.get('exchange') or value.get('value')
            if exchange:
                reasons += _check_target_not_ip(
                    exchange, _type, 'exchange', validator_id=self.id
                )
        return reasons


class MxValue(EqualityTupleMixin, dict):
    VALIDATORS = [
        MxValueValidator('mx-value', sets={'legacy'}),
        MxValueRfcValidator('mx-value-rfc', sets={'strict'}),
        MxValueNotIpValidator(
            'mx-value-not-ip', sets={'strict', 'best-practice'}
        ),
        MxValueBestPracticeValidator(
            'mx-value-best-practice', sets={'best-practice'}
        ),
    ]

    @classmethod
    def _schema(cls):
        return {
            'type': 'object',
            'properties': {
                'preference': {
                    'type': 'integer',
                    'minimum': 0,
                    'maximum': 65535,
                },
                'priority': {'type': 'integer', 'minimum': 0, 'maximum': 65535},
                'exchange': {'type': 'string'},
                'value': {'type': 'string'},
            },
            'allOf': [
                {
                    'anyOf': [
                        {'required': ['preference']},
                        {'required': ['priority']},
                    ]
                },
                {
                    'anyOf': [
                        {'required': ['exchange']},
                        {'required': ['value']},
                    ]
                },
            ],
        }



    def __init__(self, value):
        try:
            preference = value['preference']
        except KeyError:
            preference = value['priority']
        try:
            exchange = value['exchange']
        except KeyError:
            exchange = value['value']
        super().__init__(
            {'preference': int(preference), 'exchange': idna_encode(exchange)}
        )







    def template(self, params):
        if '{' not in self.exchange:
            return self
        new = self.__class__(self)
        new.exchange = new.exchange.format(**params)
        return new

    def __hash__(self):
        return hash((self.preference, self.exchange))


    def __repr__(self):
        return f"'{self.preference} {self.exchange}'"


class MxRecord(ValuesMixin, Record):
    REFERENCES = (
        'https://datatracker.ietf.org/doc/html/rfc1035',
        'https://datatracker.ietf.org/doc/html/rfc5321',
        'https://datatracker.ietf.org/doc/html/rfc7505',
    )
    _type = 'MX'
    _value_type = MxValue


Record.register_type(MxRecord)
