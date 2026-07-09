
import re

from ..equality import EqualityTupleMixin
from .base import Record, ValuesMixin, unquote
from .rr import RrParseError
from .validator import ValidationReason, ValueValidator


class CaaValueValidator(ValueValidator):

    def validate(self, value_cls, data, _type):
        reasons = []
        for value in data:
            try:
                flags = int(value.get('flags', 0))
                if flags < 0 or flags > 255:
                    reasons.append(
                        ValidationReason(
                            f'invalid flags "{flags}"', validator_id=self.id
                        )
                    )
            except ValueError:
                reasons.append(
                    ValidationReason(
                        f'invalid flags "{value["flags"]}"',
                        validator_id=self.id,
                    )
                )

            if 'tag' not in value:
                reasons.append(
                    ValidationReason('missing tag', validator_id=self.id)
                )
            if 'value' not in value:
                reasons.append(
                    ValidationReason('missing value', validator_id=self.id)
                )
        return reasons


class CaaValueRfcValidator(ValueValidator):

    _tag_re = re.compile(r'^[a-zA-Z0-9]+$')

    def validate(self, value_cls, data, _type):
        reasons = []
        for value in data:
            try:
                flags = int(value.get('flags', 0))
                if flags not in (0, 128):
                    reasons.append(
                        ValidationReason(
                            f'flags "{flags}" is not valid; must be 0 or 128',
                            validator_id=self.id,
                        )
                    )
            except (ValueError, TypeError):
                reasons.append(
                    ValidationReason(
                        f'invalid flags "{value["flags"]}"',
                        validator_id=self.id,
                    )
                )

            tag = value.get('tag')
            if not tag:
                reasons.append(
                    ValidationReason('missing tag', validator_id=self.id)
                )
            elif not self._tag_re.match(tag):
                reasons.append(
                    ValidationReason(
                        f'invalid tag "{tag}"', validator_id=self.id
                    )
                )

            if 'value' not in value:
                reasons.append(
                    ValidationReason('missing value', validator_id=self.id)
                )
        return reasons


class CaaValueBestPracticeValidator(ValueValidator):

    def validate(self, value_cls, data, _type):
        tags = {v.get('tag') for v in data}
        if 'issue' in tags and 'issuewild' not in tags:
            return [
                ValidationReason(
                    'CAA issue tag is present without issuewild; add an explicit issuewild to clarify wildcard certificate policy',
                    validator_id=self.id,
                )
            ]
        return []


class CaaValue(EqualityTupleMixin, dict):

    VALIDATORS = [
        CaaValueValidator('caa-value', sets={'legacy'}),
        CaaValueRfcValidator('caa-value-rfc', sets={'strict'}),
        CaaValueBestPracticeValidator(
            'caa-value-best-practice', sets={'best-practice'}
        ),
    ]

    @classmethod
    def _schema(cls):
        return {
            'type': 'object',
            'required': ['tag', 'value'],
            'properties': {
                'flags': {'type': 'integer', 'minimum': 0, 'maximum': 255},
                'tag': {'type': 'string'},
                'value': {'type': 'string'},
            },
        }



    def __init__(self, value):
        super().__init__(
            {
                'flags': int(value.get('flags', 0)),
                'tag': value['tag'],
                'value': value['value'],
            }
        )









    def template(self, params):
        if '{' not in self.value:
            return self
        new = self.__class__(self)
        new.value = new.value.format(**params)
        return new


    def __repr__(self):
        return f'{self.flags} {self.tag} "{self.value}"'


class CaaRecord(ValuesMixin, Record):
    REFERENCES = (
        'https://datatracker.ietf.org/doc/html/rfc8657',
        'https://datatracker.ietf.org/doc/html/rfc8659',
        'https://datatracker.ietf.org/doc/html/rfc9495',
    )
    _type = 'CAA'
    _value_type = CaaValue


Record.register_type(CaaRecord)
