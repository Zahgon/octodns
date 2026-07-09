
from .base import Record, ValuesMixin
from .validator import ValidationReason, ValueValidator


class OpenpgpkeyValueValidator(ValueValidator):

    def validate(self, value_cls, data, _type):
        if not data or all(not d for d in data):
            return [ValidationReason('missing value(s)', validator_id=self.id)]
        return []


class OpenpgpkeyValue(str):

    VALIDATORS = [
        OpenpgpkeyValueValidator(
            'openpgpkey-value-rfc', sets={'legacy', 'strict'}
        )
    ]

    @classmethod
    def _schema(cls):
        return {'type': 'string'}




    def template(self, params):
        if '{' not in self:
            return self
        return self.__class__(self.format(**params))


class OpenpgpkeyRecord(ValuesMixin, Record):
    REFERENCES = ('https://datatracker.ietf.org/doc/html/rfc7929',)
    _type = 'OPENPGPKEY'
    _value_type = OpenpgpkeyValue


Record.register_type(OpenpgpkeyRecord)
