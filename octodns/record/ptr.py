
from .base import Record, ValuesMixin
from .target import _TargetsValue


class PtrValue(_TargetsValue):
    pass


class PtrRecord(ValuesMixin, Record):
    REFERENCES = ('https://datatracker.ietf.org/doc/html/rfc1035',)
    _type = 'PTR'
    _value_type = PtrValue



Record.register_type(PtrRecord)
