
from .exception import RecordException


class RrParseError(RecordException):
    def __init__(self, message='failed to parse string value as RR text'):
        super().__init__(message)


class Rr(object):

    def __init__(self, name, _type, ttl, rdata):
        self.name = name
        self._type = _type
        self.ttl = ttl
        self.rdata = rdata

    def __repr__(self):
        return f'Rr<{self.name}, {self._type}, {self.ttl}, {self.rdata}'
