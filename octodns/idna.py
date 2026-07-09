
from collections.abc import MutableMapping

from idna import IDNAError as _IDNAError
from idna import decode as _decode
from idna import encode as _encode



class IdnaError(Exception):
    def __init__(self, idna_error):
        super().__init__(str(idna_error))


def encode(s):
    if s.isascii():
        return s
    return _encode(s).decode('utf-8')


def idna_encode(name):
    try:
        return '.'.join(encode(p) for p in name.lower().split('.'))
    except _IDNAError as e:
        raise IdnaError(e)


def decode(s):
    if s.startswith('xn--'):
        return _decode(s)
    return s


def idna_decode(name):
    try:
        return '.'.join(decode(p) for p in name.lower().split('.'))
    except _IDNAError as e:
        raise IdnaError(e)


class IdnaDict(MutableMapping):

    def __init__(self, data=None):
        self._data = dict()
        if data is not None:
            self.update(data)

    def __setitem__(self, k, v):
        self._data[idna_encode(k)] = v

    def __getitem__(self, k):
        return self._data[idna_encode(k)]

    def __delitem__(self, k):
        del self._data[idna_encode(k)]

    def __iter__(self):
        return iter(self._data)

    def __len__(self):
        return len(self._data)



    def __repr__(self):
        return self._data.__repr__()
