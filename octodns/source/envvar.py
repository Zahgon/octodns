import logging
import os

from ..record import Record
from .base import BaseSource


class EnvVarSourceException(Exception):
    pass


class EnvironmentVariableNotFoundException(EnvVarSourceException):
    def __init__(self, data):
        super().__init__(f'Unknown environment variable {data}')


class EnvVarSource(BaseSource):

    SUPPORTS_GEO = False
    SUPPORTS_DYNAMIC = False
    SUPPORTS = set(('TXT'))

    DEFAULT_TTL = 60

    def __init__(self, id, variable, name, ttl=DEFAULT_TTL):
        klass = self.__class__.__name__
        self.log = logging.getLogger(f'{klass}[{id}]')
        self.log.debug(
            '__init__: id=%s, variable=%s, name=%s, ttl=%d',
            id,
            variable,
            name,
            ttl,
        )
        super().__init__(id)
        self.envvar = variable
        self.name = name
        self.ttl = ttl

    def _read_variable(self):
        value = os.environ.get(self.envvar)
        if value is None:
            raise EnvironmentVariableNotFoundException(self.envvar)

        self.log.debug(
            '_read_variable: successfully loaded var=%s val=%s',
            self.envvar,
            value,
        )
        return value

    def populate(self, zone, target=False, lenient=False):
        self.log.debug(
            'populate: name=%s, target=%s, lenient=%s',
            zone.name,
            target,
            lenient,
        )

        before = len(zone.records)

        value = self._read_variable()

        payload = {'ttl': self.ttl, 'type': 'TXT', 'values': [value]}
        record = Record.new(
            zone, self.name, payload, source=self, lenient=lenient
        )
        zone.add_record(record, lenient=lenient)

        self.log.info(
            'populate:   found %s records, exists=False',
            len(zone.records) - before,
        )
