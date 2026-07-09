
from collections import defaultdict

from ..provider.plan import Plan
from ..record import Record
from .base import BaseProcessor, ProcessorException


class OwnershipException(ProcessorException):
    pass


class OwnershipProcessor(BaseProcessor):
    def __init__(
        self,
        name,
        txt_name='_owner',
        txt_value='*octodns*',
        txt_ttl=60,
        should_replace=False,
        allow_takeover=False,
        **kwargs,
    ):
        super().__init__(name, **kwargs)
        self.txt_name = txt_name
        self.txt_value = txt_value
        self.txt_ttl = txt_ttl
        self._txt_values = [txt_value]
        self.should_replace = should_replace
        self.allow_takeover = allow_takeover

    def process_source_zone(self, desired, sources, lenient=False):
        for record in desired.records:
            if self._is_ownership(record):
                continue
            record_name = record.name.replace('*', '_wildcard')
            if record.name:
                name = f'{self.txt_name}.{record._type}.{record_name}'
            else:
                name = f'{self.txt_name}.{record._type}'
            txt = Record.new(
                desired,
                name,
                {'type': 'TXT', 'ttl': self.txt_ttl, 'value': self.txt_value},
            )
            desired.add_record(txt, lenient=True, replace=self.should_replace)

        return desired

    def _is_ownership(self, record):
        return (
            record._type == 'TXT'
            and record.name.startswith(self.txt_name)
            and record.values == self._txt_values
        )



