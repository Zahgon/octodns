
from .base import BaseProcessor, ProcessorException


class RestrictionException(ProcessorException):
    pass


class TtlRestrictionFilter(BaseProcessor):

    SEVEN_DAYS = 60 * 60 * 24 * 7

    def __init__(
        self, name, min_ttl=1, max_ttl=SEVEN_DAYS, allowed_ttls=None, **kwargs
    ):
        super().__init__(name, **kwargs)
        self.min_ttl = min_ttl
        self.max_ttl = max_ttl
        self.allowed_ttls = set(allowed_ttls) if allowed_ttls else None

    def process_source_zone(self, zone, sources, lenient=False):
        for record in zone.records:
            if record.lenient:
                continue
            if self.allowed_ttls and record.ttl not in self.allowed_ttls:
                raise RestrictionException(
                    f'{record.fqdn} ttl={record.ttl} not an allowed value, allowed_ttls={self.allowed_ttls}'
                )
            elif record.ttl < self.min_ttl:
                raise RestrictionException(
                    f'{record.fqdn} ttl={record.ttl} too low, min_ttl={self.min_ttl}'
                )
            elif record.ttl > self.max_ttl:
                raise RestrictionException(
                    f'{record.fqdn} ttl={record.ttl} too high, max_ttl={self.max_ttl}'
                )
        return zone
