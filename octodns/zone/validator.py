
from logging import getLogger

from ..record.validator import ValidationReason
from .exception import ZoneException

__all__ = ['ValidationReason', 'ZoneValidator', 'ZoneValidatorRegistry']


class ZoneValidatorRegistry:
    log = getLogger('Zone')

    def __init__(self):
        self.available = {}
        self.active = {}
        self.configured = False

    def register(self, validator, replace=False):
        if not isinstance(validator, ZoneValidator):
            raise ZoneException(
                f'{validator.__class__.__name__} must be a ZoneValidator instance'
            )
        if validator.id in self.available:
            if not replace:
                raise ZoneException(
                    f'ZoneValidator id "{validator.id}" already registered'
                )
            self.log.info(
                'register: overriding built-in zone validator id "%s"',
                validator.id,
            )
        self.available[validator.id] = validator

    def enable_sets(self, sets):
        self.configured = True
        self.active.clear()
        sets = set(sets)
        for validator in self.available.values():
            if validator.sets is None or sets & validator.sets:
                self.active[validator.id] = validator



    def reset_active(self):
        self.active.clear()



    def process_zone(self, zone):
        if not self.configured:
            self.log.warning(
                'process_zone: no zone validators configured, automatically enabling legacy set'
            )
            self.enable_sets({'legacy'})

        disabled = zone.disabled_zone_validators
        reasons = []
        for validator in self.active.values():
            if validator.id in disabled and not validator.id.startswith('_'):
                continue
            reasons.extend(validator.validate(zone))

        return reasons


class ZoneValidator:

    def __init__(self, id, sets=None):
        '''
        :param id: Non-empty identifier for this validator instance.
        :param sets: Iterable of set names, or ``None`` to always activate.
        '''
        if not id:
            raise ValueError(
                f'{self.__class__.__name__} requires a non-empty id'
            )
        self.id = id
        self.sets = set(sets) if sets is not None else None

    def validate(self, zone):
        '''
        Validate a fully populated zone.

        :param zone: The Zone to validate.
        :returns: list[ValidationReason] of reason objects; empty when valid.
        '''
        return []
