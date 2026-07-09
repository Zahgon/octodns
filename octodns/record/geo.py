
import re
from logging import getLogger

from ..deprecation import deprecated
from ..equality import EqualityTupleMixin
from .base import ValuesMixin, _process_value_validators
from .change import Update
from .geo_data import geo_data
from .validator import RecordValidator, ValidationReason


class GeoCodes(object):
    log = getLogger('GeoCodes')

    @classmethod
    def validate(cls, code, prefix, validator_id=None):
        '''
        Validates an octoDNS geo code making sure that it is a valid and
        corresponding:

          * continent
          * continent & country
          * continent, country, & province
        '''
        reasons = []

        pieces = code.split('-')
        n = len(pieces)
        if n > 3:
            reasons.append(
                ValidationReason(
                    f'{prefix}invalid geo code "{code}"',
                    validator_id=validator_id,
                )
            )
        elif n > 0 and pieces[0] not in geo_data:
            reasons.append(
                ValidationReason(
                    f'{prefix}unknown continent code "{code}"',
                    validator_id=validator_id,
                )
            )
        elif n > 1 and pieces[1] not in geo_data[pieces[0]]:
            reasons.append(
                ValidationReason(
                    f'{prefix}unknown country code "{code}"',
                    validator_id=validator_id,
                )
            )
        elif (
            n > 2
            and pieces[2] not in geo_data[pieces[0]][pieces[1]]['provinces']
        ):
            reasons.append(
                ValidationReason(
                    f'{prefix}unknown province code "{code}"',
                    validator_id=validator_id,
                )
            )

        return reasons

    @classmethod
    def parse(cls, code):
        pieces = code.split('-')
        try:
            country_code = pieces[1]
        except IndexError:
            country_code = None
        try:
            province_code = pieces[2]
        except IndexError:
            province_code = None
        return {
            'continent_code': pieces[0],
            'country_code': country_code,
            'province_code': province_code,
        }




class GeoValue(EqualityTupleMixin):
    geo_re = re.compile(
        r'^(?P<continent_code>\w\w)(-(?P<country_code>\w\w)(-(?P<subdivision_code>\w\w))?)?$'
    )

    @classmethod
    def _validate_geo(cls, code, validator_id=None):
        reasons = []
        match = cls.geo_re.match(code)
        if not match:
            reasons.append(
                ValidationReason(
                    f'invalid geo "{code}"', validator_id=validator_id
                )
            )
        return reasons

    def __init__(self, geo, values):
        self.code = geo
        match = self.geo_re.match(geo)
        self.continent_code = match.group('continent_code')
        self.country_code = match.group('country_code')
        self.subdivision_code = match.group('subdivision_code')
        self.values = sorted(values)



    def __repr__(self):
        return f"'Geo {self.continent_code} {self.country_code} {self.subdivision_code} {self.values}'"


class GeoValidator(RecordValidator):

    def validate(self, record_cls, name, fqdn, data, disabled=None):
        reasons = []
        try:
            geo = dict(data['geo'])
            deprecated(
                '`geo` records are DEPRECATED. `dynamic` records should be used instead. Will be removed in 2.0',
                stacklevel=99,
            )
            for code, values in geo.items():
                reasons.extend(
                    GeoValue._validate_geo(code, validator_id=self.id)
                )
                reasons.extend(
                    _process_value_validators(
                        record_cls._value_type,
                        values,
                        record_cls._type,
                        disabled=disabled,
                    )
                )
        except KeyError:
            pass
        return reasons


class _GeoMixin(ValuesMixin):

    VALIDATORS = [GeoValidator('geo', sets={'legacy'})]

    @classmethod
    def _schema(cls, value_schema):
        '''JSON Schema fragment describing the `geo` block.

        Keys are geo codes (continent, continent-country, or
        continent-country-subdivision); values are lists of record values.
        '''
        return {
            'type': 'object',
            'propertyNames': {'pattern': r'^[A-Z]{2}(-[A-Z]{2}(-[A-Z]{2})?)?$'},
            'additionalProperties': {
                'type': 'array',
                'items': value_schema,
                'minItems': 1,
            },
        }

    def __init__(self, zone, name, data, *args, **kwargs):
        super().__init__(zone, name, data, *args, **kwargs)
        try:
            self.geo = dict(data['geo'])
        except KeyError:
            self.geo = {}
        for code, values in self.geo.items():
            self.geo[code] = GeoValue(code, values)


    def changes(self, other, target):
        if target.SUPPORTS_GEO:
            if self.geo != other.geo:
                return Update(self, other)
        return super().changes(other, target)

    def __repr__(self):
        if self.geo:
            klass = self.__class__.__name__
            return f'<{klass} {self._type} {self.ttl}, {self.decoded_fqdn}, {self.values}, {self.geo}>'
        return super().__repr__()
