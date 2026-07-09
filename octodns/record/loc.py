
from ..equality import EqualityTupleMixin
from .base import Record, ValuesMixin, unquote
from .rr import RrParseError
from .validator import ValidationReason, ValueValidator


class LocValueValidator(ValueValidator):

    def validate(self, value_cls, data, _type):
        int_keys = [
            'lat_degrees',
            'lat_minutes',
            'long_degrees',
            'long_minutes',
        ]

        float_keys = [
            'lat_seconds',
            'long_seconds',
            'altitude',
            'size',
            'precision_horz',
            'precision_vert',
        ]

        direction_keys = ['lat_direction', 'long_direction']

        reasons = []
        for value in data:
            for key in int_keys:
                try:
                    int(value[key])
                    if (
                        (
                            key == 'lat_degrees'
                            and not 0 <= int(value[key]) <= 90
                        )
                        or (
                            key == 'long_degrees'
                            and not 0 <= int(value[key]) <= 180
                        )
                        or (
                            key in ['lat_minutes', 'long_minutes']
                            and not 0 <= int(value[key]) <= 59
                        )
                    ):
                        reasons.append(
                            ValidationReason(
                                f'invalid value for {key} "{value[key]}"',
                                validator_id=self.id,
                            )
                        )
                except KeyError:
                    reasons.append(
                        ValidationReason(f'missing {key}', validator_id=self.id)
                    )
                except ValueError:
                    reasons.append(
                        ValidationReason(
                            f'invalid {key} "{value[key]}"',
                            validator_id=self.id,
                        )
                    )

            for key in float_keys:
                try:
                    float(value[key])
                    if (
                        (
                            key in ['lat_seconds', 'long_seconds']
                            and not 0 <= float(value[key]) <= 59.999
                        )
                        or (
                            key == 'altitude'
                            and not -100000.00
                            <= float(value[key])
                            <= 42849672.95
                        )
                        or (
                            key in ['size', 'precision_horz', 'precision_vert']
                            and not 0 <= float(value[key]) <= 90000000.00
                        )
                    ):
                        reasons.append(
                            ValidationReason(
                                f'invalid value for {key} "{value[key]}"',
                                validator_id=self.id,
                            )
                        )
                except KeyError:
                    reasons.append(
                        ValidationReason(f'missing {key}', validator_id=self.id)
                    )
                except ValueError:
                    reasons.append(
                        ValidationReason(
                            f'invalid {key} "{value[key]}"',
                            validator_id=self.id,
                        )
                    )

            for key in direction_keys:
                try:
                    str(value[key])
                    if key == 'lat_direction' and value[key] not in ['N', 'S']:
                        reasons.append(
                            ValidationReason(
                                f'invalid direction for {key} "{value[key]}"',
                                validator_id=self.id,
                            )
                        )
                    if key == 'long_direction' and value[key] not in ['E', 'W']:
                        reasons.append(
                            ValidationReason(
                                f'invalid direction for {key} "{value[key]}"',
                                validator_id=self.id,
                            )
                        )
                except KeyError:
                    reasons.append(
                        ValidationReason(f'missing {key}', validator_id=self.id)
                    )
        return reasons


class LocValue(EqualityTupleMixin, dict):

    VALIDATORS = [LocValueValidator('loc-value-rfc', sets={'legacy', 'strict'})]

    @classmethod
    def _schema(cls):
        return {
            'type': 'object',
            'required': [
                'lat_degrees',
                'lat_minutes',
                'lat_seconds',
                'lat_direction',
                'long_degrees',
                'long_minutes',
                'long_seconds',
                'long_direction',
                'altitude',
                'size',
                'precision_horz',
                'precision_vert',
            ],
            'properties': {
                'lat_degrees': {'type': 'integer', 'minimum': 0, 'maximum': 90},
                'lat_minutes': {'type': 'integer', 'minimum': 0, 'maximum': 59},
                'lat_seconds': {
                    'type': 'number',
                    'minimum': 0,
                    'maximum': 59.999,
                },
                'lat_direction': {'enum': ['N', 'S']},
                'long_degrees': {
                    'type': 'integer',
                    'minimum': 0,
                    'maximum': 180,
                },
                'long_minutes': {
                    'type': 'integer',
                    'minimum': 0,
                    'maximum': 59,
                },
                'long_seconds': {
                    'type': 'number',
                    'minimum': 0,
                    'maximum': 59.999,
                },
                'long_direction': {'enum': ['E', 'W']},
                'altitude': {
                    'type': 'number',
                    'minimum': -100000.00,
                    'maximum': 42849672.95,
                },
                'size': {
                    'type': 'number',
                    'minimum': 0,
                    'maximum': 90000000.00,
                },
                'precision_horz': {
                    'type': 'number',
                    'minimum': 0,
                    'maximum': 90000000.00,
                },
                'precision_vert': {
                    'type': 'number',
                    'minimum': 0,
                    'maximum': 90000000.00,
                },
            },
        }



    def __init__(self, value):
        super().__init__(
            {
                'lat_degrees': int(value['lat_degrees']),
                'lat_minutes': int(value['lat_minutes']),
                'lat_seconds': float(value['lat_seconds']),
                'lat_direction': value['lat_direction'].upper(),
                'long_degrees': int(value['long_degrees']),
                'long_minutes': int(value['long_minutes']),
                'long_seconds': float(value['long_seconds']),
                'long_direction': value['long_direction'].upper(),
                'altitude': float(value['altitude']),
                'size': float(value['size']),
                'precision_horz': float(value['precision_horz']),
                'precision_vert': float(value['precision_vert']),
            }
        )



























    def template(self, params):
        return self

    def __hash__(self):
        return hash(
            (
                self.lat_degrees,
                self.lat_minutes,
                self.lat_seconds,
                self.lat_direction,
                self.long_degrees,
                self.long_minutes,
                self.long_seconds,
                self.long_direction,
                self.altitude,
                self.size,
                self.precision_horz,
                self.precision_vert,
            )
        )


    def __repr__(self):
        return (
            f"'{self.lat_degrees} {self.lat_minutes} "
            f"{self.lat_seconds:.3f} {self.lat_direction} "
            f"{self.long_degrees} {self.long_minutes} "
            f"{self.long_seconds:.3f} {self.long_direction} "
            f"{self.altitude:.2f}m {self.size:.2f}m "
            f"{self.precision_horz:.2f}m {self.precision_vert:.2f}m'"
        )


class LocRecord(ValuesMixin, Record):
    REFERENCES = ('https://datatracker.ietf.org/doc/html/rfc1876',)
    _type = 'LOC'
    _value_type = LocValue


Record.register_type(LocRecord)
