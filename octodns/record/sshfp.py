
import re

from ..equality import EqualityTupleMixin
from .base import Record, ValuesMixin, unquote
from .rr import RrParseError
from .validator import ValidationReason, ValueValidator


class SshfpValueValidator(ValueValidator):

    FINGERPRINT_LENGTHS = {1: 40, 2: 64}

    def validate(self, value_cls, data, _type):
        reasons = []
        for value in data:
            try:
                algorithm = int(value['algorithm'])
                if algorithm not in value_cls.VALID_ALGORITHMS:
                    reasons.append(
                        ValidationReason(
                            f'unrecognized algorithm "{algorithm}"',
                            validator_id=self.id,
                        )
                    )
            except KeyError:
                reasons.append(
                    ValidationReason('missing algorithm', validator_id=self.id)
                )
            except ValueError:
                reasons.append(
                    ValidationReason(
                        f'invalid algorithm "{value["algorithm"]}"',
                        validator_id=self.id,
                    )
                )
            fingerprint_type = None
            try:
                fingerprint_type = int(value['fingerprint_type'])
                if fingerprint_type not in value_cls.VALID_FINGERPRINT_TYPES:
                    reasons.append(
                        ValidationReason(
                            f'unrecognized fingerprint_type "{fingerprint_type}"',
                            validator_id=self.id,
                        )
                    )
            except KeyError:
                reasons.append(
                    ValidationReason(
                        'missing fingerprint_type', validator_id=self.id
                    )
                )
            except ValueError:
                reasons.append(
                    ValidationReason(
                        f'invalid fingerprint_type "{value["fingerprint_type"]}"',
                        validator_id=self.id,
                    )
                )
            if 'fingerprint' not in value:
                reasons.append(
                    ValidationReason(
                        'missing fingerprint', validator_id=self.id
                    )
                )
            elif fingerprint_type in self.FINGERPRINT_LENGTHS:
                expected = self.FINGERPRINT_LENGTHS[fingerprint_type]
                actual = len(value['fingerprint'])
                if actual != expected:
                    reasons.append(
                        ValidationReason(
                            f'fingerprint length {actual} does not match fingerprint_type {fingerprint_type} (expected {expected})',
                            validator_id=self.id,
                        )
                    )
        return reasons


class SshfpValueRfcValidator(ValueValidator):

    _hex_re = re.compile(r'^[0-9a-fA-F]+$')
    _fingerprint_type_lengths = {1: 40, 2: 64}

    def validate(self, value_cls, data, _type):
        reasons = []
        for value in data:
            fingerprint_type = None
            for field, max_val in (
                ('algorithm', 255),
                ('fingerprint_type', 255),
            ):
                if field not in value:
                    reasons.append(
                        ValidationReason(
                            f'missing {field}', validator_id=self.id
                        )
                    )
                else:
                    try:
                        int_val = int(value[field])
                        if not 0 <= int_val <= max_val:
                            reasons.append(
                                ValidationReason(
                                    f'invalid {field} "{int_val}"; must be 0-{max_val}',
                                    validator_id=self.id,
                                )
                            )
                        elif field == 'fingerprint_type':
                            fingerprint_type = int_val
                    except (ValueError, TypeError):
                        reasons.append(
                            ValidationReason(
                                f'invalid {field} "{value[field]}"',
                                validator_id=self.id,
                            )
                        )
            if 'fingerprint' not in value:
                reasons.append(
                    ValidationReason(
                        'missing fingerprint', validator_id=self.id
                    )
                )
            else:
                fp = value['fingerprint']
                if not fp or not self._hex_re.match(str(fp)):
                    reasons.append(
                        ValidationReason(
                            f'invalid fingerprint "{fp}"; must be hex',
                            validator_id=self.id,
                        )
                    )
                elif fingerprint_type in self._fingerprint_type_lengths:
                    expected = self._fingerprint_type_lengths[fingerprint_type]
                    if len(str(fp)) != expected:
                        reasons.append(
                            ValidationReason(
                                f'fingerprint must be {expected} hex characters for fingerprint_type {fingerprint_type}',
                                validator_id=self.id,
                            )
                        )
        return reasons


class SshfpValueBestPracticeValidator(ValueValidator):

    def validate(self, value_cls, data, _type):
        reasons = []
        for value in data:
            try:
                fp_type = int(value['fingerprint_type'])
            except (KeyError, ValueError, TypeError):
                continue
            if fp_type == 1:
                reasons.append(
                    ValidationReason(
                        'SSHFP fingerprint_type 1 (SHA-1) is deprecated; use fingerprint_type 2 (SHA-256)',
                        validator_id=self.id,
                    )
                )
        return reasons


class SshfpValue(EqualityTupleMixin, dict):
    VALID_ALGORITHMS = (1, 2, 3, 4)
    VALID_FINGERPRINT_TYPES = (1, 2)

    VALIDATORS = [
        SshfpValueValidator('sshfp-value', sets={'legacy'}),
        SshfpValueRfcValidator('sshfp-value-rfc', sets={'strict'}),
        SshfpValueBestPracticeValidator(
            'sshfp-value-best-practice', sets={'best-practice'}
        ),
    ]

    @classmethod
    def _schema(cls):
        return {
            'type': 'object',
            'required': ['algorithm', 'fingerprint_type', 'fingerprint'],
            'properties': {
                'algorithm': {'enum': list(cls.VALID_ALGORITHMS)},
                'fingerprint_type': {'enum': list(cls.VALID_FINGERPRINT_TYPES)},
                'fingerprint': {'type': 'string'},
            },
        }



    def __init__(self, value):
        super().__init__(
            {
                'algorithm': int(value['algorithm']),
                'fingerprint_type': int(value['fingerprint_type']),
                'fingerprint': str(value['fingerprint']).lower(),
            }
        )









    def template(self, params):
        if '{' not in self.fingerprint:
            return self
        new = self.__class__(self)
        new.fingerprint = new.fingerprint.format(**params)
        return new

    def __hash__(self):
        return hash(self.__repr__())


    def __repr__(self):
        return f"'{self.algorithm} {self.fingerprint_type} {self.fingerprint}'"


class SshfpRecord(ValuesMixin, Record):
    REFERENCES = (
        'https://datatracker.ietf.org/doc/html/rfc4255',
        'https://datatracker.ietf.org/doc/html/rfc6594',
        'https://datatracker.ietf.org/doc/html/rfc7479',
        'https://datatracker.ietf.org/doc/html/rfc8709',
    )
    _type = 'SSHFP'
    _value_type = SshfpValue


Record.register_type(SshfpRecord)
