
import ipaddress

from fqdn import FQDN

from ..idna import idna_encode
from .validator import ValidationReason, ValueValidator


def _check_target_format(target, _type, key='value', validator_id=None):
    if not target:
        return [ValidationReason(f'missing {key}', validator_id=validator_id)]
    if target == '.' and _type in ['HTTPS', 'MX', 'SVCB', 'SRV']:
        return []
    if '{' in target and '}' in target:
        return []
    target = idna_encode(target)
    if not FQDN(str(target), allow_underscores=True).is_valid:
        return [
            ValidationReason(
                f'{_type} {key} "{target}" is not a valid FQDN',
                validator_id=validator_id,
            )
        ]
    return []


def _check_target_not_ip(target, _type, key='value', validator_id=None):
    if not target or target == '.':
        return []
    if '{' in target and '}' in target:
        return []

    t = target.rstrip('.')
    try:
        ipaddress.ip_address(t)
        return [
            ValidationReason(
                f'{_type} {key} "{target}" is an IP address',
                validator_id=validator_id,
            )
        ]
    except ValueError:
        pass
    return []


def _check_target_trailing_dot(target, _type, key='value', validator_id=None):
    if not target:
        return []
    if target == '.' and _type in ['HTTPS', 'MX', 'SVCB', 'SRV']:
        return []
    if '{' in target and '}' in target:
        return []
    target = idna_encode(target)
    if not target.endswith('.'):
        return [
            ValidationReason(
                f'{_type} {key} "{target}" missing trailing .',
                validator_id=validator_id,
            )
        ]
    return []


class TargetValueValidator(ValueValidator):

    def validate(self, value_cls, data, _type):
        return _check_target_format(data, _type, validator_id=self.id)


class TargetsValueValidator(ValueValidator):

    def validate(self, value_cls, data, _type):
        if not data:
            return [ValidationReason('missing value(s)', validator_id=self.id)]

        reasons = []
        for value in data:
            reasons += _check_target_format(value, _type, validator_id=self.id)

        return reasons


class TargetValueNotIpValidator(ValueValidator):

    def validate(self, value_cls, data, _type):
        return _check_target_not_ip(data, _type, validator_id=self.id)


class TargetsValueNotIpValidator(ValueValidator):

    def validate(self, value_cls, data, _type):
        reasons = []
        if data:
            for value in data:
                reasons += _check_target_not_ip(
                    value, _type, validator_id=self.id
                )
        return reasons


class TargetValueBestPracticeValidator(ValueValidator):

    def validate(self, value_cls, data, _type):
        return _check_target_trailing_dot(data, _type, validator_id=self.id)


class TargetsValueBestPracticeValidator(ValueValidator):

    def validate(self, value_cls, data, _type):
        reasons = []
        for value in data:
            reasons += _check_target_trailing_dot(
                value, _type, validator_id=self.id
            )
        return reasons


class _TargetValue(str):
    VALIDATORS = [
        TargetValueValidator('target-value-rfc', sets={'legacy', 'strict'}),
        TargetValueNotIpValidator('target-value-not-ip', sets={'strict'}),
        TargetValueBestPracticeValidator(
            'target-value-best-practice', sets={'best-practice'}
        ),
    ]


    @classmethod
    def _schema(cls):
        return {'type': 'string'}


    def __new__(cls, v):
        v = idna_encode(v)
        return super().__new__(cls, v)


    def template(self, params):
        if '{' not in self:
            return self
        return self.__class__(self.format(**params))


class _TargetsValue(str):
    VALIDATORS = [
        TargetsValueValidator('targets-value-rfc', sets={'legacy', 'strict'}),
        TargetsValueNotIpValidator('targets-value-not-ip', sets={'strict'}),
        TargetsValueBestPracticeValidator(
            'targets-value-best-practice', sets={'best-practice'}
        ),
    ]


    @classmethod
    def _schema(cls):
        return {'type': 'string'}


    def __new__(cls, v):
        v = idna_encode(v)
        return super().__new__(cls, v)


    def template(self, params):
        if '{' not in self:
            return self
        return self.__class__(self.format(**params))
