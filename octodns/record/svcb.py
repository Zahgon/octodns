
from base64 import b64decode
from binascii import Error as binascii_error
from ipaddress import AddressValueError, IPv4Address, IPv6Address

from ..equality import EqualityTupleMixin
from ..idna import idna_encode
from .base import Record, ValuesMixin, unquote
from .chunked import _ChunkedValue, chunked_value_validator
from .rr import RrParseError
from .target import _check_target_format, _check_target_trailing_dot
from .validator import ValidationReason, ValueValidator

SUPPORTED_PARAMS = {}


















def validate_svckey_number(paramkey, validator_id=None):
    try:
        paramkeynum = int(paramkey[3:])
        if 7 < paramkeynum > 65535:
            return [
                ValidationReason(
                    f'SvcParam key "{paramkey}" has wrong key number',
                    validator_id=validator_id,
                )
            ]
    except ValueError:
        return [
            ValidationReason(
                f'SvcParam key "{paramkey}" has wrong format',
                validator_id=validator_id,
            )
        ]
    return []






SUPPORTED_PARAMS = {
    'no-default-alpn': {'key_num': 2, 'has_arg': False},
    'alpn': {
        'key_num': 1,
        'validate': validate_svcparam_alpn,
        'parse_rdata_text': parse_rdata_text_svcparamvalue_list,
    },
    'port': {'key_num': 3, 'validate': validate_svcparam_port},
    'ipv4hint': {
        'key_num': 4,
        'validate': validate_svcparam_ipv4hint,
        'parse_rdata_text': parse_rdata_text_svcparamvalue_list,
    },
    'ipv6hint': {
        'key_num': 6,
        'validate': validate_svcparam_ipv6hint,
        'parse_rdata_text': parse_rdata_text_svcparamvalue_list,
    },
    'mandatory': {
        'key_num': 0,
        'validate': validate_svcparam_mandatory,
        'parse_rdata_text': parse_rdata_text_svcparamvalue_list,
    },
    'ech': {'key_num': 5, 'validate': validate_svcparam_ech},
}


class SvcbValueValidator(ValueValidator):

    def validate(self, value_cls, data, _type):
        reasons = []
        for value in data:
            svcpriority = -1
            if 'svcpriority' not in value:
                reasons.append(
                    ValidationReason(
                        'missing svcpriority', validator_id=self.id
                    )
                )
            else:
                try:
                    svcpriority = int(value.get('svcpriority', 0))
                    if svcpriority < 0 or svcpriority > 65535:
                        reasons.append(
                            ValidationReason(
                                f'invalid priority "{svcpriority}"',
                                validator_id=self.id,
                            )
                        )
                except ValueError:
                    reasons.append(
                        ValidationReason(
                            f'invalid priority "{value["svcpriority"]}"',
                            validator_id=self.id,
                        )
                    )

            reasons += _check_target_format(
                value.get('targetname'),
                _type,
                'targetname',
                validator_id=self.id,
            )

            if 'svcparams' in value:
                svcparams = value.get('svcparams', dict())
                if svcpriority == 0 and len(svcparams) != 0:
                    reasons.append(
                        ValidationReason(
                            'svcparams set on AliasMode SVCB record',
                            validator_id=self.id,
                        )
                    )
                for svcparamkey, svcparamvalue in svcparams.items():
                    if svcparamkey.startswith('key'):
                        reasons += validate_svckey_number(
                            svcparamkey, validator_id=self.id
                        )
                        continue
                    if (
                        svcparamkey not in SUPPORTED_PARAMS.keys()
                        and not svcparamkey.startswith('key')
                    ):
                        reasons.append(
                            ValidationReason(
                                f'Unknown SvcParam {svcparamkey}',
                                validator_id=self.id,
                            )
                        )
                        continue
                    if SUPPORTED_PARAMS[svcparamkey].get('has_arg', True):
                        reasons += SUPPORTED_PARAMS[svcparamkey]['validate'](
                            svcparamvalue, validator_id=self.id
                        )
                    if (
                        not SUPPORTED_PARAMS[svcparamkey].get('has_arg', True)
                        and svcparamvalue is not None
                    ):
                        reasons.append(
                            ValidationReason(
                                f'SvcParam {svcparamkey} has value when it should not',
                                validator_id=self.id,
                            )
                        )

        return reasons


class _SvcbValueBase(EqualityTupleMixin, dict):
    @classmethod
    def _schema(cls):
        return {
            'type': 'object',
            'required': ['svcpriority', 'targetname'],
            'properties': {
                'svcpriority': {
                    'type': 'integer',
                    'minimum': 0,
                    'maximum': 65535,
                },
                'targetname': {'type': 'string'},
                'svcparams': {'type': 'object', 'additionalProperties': True},
            },
        }



    def __init__(self, value):
        super().__init__(
            {
                'svcpriority': int(value['svcpriority']),
                'targetname': idna_encode(value['targetname']),
                'svcparams': value.get('svcparams', dict()),
            }
        )








    def template(self, params):
        if '{' not in self.targetname:
            return self
        new = self.__class__(self)
        new.targetname = new.targetname.format(**params)
        return new

    def __hash__(self):
        return hash(self.__repr__())


    def __repr__(self):
        return f"'{self.rdata_text}'"


class SvcbValueBestPracticeValidator(ValueValidator):

    def validate(self, value_cls, data, _type):
        reasons = []
        for value in data:
            reasons += _check_target_trailing_dot(
                value.get('targetname'),
                _type,
                'targetname',
                validator_id=self.id,
            )
        return reasons


class SvcbValue(_SvcbValueBase):
    VALIDATORS = [
        SvcbValueValidator('svcb-value-rfc', sets={'legacy', 'strict'}),
        SvcbValueBestPracticeValidator(
            'svcb-value-best-practice', sets={'best-practice'}
        ),
    ]


class SvcbRecord(ValuesMixin, Record):
    REFERENCES = (
        'https://datatracker.ietf.org/doc/html/rfc9460',
        'https://datatracker.ietf.org/doc/html/rfc9461',
        'https://datatracker.ietf.org/doc/html/rfc9462',
    )
    _type = 'SVCB'
    _value_type = SvcbValue


Record.register_type(SvcbRecord)
