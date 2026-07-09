

from .validator import ValidationReason, ValueValidator


class IpValueValidator(ValueValidator):

    def validate(self, value_cls, data, _type):
        if not isinstance(data, (list, tuple)):
            data = (data,)
        if len(data) == 0:
            return [ValidationReason('missing value(s)', validator_id=self.id)]
        reasons = []
        for value in data:
            if value == '':
                reasons.append(
                    ValidationReason('empty value', validator_id=self.id)
                )
            elif value is None:
                reasons.append(
                    ValidationReason('missing value(s)', validator_id=self.id)
                )
            else:
                try:
                    value_cls._address_type(str(value))
                except Exception:
                    addr_name = value_cls._address_name
                    reasons.append(
                        ValidationReason(
                            f'invalid {addr_name} address "{value}"',
                            validator_id=self.id,
                        )
                    )
        return reasons


class _IpValue(str):
    VALIDATORS = [IpValueValidator('ip-value-rfc', sets={'legacy', 'strict'})]


    @classmethod
    def _schema(cls):
        return {'type': 'string', 'format': cls._address_name.lower()}


    def __new__(cls, v):
        v = str(cls._address_type(v))
        return super().__new__(cls, v)


    def template(self, params):
        return self


_IpAddress = _IpValue
