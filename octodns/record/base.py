
from collections import defaultdict
from copy import deepcopy
from logging import getLogger

from ..context import ContextDict
from ..deprecation import deprecated
from ..equality import EqualityTupleMixin
from ..idna import IdnaError, idna_decode, idna_encode
from .change import Update
from .exception import RecordException, ValidationError
from .validator import RecordValidator, ValidationReason, ValidatorRegistry


def unquote(s):
    if s and s[0] in ('"', "'"):
        return s[1:-1]
    return s


class NameValidator(RecordValidator):

    def validate(self, record_cls, name, fqdn, data, disabled=None):
        reasons = []
        if name == '@':
            reasons.append(
                ValidationReason(
                    'invalid name "@", use "" instead', validator_id=self.id
                )
            )
        n = len(fqdn)
        if n > 253:
            reasons.append(
                ValidationReason(
                    f'invalid fqdn, "{idna_decode(fqdn)}" is too long at {n} chars, max is 253',
                    validator_id=self.id,
                )
            )
        for label in name.split('.'):
            n = len(label)
            if n > 63:
                reasons.append(
                    ValidationReason(
                        f'invalid label, "{label}" is too long at {n} chars, max is 63',
                        validator_id=self.id,
                    )
                )
        if '..' in name or name.endswith('.'):
            reasons.append(
                ValidationReason(
                    f'invalid name, double `.` in "{idna_decode(fqdn)}"',
                    validator_id=self.id,
                )
            )
        return reasons


class TtlValidator(RecordValidator):

    def validate(self, record_cls, name, fqdn, data, disabled=None):
        reasons = []
        try:
            ttl = int(data['ttl'])
            if ttl < 0:
                reasons.append(
                    ValidationReason('invalid ttl', validator_id=self.id)
                )
        except KeyError:
            reasons.append(
                ValidationReason('missing ttl', validator_id=self.id)
            )
        return reasons


class HealthcheckValidator(RecordValidator):

    def validate(self, record_cls, name, fqdn, data, disabled=None):
        reasons = []
        try:
            if data['octodns']['healthcheck']['protocol'] not in (
                'HTTP',
                'HTTPS',
                'ICMP',
                'TCP',
                'UDP',
            ):
                reasons.append(
                    ValidationReason(
                        'invalid healthcheck protocol', validator_id=self.id
                    )
                )
        except KeyError:
            pass
        return reasons


class ValueTypeValidator(RecordValidator):

    def __init__(self):
        super().__init__(id='_value-type')

    def validate(self, record_cls, name, fqdn, data, disabled=None):
        return _process_value_validators(
            record_cls._value_type,
            data.get('value', None),
            record_cls._type,
            disabled=disabled,
        )


class ValuesTypeValidator(RecordValidator):

    def __init__(self):
        super().__init__(id='_values-type')

    def validate(self, record_cls, name, fqdn, data, disabled=None):
        values = data.get('values', data.get('value', []))
        values = (
            values
            if isinstance(values, (list, tuple))
            else ([] if values is None else [values])
        )
        return _process_value_validators(
            record_cls._value_type, values, record_cls._type, disabled=disabled
        )


class Record(EqualityTupleMixin):
    log = getLogger('Record')

    def __init_subclass__(cls, **kwargs):
        super().__init_subclass__(**kwargs)
        if 'validate' in cls.__dict__:
            deprecated(
                f'`{cls.__name__}.validate` override is DEPRECATED. Add a RecordValidator to `VALIDATORS` instead. Will be removed in 2.0',
                stacklevel=3,
            )

    REFERENCES = (
        'https://datatracker.ietf.org/doc/html/rfc1035',
        'https://datatracker.ietf.org/doc/html/rfc1123',
        'https://datatracker.ietf.org/doc/html/rfc2181',
        'https://datatracker.ietf.org/doc/html/rfc4592',
        'https://datatracker.ietf.org/doc/html/rfc5890',
    )

    _CLASSES = {}
    validators = ValidatorRegistry()

    @classmethod
    def register_type(cls, _class, _type=None):
        if _type is None:
            _type = _class._type
        existing = cls._CLASSES.get(_type)
        if existing:
            module = existing.__module__
            name = existing.__name__
            msg = f'Type "{_type}" already registered by {module}.{name}'
            raise RecordException(msg)
        cls._CLASSES[_type] = _class
        for klass in _class.__mro__:
            for validator in klass.__dict__.get('VALIDATORS', ()):
                cls.register_validator(validator, types=[_type])
        vt = getattr(_class, '_value_type', None)
        for validator in getattr(vt, 'VALIDATORS', ()):
            cls.register_validator(validator, types=[_type])

    @classmethod
    def registered_types(cls):
        return cls._CLASSES

    @classmethod
    def register_validator(cls, validator, types=None, replace=False):
        cls.validators.register(validator, types=types, replace=replace)






    @classmethod
    def new(cls, zone, name, data, source=None, lenient=False):
        reasons = []
        try:
            name = idna_encode(str(name))
        except IdnaError as e:
            reasons.append(str(e))
            name = str(name)

        if ' ' in name or '\t' in name:
            reasons.append('invalid record, whitespace is not allowed')

        fqdn = f'{name}.{zone.name}' if name else zone.name
        context = getattr(data, 'context', None)
        try:
            _type = data['type']
        except KeyError:
            msg = f'Invalid record {idna_decode(fqdn)}, missing type'
            if context:
                msg += f', {context}'
            raise Exception(msg)
        try:
            _class = cls._CLASSES[_type]
        except KeyError:
            msg = f'Unknown record type: "{_type}"'
            if context:
                msg += f', {context}'
            raise Exception(msg)
        disabled = zone.disabled_record_validators
        try:
            reasons.extend(_class.validate(name, fqdn, data, disabled=disabled))
        except TypeError as e:
            if "unexpected keyword argument 'disabled'" not in str(e):
                raise
            deprecated(
                f'`validate` without the `disabled` param is DEPRECATED. Will be removed in 2.0. Class {_class.__name__}',
                stacklevel=3,
            )
            reasons.extend(_class.validate(name, fqdn, data))
        try:
            lenient |= data['octodns']['lenient']
        except KeyError:
            pass
        if reasons:
            if lenient:
                cls.log.warning(
                    ValidationError.build_message(fqdn, reasons, context)
                )
            else:
                raise ValidationError(fqdn, reasons, context)
        return _class(zone, name, data, source=source, context=context)

    @classmethod
    def _process_validators(cls, name, fqdn, data, disabled=None):
        return cls.validators.process_record(
            cls, name, fqdn, data, disabled=disabled
        )

    @classmethod
    def validate(cls, name, fqdn, data, disabled=None):
        return cls._process_validators(name, fqdn, data, disabled=disabled)



    def __init__(self, zone, name, data, source=None, context=None):
        self.zone = zone
        if name:
            self.name = idna_encode(str(name))
            self.decoded_name = idna_decode(self.name)
        else:
            self.name = self.decoded_name = name
        self.log.debug(
            '__init__: zone.name=%s, type=%11s, name=%s',
            zone.decoded_name,
            self.__class__.__name__,
            self.decoded_name,
        )
        self.source = source
        self.context = context
        self.ttl = int(data['ttl'])

        self.octodns = data.get('octodns', {})















    def changes(self, other, target):
        if self.ttl != other.ttl:
            return Update(self, other)

    def copy(self, zone=None, value=None, values=None, lenient=True):
        data = self.data
        data['type'] = self._type

        if values is not None:
            data.pop('value', None)
            data['values'] = values
        elif value is not None:
            data.pop('values', None)
            data['value'] = value

        return Record.new(
            zone if zone else self.zone,
            self.name,
            data,
            self.source,
            lenient=lenient,
        )


    def __hash__(self):
        return f'{self.name}:{self._type}'.__hash__()


    def __repr__(self):
        raise NotImplementedError('Abstract base class, __repr__ required')


def _process_value_validators(value_type, values, _type, disabled=None):
    return Record.validators.process_values(
        value_type, values, _type, disabled=disabled
    )


class ValuesMixin(object):
    VALIDATORS = [ValuesTypeValidator()]


    def __init__(self, zone, name, data, source=None, context=None):
        super().__init__(zone, name, data, source=source, context=context)

        values = data.get('values', data.get('value', []))
        values = values if isinstance(values, (list, tuple)) else [values]
        self.values = sorted(self._value_type.process(values))

    def changes(self, other, target):
        if self.values != other.values:
            return Update(self, other)
        return super().changes(other, target)




    def __repr__(self):
        values = "', '".join([str(v) for v in self.values])
        klass = self.__class__.__name__
        octodns = ''
        if self.octodns:
            octodns = f', {self.octodns}'
        return f"<{klass} {self._type} {self.ttl}, {self.decoded_fqdn}, ['{values}']{octodns}>"


class ValueMixin(object):
    VALIDATORS = [ValueTypeValidator()]


    def __init__(self, zone, name, data, source=None, context=None):
        super().__init__(zone, name, data, source=source, context=context)
        self.value = self._value_type.process(data['value'])

    def changes(self, other, target):
        if self.value != other.value:
            return Update(self, other)
        return super().changes(other, target)



    def __repr__(self):
        klass = self.__class__.__name__
        octodns = ''
        if self.octodns:
            octodns = f', {self.octodns}'
        return f'<{klass} {self._type} {self.ttl}, {self.decoded_fqdn}, {self.value}{octodns}>'


Record.register_validator(NameValidator('name-rfc', sets={'legacy', 'strict'}))
Record.register_validator(TtlValidator('ttl-rfc', sets={'legacy', 'strict'}))
Record.register_validator(
    HealthcheckValidator('healthcheck', sets={'legacy', 'strict'})
)
