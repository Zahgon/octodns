
from collections import defaultdict
from logging import getLogger

from ..deprecation import deprecated
from .exception import RecordException


class ValidatorRegistry:
    log = getLogger('Record')

    def __init__(self):
        self.available_record = defaultdict(dict)
        self.available_value = defaultdict(dict)
        self.active_record = defaultdict(dict)
        self.active_value = defaultdict(dict)
        self.configured = False

    def register(self, validator, types=None, replace=False):
        if isinstance(validator, RecordValidator):
            registry = self.available_record
        elif isinstance(validator, ValueValidator):
            registry = self.available_value
        else:
            raise RecordException(
                f'{validator.__class__.__name__} must be a RecordValidator or ValueValidator instance'
            )
        keys = ('*',) if types is None else types
        for key in keys:
            bucket = registry[key]
            if validator.id in bucket:
                if not replace:
                    raise RecordException(
                        f'Validator id "{validator.id}" already registered for "{key}"'
                    )
                self.log.info(
                    'register: overriding built-in validator id "%s" for "%s"',
                    validator.id,
                    key,
                )
            bucket[validator.id] = validator

    def enable_sets(self, sets):
        self.configured = True
        self.reset_active()
        sets = set(sets)
        for available, active in (
            (self.available_record, self.active_record),
            (self.available_value, self.active_value),
        ):
            for _type, validators in available.items():
                for validator in validators.values():
                    if validator.sets is None or sets & validator.sets:
                        active[_type][validator.id] = validator



    def reset_active(self):
        self.active_record.clear()
        self.active_value.clear()



    def process_record(self, record_cls, name, fqdn, data, disabled=None):
        if not self.configured:
            self.log.warning(
                '_process_validators: no validators configured, automatically enabling legacy set'
            )
            self.enable_sets({'legacy'})
        disabled = disabled or {}
        reasons = []
        for key in ('*', record_cls._type):
            skip = disabled.get(key, ())
            for validator in self.active_record.get(key, {}).values():
                if validator.id in skip and not validator.id.startswith('_'):
                    continue
                try:
                    reasons.extend(
                        _as_reason(r, validator.id)
                        for r in validator.validate(
                            record_cls, name, fqdn, data, disabled=disabled
                        )
                    )
                except TypeError as e:
                    if "unexpected keyword argument 'disabled'" not in str(e):
                        raise
                    deprecated(
                        f'`validate` without the `disabled` param is DEPRECATED. Will be removed in 2.0. Class {validator.__class__.__name__}',
                        stacklevel=3,
                    )
                    reasons.extend(
                        _as_reason(r, validator.id)
                        for r in validator.validate(
                            record_cls, name, fqdn, data
                        )
                    )
        return reasons

    def process_values(self, value_type, values, _type, disabled=None):
        disabled = disabled or {}
        reasons = []
        legacy = getattr(value_type, 'validate', None)
        if legacy is not None:
            deprecated(
                f'`{value_type.__name__}.validate` classmethod is DEPRECATED. Add a ValueValidator to `VALIDATORS` instead. Will be removed in 2.0',
                stacklevel=3,
            )
            legacy_id = f'{value_type.__name__}.validate'
            reasons.extend(
                _as_reason(r, legacy_id, warn=False)
                for r in legacy(values, _type)
            )
        for key in ('*', _type):
            skip = disabled.get(key, ())
            for validator in self.active_value.get(key, {}).values():
                if validator.id in skip and not validator.id.startswith('_'):
                    continue
                reasons.extend(
                    _as_reason(r, validator.id)
                    for r in validator.validate(value_type, values, _type)
                )
        return reasons


class ValidationReason(str):

    def __new__(cls, reason, records=(), validator_id=None):
        return super().__new__(cls, reason)

    def __init__(self, reason, records=(), validator_id=None):
        if validator_id is None:
            deprecated(
                'omitting `validator_id` is DEPRECATED. It will be a required parameter as of 2.0',
                stacklevel=3,
            )
        self.validator_id = validator_id
        self.reason = reason
        self.records = set(records)


    def __str__(self):
        msg = self.reason
        contexts = {
            r.context for r in self.records if getattr(r, 'context', None)
        }
        if contexts:
            msg += f" ({', '.join(sorted(contexts))})"
        if self.validator_id:
            msg += f', via: {self.validator_id}'
        return msg

    def __repr__(self):
        return self.reason


def _as_reason(reason, validator_id, warn=True):
    if not isinstance(reason, ValidationReason):
        if warn:
            deprecated(
                'validators returning `str` reasons is DEPRECATED; return `ValidationReason`. Will be required in 2.0',
                stacklevel=4,
            )
        return ValidationReason(reason, validator_id=validator_id)
    if reason.validator_id is None:
        reason.validator_id = validator_id
    return reason


class RecordValidator:

    def __init__(self, id, sets=None):
        '''
        :param id: Non-empty identifier for this validator instance. Used
                   to look up the validator in the registry and to
                   reference it in config (for enabling/disabling, etc.).
        :param sets: Iterable of set names this validator belongs to, or
                     ``None`` (the default) to always activate regardless of
                     ``manager.enabled``. Pass an explicit set such as
                     ``sets={'legacy'}`` to opt into set-based filtering.
        '''
        if not id:
            raise ValueError(
                f'{self.__class__.__name__} requires a non-empty id'
            )
        self.id = id
        self.sets = set(sets) if sets is not None else None

    def validate(self, record_cls, name, fqdn, data, disabled=None):
        '''
        Validate a record's non-value attributes.

        Parameters
        ----------
        record_cls : type
            The concrete ``Record`` subclass being validated. Validators
            that need access to record class-level attributes (e.g.
            ``_type``, ``_value_type``) should read them from
            ``record_cls``. Per-instance configuration should live on
            ``self``, not on ``record_cls``.
        name : str
            The record's name relative to its zone (``''`` for the zone
            root). Already ``idna_encode``'d.
        fqdn : str
            The record's fully-qualified domain name (``name`` + zone name).
        data : dict
            The raw record config dict (as loaded from YAML/JSON) including
            ``ttl``, ``type``, ``value``/``values``, and any type-specific
            fields like ``dynamic``, ``geo``, or ``octodns``.
        disabled : dict or None
            The zone's per-type map of disabled validator ids (``record_cls
            ._type`` or ``'*'`` -> set of ids), as configured via the zone's
            ``validators.record.disable_validators``. Most validators can
            ignore this; it only matters to validators that themselves
            dispatch to other validators (e.g. value-type bridges, ``geo``
            and ``dynamic`` validators), which must forward it along so the
            disabled ids are honored down the chain.

        Returns
        -------
        list[ValidationReason]
            A list of ``ValidationReason`` objects describing validation
            failures — construct each with ``ValidationReason(reason,
            validator_id=self.id)``. Must return an empty list when the
            record is valid. Reasons from multiple validators are
            concatenated by the caller, so each reason must stand alone
            without context from the others. Returning bare ``str``
            reasons is DEPRECATED — the registry wraps them in
            ``ValidationReason`` and emits a deprecation warning; support
            will be removed in 2.0.

        Notes
        -----
        Implementations must not raise on invalid input — all failures are
        reported via the returned list. Reason text is surfaced verbatim
        in ``ValidationError`` messages, so phrasing and punctuation
        should be stable across releases.

        Third-party validators that predate the ``disabled`` parameter and
        implement ``validate(self, record_cls, name, fqdn, data)`` continue to
        work: the caller detects the ``TypeError`` and falls back to calling
        without it, emitting a deprecation warning. Support for the
        parameter-less form will be removed in 2.0.
        '''
        return []


class ValueValidator:

    def __init__(self, id, sets=None):
        '''
        :param id: Non-empty identifier for this validator instance. Used
                   to look up the validator in the registry and to
                   reference it in config (for enabling/disabling, etc.).
        :param sets: Iterable of set names this validator belongs to, or
                     ``None`` (the default) to always activate regardless of
                     ``manager.enabled``. Pass an explicit set such as
                     ``sets={'legacy'}`` to opt into set-based filtering.
        '''
        if not id:
            raise ValueError(
                f'{self.__class__.__name__} requires a non-empty id'
            )
        self.id = id
        self.sets = set(sets) if sets is not None else None

    def validate(self, value_cls, data, _type):
        '''
        Validate a record's rdata values.

        Parameters
        ----------
        value_cls : type
            The concrete value class being validated (e.g. ``MxValue``,
            ``_Ipv4Value``). Validators that need access to value
            class-level attributes (e.g. ``VALID_ALGORITHMS``,
            ``_address_type``) should read them from ``value_cls``.
            Per-instance configuration should live on ``self``, not on
            ``value_cls``.
        data : list | tuple | str | dict
            The rdata to validate. For multi-value record types this is a
            list/tuple of value dicts or strings; for single-value types
            it may be a bare value. Most validators iterate ``data``
            directly — when a validator needs to accept either form it
            should normalize with ``if not isinstance(data, (list,
            tuple)): data = (data,)``.
        _type : str
            The record type string (e.g. ``'MX'``, ``'A'``). Passed
            through to helpers like ``_check_target_format`` which format
            it into their reason strings.

        Returns
        -------
        list[ValidationReason]
            A list of ``ValidationReason`` objects describing validation
            failures — construct each with ``ValidationReason(reason,
            validator_id=self.id)``. Must return an empty list when the
            values are valid. Reasons from multiple validators are
            concatenated by the caller, so each reason must stand alone
            without context from the others. Returning bare ``str``
            reasons is DEPRECATED — the registry wraps them in
            ``ValidationReason`` and emits a deprecation warning; support
            will be removed in 2.0.

        Notes
        -----
        Implementations must not raise on invalid input — all failures
        are reported via the returned list. Reason strings are surfaced
        verbatim in ``ValidationError`` messages, so phrasing and
        punctuation should be stable across releases.
        '''
        return []
