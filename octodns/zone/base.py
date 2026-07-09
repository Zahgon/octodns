
import re
from collections import defaultdict
from logging import getLogger

from ..deprecation import deprecated
from ..idna import idna_decode, idna_encode
from ..record import Create, Delete
from .exception import ValidationError, ZoneException
from .validator import ZoneValidatorRegistry


class SubzoneRecordException(Exception):

    def __init__(self, msg, record):
        self.record = record

        if record.context:
            msg += f', {record.context}'

        super().__init__(msg)


class DuplicateRecordException(Exception):

    def __init__(self, msg, existing, new):
        self.existing = existing
        self.new = new

        if existing.context:
            if new.context:
                msg += f'\n  existing: {existing.context}\n  new:      {new.context}'
            else:
                msg += (
                    f'\n  existing: {existing.context}\n  new:      [UNKNOWN]'
                )
        elif new.context:
            msg += f'\n  existing: [UNKNOWN]\n  new:      {new.context}'

        super().__init__(msg)


class InvalidNameError(Exception):

    pass


class Zone(object):

    log = getLogger('Zone')
    validators = ZoneValidatorRegistry()

    REFERENCES = (
        'https://datatracker.ietf.org/doc/html/rfc1034',
        'https://datatracker.ietf.org/doc/html/rfc1035',
        'https://datatracker.ietf.org/doc/html/rfc2181',
        'https://datatracker.ietf.org/doc/html/rfc4592',
    )

    def __init__(
        self,
        name,
        sub_zones,
        update_pcent_threshold=None,
        delete_pcent_threshold=None,
        ignore_subzone_adds=False,
        context=None,
        validators=None,
    ):
        '''
        Initialize a DNS zone.

        :param name: The zone name (must end with a dot). Internationalized
                     domain names (IDN) are automatically encoded to IDNA format.
        :type name: str
        :param sub_zones: List of sub-zone names managed separately. Records
                          belonging to sub-zones will be rejected (except NS/DS
                          at the boundary).
        :type sub_zones: list[str]
        :param update_pcent_threshold: Override for maximum update percentage
                                       threshold. If None, uses provider default.
        :type update_pcent_threshold: float or None
        :param delete_pcent_threshold: Override for maximum delete percentage
                                       threshold. If None, uses provider default.
        :type delete_pcent_threshold: float or None
        :param ignore_subzone_adds: If True, silently drop records that belong
                                    under a configured sub-zone instead of
                                    raising. Useful when a source returns
                                    records that overlap a configured
                                    sub-zone. Records explicitly marked
                                    ``lenient=True`` keep their existing
                                    warn-and-add behavior.
        :type ignore_subzone_adds: bool
        :param context: The context in which the zone was defined (e.g. the
                        filename and line number it was found at).
        :type context: str or None
        :param validators: Per-zone validator configuration, additive to any
                    globally-disabled validators. Mirrors the shape of the
                    global ``manager.validators`` config::

                      {
                          'record': {'disable_validators': {'MX': ['mx-value']}},
                          'zone': {'disable_validators': ['dname-coexistence']},
                      }

                    Only ``disable_validators`` is currently honored (record
                    ids cover both record and value validators for the
                    type); other keys are accepted but ignored so config can
                    stay forward-compatible as more per-zone validator
                    controls are added. Framework bridge validators (ids
                    starting with ``_``) cannot be disabled and raise
                    ``ZoneException`` if listed.
        :type validators: dict or None

        :raises InvalidNameError: If the zone name is invalid (missing trailing
                                  dot, contains double dots, or has whitespace).
        :raises ZoneException: If ``validators`` lists a bridge validator id
                               (starting with ``_``) to disable.

        .. important::
           - Zone names must end with a dot (.)
           - Zone names are automatically encoded to IDNA format internally
           - Sub-zones prevent records from being added to the parent zone
        '''
        if not name[-1] == '.':
            raise InvalidNameError(
                f'Invalid zone name {name}, missing ending dot'
            )
        elif '..' in name:
            raise InvalidNameError(
                f'Invalid zone name {name}, double dot not allowed'
            )
        elif ' ' in name or '\t' in name:
            raise InvalidNameError(
                f'Invalid zone name {name}, whitespace not allowed'
            )

        self.name = idna_encode(str(name)) if name else name
        self.decoded_name = idna_decode(self.name)
        self.sub_zones = sub_zones
        self._records = defaultdict(set)
        self._root_ns = None
        self._utf8_name_re = re.compile(fr'\.?{idna_decode(name)}?$')
        self._idna_name_re = re.compile(fr'\.?{self.name}?$')

        self.update_pcent_threshold = update_pcent_threshold
        self.delete_pcent_threshold = delete_pcent_threshold
        self.ignore_subzone_adds = ignore_subzone_adds
        self.context = context

        self.validators_config = validators or {}
        self.disabled_record_validators, self.disabled_zone_validators = (
            self._parse_validators_config(self.validators_config)
        )

        self._origin = None

        self.log.debug('__init__: zone=%s, sub_zones=%s', self, sub_zones)


    @property
    def records(self):
        pass

    @property
    def root_ns(self):
        pass

    @classmethod
    def register_zone_validator(cls, validator, replace=False):
        cls.validators.register(validator, replace=replace)






    def validate(self, lenient=False):
        reasons = self.validators.process_zone(self)
        if not reasons:
            return

        reasons_to_raise = []
        reasons_to_warn = []
        for reason in reasons:
            if lenient or reason.lenient:
                reasons_to_warn.append(reason)
            else:
                reasons_to_raise.append(reason)

        if reasons_to_warn:
            self.log.warning(
                ValidationError.build_message(
                    self.decoded_name, reasons_to_warn, context=self.context
                )
            )

        if reasons_to_raise:
            raise ValidationError(
                self.decoded_name, reasons_to_raise, context=self.context
            )

    def get(self, name, type=None):
        '''
        Return records at the given name, optionally filtered by type.

        :param name: Record name relative to the zone (``''`` for the apex).
        :type name: str
        :param type: DNS record type to filter on (e.g. ``'MX'``), or ``None``
                     to return all types at that name.
        :type type: str or None
        :return: Set of matching records; empty set when none are found.
        :rtype: set[octodns.record.base.Record]
        '''
        if self._origin:
            return self._origin.get(name, type=type)
        records = self._records.get(name, ())
        if type is None:
            return set(records)
        return {r for r in records if r._type == type}

    def get_type(self, name, type):
        '''
        Return record of the specified type at the given name.

        :param name: Record name relative to the zone (``''`` for the apex).
        :type name: str
        :param type: DNS record type (e.g. ``'MX'``)
        :type type: str
        :return: Matching records; None when no matching record is found.
        :rtype: octodns.record.base.Record or None
        '''
        try:
            return next(iter(self.get(name, type=type)))
        except StopIteration:
            return None

    def hostname_from_fqdn(self, fqdn):
        '''
        Extract the hostname portion from a fully qualified domain name.

        Strips the zone name from the FQDN to get just the hostname portion.
        Handles both IDNA-encoded and UTF-8 domain names correctly.

        :param fqdn: Fully qualified domain name.
        :type fqdn: str

        :return: The hostname portion (without the zone name).
        :rtype: str

        Example::

          zone = Zone('example.com.', [])
          zone.hostname_from_fqdn('www.example.com.')  # Returns 'www'
          zone.hostname_from_fqdn('example.com.')      # Returns ''
        '''
        try:
            fqdn.encode('ascii')
            return self._idna_name_re.sub('', idna_encode(fqdn))
        except UnicodeEncodeError:
            return self._utf8_name_re.sub('', fqdn)

    def owns(self, _type, fqdn):
        '''
        Determine if this zone owns a given FQDN for a specific record type.

        Checks whether a record with the given FQDN and type should be managed
        by this zone, taking into account sub-zone boundaries. Records under
        sub-zones are not owned by the parent (except NS records at the exact
        sub-zone boundary).

        :param _type: The DNS record type (e.g., 'A', 'CNAME', 'NS').
        :type _type: str
        :param fqdn: Fully qualified domain name to check.
        :type fqdn: str

        :return: True if this zone owns the FQDN for this type, False otherwise.
        :rtype: bool

        .. important::
           - NS records at sub-zone boundaries are owned by the parent zone
           - All other records under sub-zones are not owned by the parent
           - FQDNs are automatically normalized (trailing dot added if missing)
        '''
        if fqdn[-1] != '.':
            fqdn = f'{fqdn}.'

        if fqdn == self.name:
            return True

        if not fqdn.endswith(f'.{self.name}'):
            return False

        hostname = self.hostname_from_fqdn(fqdn)
        if hostname in self.sub_zones:
            return _type == 'NS'

        for sub_zone in self.sub_zones:
            if hostname.endswith(f'.{sub_zone}'):
                return False

        return True

    def add_record(self, record, replace=False, lenient=False):
        '''
        Add a DNS record to this zone.

        Adds the provided record to the zone with validation. If this is a
        shallow copy (has an origin), it will be hydrated before adding.

        :param record: The DNS record to add to the zone.
        :type record: octodns.record.base.Record
        :param replace: If True, replace any existing record with the same name
                        and type. If False, raise an exception if a duplicate
                        exists.
        :type replace: bool
        :param lenient: If True, skip some validation checks (sub-zone checks,
                        CNAME coexistence checks). Useful when loading existing
                        data that may not be standards-compliant.
        :type lenient: bool

        :raises SubzoneRecordException: If the record belongs in a configured
                                        sub-zone (unless it's an NS/DS record
                                        at the boundary).
        :raises DuplicateRecordException: If a record with the same name and type
                                          already exists and ``replace=False``.

        .. important::
           - Automatically hydrates shallow copies on first modification
           - NS/DS records are allowed at sub-zone boundaries
           - CNAME records cannot coexist with other records at the same node
           - Use ``replace=True`` to update existing records
           - Use ``lenient=True`` when loading potentially non-compliant data
        '''
        if self._origin:
            self.hydrate()

        name = record.name
        new_lenient = record.lenient

        if name in self.sub_zones:
            if record._type not in ('NS', 'DS'):
                msg = f'Record {record.fqdn} is a managed sub-zone and not of type NS or DS'
                if lenient or new_lenient:
                    self.log.warning(msg)
                elif self.ignore_subzone_adds:
                    self.log.debug(f'{msg}, ignore.')
                    return
                else:
                    raise SubzoneRecordException(msg, record)
        else:
            for sub_zone in self.sub_zones:
                if name.endswith(f'.{sub_zone}'):
                    msg = f'Record {record.fqdn} is under a managed subzone'
                    if lenient or new_lenient:
                        self.log.warning(msg)
                    elif self.ignore_subzone_adds:
                        self.log.debug(f'{msg}, ignore.')
                        return
                    else:
                        raise SubzoneRecordException(msg, record)
                    break

        if replace:
            self._records[name].discard(record)

        node = self._records[name]
        if record in node:
            existing = [c for c in node if c == record][0]
            raise DuplicateRecordException(
                f'Duplicate record {record.fqdn}, type {record._type}',
                existing,
                record,
            )

        if record._type == 'NS' and record.name == '':
            self._root_ns = record

        node.add(record)

    def remove_record(self, record):
        '''
        Remove a DNS record from this zone.

        Removes the provided record from the zone. If this is a shallow copy
        (has an origin), it will be hydrated before removing.

        :param record: The DNS record to remove from the zone.
        :type record: octodns.record.base.Record

        .. important::
           - Automatically hydrates shallow copies on first modification
           - Clearing the root NS record (empty name) also clears the cached
             ``root_ns`` property
           - Silently succeeds if the record doesn't exist in the zone
        '''
        if self._origin:
            self.hydrate()

        if record._type == 'NS' and record.name == '':
            self._root_ns = None

        self._records[record.name].discard(record)


    def changes(self, desired, target):
        '''
        Compute the changes needed to transform this zone into the desired state.

        Compares this zone (existing state) with the desired zone and returns
        a list of changes (Creates, Updates, Deletes) required to make this
        zone match the desired state. Respects record-level include/exclude
        filtering and provider support.

        :param desired: The desired zone state to compare against.
        :type desired: Zone
        :param target: The target provider that will apply these changes. Used
                       to check record support and apply include/exclude rules.
        :type target: octodns.provider.base.BaseProvider

        :return: List of changes needed to transform this zone to the desired state.
        :rtype: list[octodns.record.change.Change]

        .. important::
           - Skips records marked as ``ignored``
           - Respects record-level ``included`` and ``excluded`` lists
           - Only includes changes for record types the target supports
           - Returns Creates, Updates (via record.changes), and Deletes
        '''
        self.log.debug('changes: zone=%s, target=%s', self, target)

        desired_records = {r: r for r in desired.records}

        changes = []

        for record in self.records:
            if record.ignored:
                continue
            elif len(record.included) > 0 and target.id not in record.included:
                self.log.debug(
                    'changes:  skipping record=%s %s - %s not included ',
                    record.fqdn,
                    record._type,
                    target.id,
                )
                continue
            elif target.id in record.excluded:
                self.log.debug(
                    'changes:  skipping record=%s %s - %s excluded ',
                    record.fqdn,
                    record._type,
                    target.id,
                )
                continue
            try:
                desired_record = desired_records[record]
                if desired_record.ignored:
                    continue
                elif (
                    len(desired_record.included) > 0
                    and target.id not in desired_record.included
                ):
                    self.log.debug(
                        'changes:  skipping record=%s %s - %s not included',
                        record.fqdn,
                        record._type,
                        target.id,
                    )
                    continue
                elif target.id in desired_record.excluded:
                    continue
            except KeyError:
                if not target.supports(record):
                    self.log.debug(
                        'changes:  skipping record=%s %s - %s does not support it',
                        record.fqdn,
                        record._type,
                        target.id,
                    )
                    continue
                self.log.debug(
                    'changes: zone=%s, removed record=%s', self, record
                )
                changes.append(Delete(record))
            else:
                change = record.changes(desired_record, target)
                if change:
                    self.log.debug(
                        'changes: zone=%s, modified\n    existing=%s,\n     desired=%s',
                        self,
                        record,
                        desired_record,
                    )
                    changes.append(change)
                else:
                    self.log.debug(
                        'changes: zone=%s, n.c. record=%s', self, record
                    )

        for record in desired.records - self.records:
            if record.ignored:
                continue
            elif len(record.included) > 0 and target.id not in record.included:
                self.log.debug(
                    'changes:  skipping record=%s %s - %s not included ',
                    record.fqdn,
                    record._type,
                    target.id,
                )
                continue
            elif target.id in record.excluded:
                self.log.debug(
                    'changes:  skipping record=%s %s - %s excluded ',
                    record.fqdn,
                    record._type,
                    target.id,
                )
                continue

            if not target.supports(record):
                self.log.debug(
                    'changes:  skipping record=%s %s - %s does not support it',
                    record.fqdn,
                    record._type,
                    target.id,
                )
                continue
            self.log.debug('changes: zone=%s, create record=%s', self, record)
            changes.append(Create(record))

        return changes

    def apply(self, changes):
        '''
        Apply a list of changes to this zone.

        Applies the provided changes by adding new/updated records and removing
        deleted records. Uses ``replace=True`` and ``lenient=True`` to handle
        updates and non-standard records gracefully.

        :param changes: List of changes to apply to the zone.
        :type changes: list[octodns.record.change.Change]

        .. important::
           - Delete changes remove the existing record
           - Create and Update changes add the new record with ``replace=True``
           - All adds use ``lenient=True`` to skip validation
           - Changes are applied in the order provided
        '''
        for change in changes:
            if isinstance(change, Delete):
                self.remove_record(change.existing)
            else:
                self.add_record(change.new, replace=True, lenient=True)

    def hydrate(self):
        '''
        Convert a shallow copy into a hydrated copy with its own record references.

        Hydration copies all records from the origin zone into this zone,
        making it independent. The records themselves are still the original
        objects and should not be modified directly. Use :meth:`add_record`
        with ``replace=True`` or :meth:`remove_record` to make changes.

        :return: True if hydration occurred, False if already hydrated.
        :rtype: bool

        .. note::
           This method is automatically called by :meth:`add_record` and
           :meth:`remove_record` when needed, so manual calls are rarely necessary.

        .. important::
           - Only hydrates if this is a shallow copy (has an ``_origin``)
           - Clears the ``_origin`` reference after hydration
           - Uses ``lenient=True`` when adding records from origin
           - Records are still shared with the origin (not deep copied)
        '''
        origin = self._origin
        if origin is None:
            return False
        self._origin = None
        for record in origin.records:
            self.add_record(record, lenient=True)
        return True

    def copy(self):
        '''
        Create a shallow copy of this zone using copy-on-write semantics.

        Creates a new zone that shares records with this zone until the copy
        is modified. When :meth:`add_record` or :meth:`remove_record` is called
        on the copy, it will be automatically hydrated with its own record
        references.

        :return: A shallow copy of this zone.
        :rtype: Zone

        .. important::
           - The copy shares records with the original until hydrated
           - Hydration happens automatically on first modification
           - Records in the hydrated copy are still the same objects (not deep copied)
           - Modifying records directly affects both zones; use ``record.copy()``
             and ``add_record(..., replace=True)`` instead

        Example::

          original = Zone('example.com.', [])
          # ... add records to original ...

          copy = original.copy()  # Shallow copy, shares records
          # No copying has occurred yet

          copy.add_record(new_record)  # Triggers hydration, copies record refs
          # Now copy has its own record references
        '''
        copy = Zone(
            self.name,
            self.sub_zones,
            self.update_pcent_threshold,
            self.delete_pcent_threshold,
            ignore_subzone_adds=self.ignore_subzone_adds,
            context=self.context,
            validators=self.validators_config,
        )
        copy._origin = self
        return copy

    def __repr__(self):
        '''
        Return a string representation of this zone.

        :return: String in the format ``Zone<zone_name>`` using the decoded name.
        :rtype: str
        '''
        return f'Zone<{self.decoded_name}>'
