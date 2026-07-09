
from logging import getLogger
from re import compile as re_compile
from re import error as re_error

from .base import Zone
from .validator import ValidationReason, ZoneValidator


class MailZoneValidator(ZoneValidator):

    DEFAULT_SINGLE_MX_REGEXES = (
        r'^(feedback|inbound)-smtp\..+\.amazon(aws|ses)\.com\.$',  # Amazon AWS (region-specific)
        r'^inbound\.postmarkapp\.com\.$',  # Postmark
        r'^mx\.hubapi\.com\.$',  # HubSpot
        r'^mx\.sendgrid\.net\.$',  # SendGrid
        r'^smtp\.google\.com\.$',  # Google
        r'^smtp\.siftrock\.com.',  # Marketo
    )

    def __init__(
        self, id, mode='auto', min_mx=2, single_mx_regexes=None, sets=None
    ):
        super().__init__(id, sets=sets)
        self.log = getLogger(f'MailZoneValidator[{id}]')
        if mode not in ('auto', 'mail', 'no-mail'):
            raise ValueError(f'Unknown mode "{mode}"')
        self.mode = mode
        self.min_mx = min_mx
        self._single_mx_res = []
        for r in set(
            (*self.DEFAULT_SINGLE_MX_REGEXES, *(single_mx_regexes or []))
        ):
            try:
                self._single_mx_res.append(re_compile(r))
            except re_error as e:
                raise ValueError(
                    f'Invalid single_mx_regexes pattern "{r}": {e}'
                )

    def _is_single_mx_provider(self, mx_record):
        exchange = str(mx_record.values[0].exchange)
        if not exchange.endswith('.'):
            exchange += '.'
        return any(r.search(exchange) for r in self._single_mx_res)

    def _is_null_mx(self, mx_record):
        return (
            len(mx_record.values) == 1
            and mx_record.values[0].preference == 0
            and str(mx_record.values[0].exchange) == '.'
        )

    def _extract_spf(self, txt_record, multi_msg):
        if txt_record is None:
            return None, None
        values = [
            v
            for v in (i.lower().replace('\\', '') for i in txt_record.values)
            if v.startswith('v=spf1')
        ]
        if not values:
            return None, None
        reason = None
        if len(values) > 1:
            reason = ValidationReason(
                reason=multi_msg, records={txt_record}, validator_id=self.id
            )
        return values[0], reason

    def _parse_dmarc_tags(self, dmarc_value):
        if not dmarc_value:
            return {}
        tags = {}
        for part in dmarc_value.split(';'):
            part = part.strip()
            if not part:
                continue
            if '=' in part:
                tag, val = part.split('=', 1)
                tags[tag.strip().lower()] = val.strip().lower()
            else:
                tags[part.strip().lower()] = ''
        return tags

    def _validate_mail(
        self,
        zone,
        apex_mx_record,
        apex_txt,
        apex_spf_value,
        dmarc_txt,
        dmarc_value,
    ):
        reasons = []

        records = set()
        if apex_mx_record:
            records.add(apex_mx_record)
        if apex_txt:
            records.add(apex_txt)
        if dmarc_txt:
            records.add(dmarc_txt)

        if not apex_mx_record:
            reasons.append(
                ValidationReason(
                    f'zone "{zone.decoded_name}" handles mail but is missing MX records at the apex',
                    records,
                    validator_id=self.id,
                )
            )

        if not apex_spf_value:
            reasons.append(
                ValidationReason(
                    f'zone "{zone.decoded_name}" handles mail but is missing an SPF TXT record at the apex',
                    records,
                    validator_id=self.id,
                )
            )
        elif not (
            apex_spf_value.endswith(' -all') or apex_spf_value.endswith(' ~all')
        ):
            reasons.append(
                ValidationReason(
                    f'SPF record at the apex of "{zone.decoded_name}" should terminate with "~all" or "-all"',
                    {apex_txt},
                    validator_id=self.id,
                )
            )

        if not dmarc_value:
            reasons.append(
                ValidationReason(
                    f'zone "{zone.decoded_name}" handles mail but is missing a DMARC TXT record at _dmarc',
                    records,
                    validator_id=self.id,
                )
            )
        else:
            dmarc_tags = self._parse_dmarc_tags(dmarc_value)
            if 'p' not in dmarc_tags:
                reasons.append(
                    ValidationReason(
                        f'DMARC record at _dmarc.{zone.decoded_name} is missing a policy (p=...)',
                        [dmarc_txt],
                        validator_id=self.id,
                    )
                )

        return reasons

    def _validate_no_mail(
        self,
        zone,
        apex_mx_record,
        apex_txt,
        apex_spf_value,
        dmarc_txt,
        dmarc_value,
    ):
        reasons = []

        records = set()
        if apex_mx_record:
            records.add(apex_mx_record)
        if apex_txt:
            records.add(apex_txt)
        if dmarc_txt:
            records.add(dmarc_txt)

        if not apex_mx_record:
            reasons.append(
                ValidationReason(
                    f'zone "{zone.decoded_name}" disables mail but is missing a Null MX record (0 .)',
                    records,
                    validator_id=self.id,
                )
            )
        elif not self._is_null_mx(apex_mx_record):
            reasons.append(
                ValidationReason(
                    f'zone "{zone.decoded_name}" disables mail and should have a single Null MX record (0 .)',
                    [apex_mx_record],
                    validator_id=self.id,
                )
            )

        if apex_spf_value is None:
            reasons.append(
                ValidationReason(
                    f'zone "{zone.decoded_name}" disables mail but is missing strict SPF TXT record "v=spf1 -all"',
                    records,
                    validator_id=self.id,
                )
            )
        elif not apex_spf_value == 'v=spf1 -all':
            reasons.append(
                ValidationReason(
                    f'zone "{zone.decoded_name}" disables mail and should have a single strict SPF TXT record "v=spf1 -all"',
                    [apex_txt],
                    validator_id=self.id,
                )
            )

        if dmarc_value is None:
            reasons.append(
                ValidationReason(
                    f'zone "{zone.decoded_name}" disables mail but is missing strict DMARC TXT record "v=DMARC1; p=reject;"',
                    records,
                    validator_id=self.id,
                )
            )
        else:
            dmarc_tags = self._parse_dmarc_tags(dmarc_value)
            if dmarc_tags.get('p') != 'reject':
                reasons.append(
                    ValidationReason(
                        f'zone "{zone.decoded_name}" disables mail and should have a DMARC TXT record with "v=DMARC1; p=reject;"',
                        [dmarc_txt],
                        validator_id=self.id,
                    )
                )

        return reasons

    def _detect_subdomain_mode(self, mx_record):
        if self._is_null_mx(mx_record):
            return 'no-mail'
        return 'mail'

    def _validate_subdomain(self, zone, mx_record, mode):
        reasons = []
        txt_record = zone.get_type(mx_record.name, 'TXT')

        spf_value, spf_multi = self._extract_spf(
            txt_record, f'"{mx_record.decoded_fqdn}" has multiple SPF values'
        )
        if spf_multi:
            reasons.append(spf_multi)

        records = {mx_record}
        if txt_record:
            records.add(txt_record)

        if mode == 'mail':
            if not spf_value:
                reasons.append(
                    ValidationReason(
                        f'"{mx_record.decoded_fqdn}" handles mail but is missing an SPF TXT record',
                        records,
                        validator_id=self.id,
                    )
                )
            elif not (
                spf_value.endswith(' -all') or spf_value.endswith(' ~all')
            ):
                reasons.append(
                    ValidationReason(
                        f'SPF record at "{mx_record.decoded_fqdn}" should terminate with "~all" or "-all"',
                        {txt_record},
                        validator_id=self.id,
                    )
                )
        else:
            if not self._is_null_mx(mx_record):
                reasons.append(
                    ValidationReason(
                        f'"{mx_record.decoded_fqdn}" disables mail and should have a single Null MX record (0 .)',
                        {mx_record},
                        validator_id=self.id,
                    )
                )
            if spf_value is None:
                reasons.append(
                    ValidationReason(
                        f'"{mx_record.decoded_fqdn}" disables mail but is missing strict SPF TXT record "v=spf1 -all"',
                        records,
                        validator_id=self.id,
                    )
                )
            elif spf_value != 'v=spf1 -all':
                reasons.append(
                    ValidationReason(
                        f'"{mx_record.decoded_fqdn}" disables mail and should have a strict SPF TXT record "v=spf1 -all"',
                        {txt_record},
                        validator_id=self.id,
                    )
                )

        return reasons

    def validate(self, zone):
        reasons = []

        mode = self.mode

        non_apex_mx = [
            r for r in zone.records if r.name != '' and r._type == 'MX'
        ]

        apex_mx_record = zone.get_type('', 'MX')

        for record in (
            [apex_mx_record] if apex_mx_record else []
        ) + non_apex_mx:
            if self._is_null_mx(record):
                continue

            if len(record.values) < self.min_mx:
                if len(record.values) == 1 and self._is_single_mx_provider(
                    record
                ):
                    continue
                reasons.append(
                    ValidationReason(
                        f'MX record "{record.fqdn}" should have at least {self.min_mx} values for redundancy, found {len(record.values)}',
                        [record],
                        validator_id=self.id,
                    )
                )

        apex_txt = zone.get_type('', 'TXT')
        apex_spf_value, apex_spf_multi = self._extract_spf(
            apex_txt, f'zone "{zone.decoded_name}" has multiple SPF values'
        )
        if apex_spf_multi:
            reasons.append(apex_spf_multi)

        dmarc_txt = zone.get_type('_dmarc', 'TXT')
        dmarc_value = (
            [
                v
                for v in [v.lower().replace('\\', '') for v in dmarc_txt.values]
                if v.startswith('v=dmarc1')
            ]
            if dmarc_txt
            else None
        )
        if dmarc_value:
            if len(dmarc_value) > 1:
                reasons.append(
                    ValidationReason(
                        reason=f'zone "{zone.decoded_name}" has multiple DMARC values',
                        records={dmarc_txt},
                        validator_id=self.id,
                    )
                )
            dmarc_value = dmarc_value[0]

        if mode == 'auto':
            if apex_mx_record or apex_spf_value:
                self.log.debug(
                    'validate: zone=%s, has mail related records/values, apex_mx_record=%s, apex_spf_value=%s, dmarc_value=%s',
                    zone.decoded_name,
                    apex_mx_record,
                    apex_spf_value,
                    dmarc_value,
                )
                if apex_mx_record:
                    if self._is_null_mx(apex_mx_record):
                        self.log.debug(
                            'validate: zone=%s, apex_mx_record (Null MX) indicates no-mail',
                            zone.decoded_name,
                        )
                        mode = 'no-mail'
                    else:
                        self.log.debug(
                            'validate: zone=%s, apex_mx_record indicates mail handling',
                            zone.decoded_name,
                        )
                        mode = 'mail'
                elif apex_spf_value == 'v=spf1 -all':
                    self.log.debug(
                        'validate: zone=%s, apex_spf_value indicates no-mail',
                        zone.decoded_name,
                    )
                    mode = 'no-mail'
                else:
                    self.log.debug(
                        'validate: zone=%s, apex_spf_value indicates mail handling',
                        zone.decoded_name,
                    )
                    mode = 'mail'

        if mode == 'mail':
            reasons.extend(
                self._validate_mail(
                    zone,
                    apex_mx_record=apex_mx_record,
                    apex_txt=apex_txt,
                    apex_spf_value=apex_spf_value,
                    dmarc_txt=dmarc_txt,
                    dmarc_value=dmarc_value,
                )
            )
        elif mode == 'no-mail':
            reasons.extend(
                self._validate_no_mail(
                    zone,
                    apex_mx_record=apex_mx_record,
                    apex_txt=apex_txt,
                    apex_spf_value=apex_spf_value,
                    dmarc_txt=dmarc_txt,
                    dmarc_value=dmarc_value,
                )
            )

        for mx_record in non_apex_mx:
            sub_mode = (
                self._detect_subdomain_mode(mx_record)
                if self.mode == 'auto'
                else self.mode
            )
            reasons.extend(self._validate_subdomain(zone, mx_record, sub_mode))

        return reasons


class MxTargetNotCnameZoneValidator(ZoneValidator):

    def validate(self, zone):
        reasons = []
        for record in zone.records:
            if record._type == 'MX':
                for value in record.values:
                    target = value.exchange
                    if target == '.':
                        continue
                    if zone.owns('CNAME', target):
                        hostname = zone.hostname_from_fqdn(target)
                        cnames = zone.get(hostname, type='CNAME')
                        if cnames:
                            reasons.append(
                                ValidationReason(
                                    f'MX record "{record.fqdn}" points to exchange "{target}" which is a CNAME',
                                    [record],
                                    validator_id=self.id,
                                )
                            )
        return reasons


Zone.register_zone_validator(
    MxTargetNotCnameZoneValidator('mx-target-not-cname', sets={'strict'})
)

Zone.register_zone_validator(MailZoneValidator('mail', sets={'best-practice'}))


class MxTargetResolvableInZoneZoneValidator(ZoneValidator):

    def validate(self, zone):
        reasons = []
        for record in zone.records:
            if record._type == 'MX':
                for value in record.values:
                    target = value.exchange
                    if zone.owns('A', target):
                        hostname = zone.hostname_from_fqdn(target)
                        if not zone.get(hostname):
                            reasons.append(
                                ValidationReason(
                                    f'MX record "{record.decoded_fqdn}" points to in-zone target "{target}" that does not exist',
                                    [record],
                                    validator_id=self.id,
                                )
                            )
        return reasons


Zone.register_zone_validator(
    MxTargetResolvableInZoneZoneValidator(
        'mx-target-resolvable-in-zone', sets={'best-practice'}
    )
)
