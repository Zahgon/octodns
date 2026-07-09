
from .base import Zone
from .validator import ValidationReason, ZoneValidator


class GlueForInZoneNsZoneValidator(ZoneValidator):

    def validate(self, zone):
        reasons = []
        for record in zone.records:
            if record._type == 'NS':
                for target in record.values:
                    if zone.owns('A', target):
                        hostname = zone.hostname_from_fqdn(target)
                        addresses = zone.get(hostname, type='A') | zone.get(
                            hostname, type='AAAA'
                        )
                        if not addresses:
                            reasons.append(
                                ValidationReason(
                                    f'NS record "{record.fqdn}" points to in-zone target "{target}" without glue records (A/AAAA)',
                                    [record],
                                    validator_id=self.id,
                                )
                            )
        return reasons


class NsTargetNotCnameZoneValidator(ZoneValidator):

    def validate(self, zone):
        reasons = []
        for record in zone.records:
            if record._type == 'NS':
                for target in record.values:
                    if zone.owns('CNAME', target):
                        hostname = zone.hostname_from_fqdn(target)
                        cnames = zone.get(hostname, type='CNAME')
                        if cnames:
                            reasons.append(
                                ValidationReason(
                                    f'NS record "{record.fqdn}" points to target "{target}" which is a CNAME',
                                    [record],
                                    validator_id=self.id,
                                )
                            )
        return reasons


class MultiValueNsZoneValidator(ZoneValidator):

    def validate(self, zone):
        reasons = []
        for record in zone.records:
            if record._type == 'NS':
                if len(record.values) < 2:
                    reasons.append(
                        ValidationReason(
                            f'NS record "{record.fqdn}" has only {len(record.values)} value; at least 2 are recommended for redundancy',
                            [record],
                            validator_id=self.id,
                        )
                    )
        return reasons


Zone.register_zone_validator(
    GlueForInZoneNsZoneValidator('glue-for-in-zone-ns', sets={'strict'})
)
Zone.register_zone_validator(
    MultiValueNsZoneValidator('multi-value-ns', sets={'best-practice'})
)
Zone.register_zone_validator(
    NsTargetNotCnameZoneValidator('ns-target-not-cname', sets={'strict'})
)
