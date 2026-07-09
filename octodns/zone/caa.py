
from .base import Zone
from .validator import ValidationReason, ZoneValidator


class CaaZoneValidator(ZoneValidator):

    def __init__(self, id, presence='optional', sets=None):
        super().__init__(id, sets=sets)
        if presence not in ('optional', 'required'):
            raise ValueError(f'Unknown presence "{presence}"')
        self.presence = presence

    def validate(self, zone):
        reasons = []

        apex_caa = zone.get_type('', 'CAA')
        if not apex_caa and self.presence == 'required':
            reasons.append(
                ValidationReason(
                    f'zone "{zone.decoded_name}" has no CAA records at the apex',
                    set(),
                    validator_id=self.id,
                )
            )

        caa_records = [r for r in zone.records if r._type == 'CAA']

        for record in caa_records:
            tags = {value.tag for value in record.values}

            has_issue = 'issue' in tags
            has_issuewild = 'issuewild' in tags

            if not has_issue and not has_issuewild:
                reasons.append(
                    ValidationReason(
                        f'CAA record "{record.fqdn}" has no ``issue`` or ``issuewild`` tag; having only ``iodef`` means any CA can issue certificates',
                        [record],
                        validator_id=self.id,
                    )
                )

            if has_issue and not has_issuewild:
                reasons.append(
                    ValidationReason(
                        f'CAA record "{record.fqdn}" has ``issue`` but no ``issuewild``; consider adding an explicit ``issuewild`` to define wildcard certificate policy',
                        [record],
                        validator_id=self.id,
                    )
                )

        return reasons


Zone.register_zone_validator(
    CaaZoneValidator('caa-best-practices', sets={'best-practice'})
)
