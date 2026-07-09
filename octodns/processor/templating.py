
from octodns.processor.base import BaseProcessor


class TemplatingError(Exception):

    def __init__(self, record, msg):
        self.record = record
        msg = f'Invalid record "{record.fqdn}", {msg}'
        super().__init__(msg)


class Templating(BaseProcessor):

    def __init__(self, id, *args, trailing_dots=True, context={}, **kwargs):
        super().__init__(id, *args, **kwargs)
        self.trailing_dots = trailing_dots
        self.context = context

    def process_source_and_target_zones(
        self, desired, existing, provider, lenient=False
    ):
        lenient = self.lenient or lenient
        zone_name = desired.decoded_name
        zone_decoded_name = desired.decoded_name
        zone_encoded_name = desired.name
        if not self.trailing_dots:
            zone_name = zone_name[:-1]
            zone_decoded_name = zone_decoded_name[:-1]
            zone_encoded_name = zone_encoded_name[:-1]
        zone_params = {
            'zone_name': zone_name,
            'zone_decoded_name': zone_decoded_name,
            'zone_encoded_name': zone_encoded_name,
            'zone_num_records': len(desired.records),
            **{
                k: (v(desired, provider) if callable(v) else v)
                for k, v in self.context.items()
            },
        }

        def build_params(record):
            record_fqdn = record.decoded_fqdn
            record_decoded_fqdn = record.decoded_fqdn
            record_encoded_fqdn = record.fqdn
            if not self.trailing_dots:
                record_fqdn = record_fqdn[:-1]
                record_decoded_fqdn = record_decoded_fqdn[:-1]
                record_encoded_fqdn = record_encoded_fqdn[:-1]
            return {
                'record_name': record.decoded_name,
                'record_decoded_name': record.decoded_name,
                'record_encoded_name': record.name,
                'record_fqdn': record_fqdn,
                'record_decoded_fqdn': record_decoded_fqdn,
                'record_encoded_fqdn': record_encoded_fqdn,
                'record_type': record._type,
                'record_ttl': record.ttl,
                'record_source_id': record.source.id if record.source else None,
                **zone_params,
            }

        def template(value, params, record):
            try:
                return value.template(params)
            except KeyError as e:
                raise TemplatingError(
                    record,
                    f'undefined template parameter "{e.args[0]}" in value',
                ) from e

        for record in desired.records:
            params = build_params(record)
            if hasattr(record, 'values'):
                if record.values and not hasattr(record.values[0], 'template'):
                    continue
                new_values = [
                    template(v, params, record) for v in record.values
                ]
                if record.values != new_values:
                    new = record.copy(values=new_values, lenient=lenient)
                    desired.add_record(new, replace=True, lenient=lenient)
            else:
                if not hasattr(record.value, 'template'):
                    continue
                new_value = template(record.value, params, record)
                if record.value != new_value:
                    new = record.copy(value=new_value, lenient=lenient)
                    desired.add_record(new, replace=True, lenient=lenient)

        return desired, existing
