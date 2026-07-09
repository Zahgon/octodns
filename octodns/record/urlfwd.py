
from ..equality import EqualityTupleMixin
from .base import Record, ValuesMixin, unquote
from .rr import RrParseError
from .validator import ValidationReason, ValueValidator


class UrlfwdValueValidator(ValueValidator):

    def validate(self, value_cls, data, _type):
        reasons = []
        for value in data:
            try:
                code = int(value['code'])
                if code not in value_cls.VALID_CODES:
                    reasons.append(
                        ValidationReason(
                            f'unrecognized return code "{code}"',
                            validator_id=self.id,
                        )
                    )
            except KeyError:
                reasons.append(
                    ValidationReason('missing code', validator_id=self.id)
                )
            except ValueError:
                reasons.append(
                    ValidationReason(
                        f'invalid return code "{value["code"]}"',
                        validator_id=self.id,
                    )
                )
            try:
                masking = int(value['masking'])
                if masking not in value_cls.VALID_MASKS:
                    reasons.append(
                        ValidationReason(
                            f'unrecognized masking setting "{masking}"',
                            validator_id=self.id,
                        )
                    )
            except KeyError:
                reasons.append(
                    ValidationReason('missing masking', validator_id=self.id)
                )
            except ValueError:
                reasons.append(
                    ValidationReason(
                        f'invalid masking setting "{value["masking"]}"',
                        validator_id=self.id,
                    )
                )
            try:
                query = int(value['query'])
                if query not in value_cls.VALID_QUERY:
                    reasons.append(
                        ValidationReason(
                            f'unrecognized query setting "{query}"',
                            validator_id=self.id,
                        )
                    )
            except KeyError:
                reasons.append(
                    ValidationReason('missing query', validator_id=self.id)
                )
            except ValueError:
                reasons.append(
                    ValidationReason(
                        f'invalid query setting "{value["query"]}"',
                        validator_id=self.id,
                    )
                )
            for k in ('path', 'target'):
                if k not in value:
                    reasons.append(
                        ValidationReason(f'missing {k}', validator_id=self.id)
                    )
        return reasons


class UrlfwdValue(EqualityTupleMixin, dict):
    VALID_CODES = (301, 302)
    VALID_MASKS = (0, 1, 2)
    VALID_QUERY = (0, 1)

    VALIDATORS = [
        UrlfwdValueValidator('urlfwd-value', sets={'legacy', 'strict'})
    ]

    @classmethod
    def _schema(cls):
        return {
            'type': 'object',
            'required': ['path', 'target', 'code', 'masking', 'query'],
            'properties': {
                'path': {'type': 'string'},
                'target': {'type': 'string'},
                'code': {'type': 'integer', 'enum': list(cls.VALID_CODES)},
                'masking': {'type': 'integer', 'enum': list(cls.VALID_MASKS)},
                'query': {'type': 'integer', 'enum': list(cls.VALID_QUERY)},
            },
        }



    def __init__(self, value):
        super().__init__(
            {
                'path': value['path'],
                'target': value['target'],
                'code': int(value['code']),
                'masking': int(value['masking']),
                'query': int(value['query']),
            }
        )












    def template(self, params):
        if '{' not in self.path and '{' not in self.target:
            return self
        new = self.__class__(self)
        new.path = new.path.format(**params)
        new.target = new.target.format(**params)
        return new


    def __hash__(self):
        return hash(
            (self.path, self.target, self.code, self.masking, self.query)
        )

    def __repr__(self):
        return f'"{self.path}" "{self.target}" {self.code} {self.masking} {self.query}'


class UrlfwdRecord(ValuesMixin, Record):
    REFERENCES = ()
    _type = 'URLFWD'
    _value_type = UrlfwdValue


Record.register_type(UrlfwdRecord)
