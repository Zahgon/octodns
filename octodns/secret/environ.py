
from os import environ

from .base import BaseSecrets
from .exception import SecretsException


class EnvironSecretsException(SecretsException):
    pass


class EnvironSecrets(BaseSecrets):
    pass
