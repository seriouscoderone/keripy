# -*- encoding: utf-8 -*-
"""
keri.cli.common.config module

Configuration and anchor-data loading for kli commands. Every handle is
closed before returning (B10); failures are typed KliError values with
fixed public templates, and nothing is printed here (ADR-001 §3).
"""
import json
from dataclasses import dataclass, asdict
from json import JSONDecodeError
from typing import Optional, List

from .errors import Category, KliError

_NOT_FOUND = "the configuration file does not exist"
_INVALID = "the configuration is not valid JSON for this command"


def _not_found(argument=None):
    return KliError("CONFIG_NOT_FOUND", Category.NOT_FOUND, _NOT_FOUND, argument=argument, resource_type="file",
                    suggested_action="check the path passed for the configuration or data file")


def _invalid(argument=None):
    return KliError("CONFIG_INVALID", Category.USAGE, _INVALID, argument=argument,
                    suggested_action="the file or value must hold a JSON document with only the fields this "
                                     "command accepts")


class RequiredArgumentError(KliError, ValueError):
    """MISSING_ARGUMENT as a KliError that legacy callers catching
    ValueError (checkRequiredArgs' previous contract) still handle."""


_SECRET_FIELDS = frozenset({"bran", "passcode", "salt", "seed", "new"})


def _secret_field(key):
    """A config key that names a secret or a secret source (ADR-003:70-72):
    passcode/bran/salt/seed/new, with any file/fd suffix, in snake, kebab
    or camel spelling."""
    if not isinstance(key, str):
        return False
    flat = key.replace("-", "_")
    flat = "".join("_" + c.lower() if c.isupper() else c for c in flat).strip("_").lower()
    base = flat
    for suffix in ("_file", "_fd"):
        if base.endswith(suffix):
            base = base[: -len(suffix)]
    return base in _SECRET_FIELDS


def _read_json(path, argument=None):
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except FileNotFoundError:
        raise _not_found(argument) from None
    except (IsADirectoryError, PermissionError, UnicodeDecodeError, JSONDecodeError):
        raise _invalid(argument) from None
    if isinstance(data, dict) and any(_secret_field(k) for k in data):
        # W-17 G15 / ADR-003:70-72: secret-valued configuration is refused as such, never as a generic
        # unknown field; the value is never echoed.
        raise KliError("SECRET_CONFIG_FORBIDDEN", Category.USAGE,
                       "configuration files may not carry secrets or secret sources", argument=argument,
                       suggested_action="supply the secret through its flag, file, descriptor or environment "
                                        "variable instead")
    return data


@dataclass
class Config:
    """
    Config representation of prefix configuration
    """
    name: str  # Alias for prefix
    witnessExpire: Optional[int] = 60  # timeout for witness connection
    witnesses: Optional[List[str]] = None  # list of witness nodes
    transferable: Optional[bool] = None  # Use transferable derivation code

    def __iter__(self):
        return iter(asdict(self))


def loadConfig(file: str) -> Config:
    """
        Parameters:
            file (str): file location to load from
    """
    if file == '':
        return None
    data = _read_json(file, argument="--config")
    try:
        return Config(**data)
    except TypeError:
        raise _invalid("--config") from None


def parseData(data_path):
    """
    Load JSON data from data path

    Parameters:
        data_path (str): inline JSON, or @path of a file containing anchor/seal configuration data
    """
    if data_path.startswith("@"):
        data = _read_json(data_path[1:], argument="--data")
    else:
        try:
            data = json.loads(data_path)
        except JSONDecodeError:
            raise _invalid("--data") from None

    if not isinstance(data, list):
        data = [data]

    return data


def checkRequiredArgs(args, required_args):
    """
    Ensure required arguments are present or raise error.

    Parameters:
        args (Namespace)    : the command line arguments passed in
        required_args (list): a list of strings of the names of required arguments
    """
    for required_arg in required_args:
        if getattr(args, required_arg, None) is None:
            raise RequiredArgumentError("MISSING_ARGUMENT", Category.USAGE, "a required argument is missing",
                                        argument=required_arg,
                                        suggested_action="supply the argument or a configuration file that "
                                                         "provides it")


def loadFileOptions(file_path, options_class):
    """
    Load configuration JSON from the file_path and instantiate an options_class from it

    Parameters:
        file_path (str)      : the path to the configuration file to load
        options_class (class): the type of class to instantiate from the parsed JSON of the file loaded
    """
    data = _read_json(file_path, argument="--file")
    try:
        return options_class(**data)
    except TypeError:
        raise _invalid("--file") from None
