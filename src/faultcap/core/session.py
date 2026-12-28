"""Shared setup: the project, its configuration and a matching redactor."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path

from faultcap.collectors.project import find_project
from faultcap.config import Config, load_config
from faultcap.privacy.paths import PathNormaliser
from faultcap.privacy.redactor import Redactor, current_hostname, current_username
from faultcap.privacy.sources import dotenv_secrets, environment_secrets


@dataclass(frozen=True)
class Session:
    cwd: Path
    project: Path
    config: Config
    paths: PathNormaliser

    @classmethod
    def open(cls, cwd: Path | None = None) -> Session:
        here = (cwd or Path.cwd()).resolve()
        project = find_project(here)
        return cls(here, project, load_config(project), PathNormaliser(project))

    @property
    def relative_cwd(self) -> str:
        return self.cwd.relative_to(self.project).as_posix()

    def redactor(self) -> Redactor:
        """A new redactor, so that counts and numbering belong to one report."""
        privacy = self.config.privacy
        secrets = environment_secrets(os.environ)
        if privacy.scan_dotenv:
            secrets |= dotenv_secrets([self.project, self.cwd])
        return Redactor(
            self.paths,
            known_values=secrets,
            custom_rules={rule.name: re.compile(rule.pattern) for rule in privacy.rules},
            disabled=privacy.disabled_rules,
            username=current_username(),
            hostname=current_hostname(),
        )
