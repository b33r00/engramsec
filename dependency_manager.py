"""Dependency detection and (opt-in) alternative resolution for pentest tool wrappers.

Default mode is REPORT-ONLY: a missing tool is reported with an install hint
(the exact command you'd run), nothing is installed automatically. Set
PENTEST_MCP_AUTO_INSTALL=1 to let resolve() attempt a non-interactive
`sudo -n <pkg-mgr> install <pkg>` before falling back to alternatives.
"""
from __future__ import annotations

import logging
import os
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

import yaml

logger = logging.getLogger("pentest_mcp.dependency_manager")

CONFIG_PATH = Path(__file__).parent / "tools_config.yml"

# distro id -> (family, install command prefix, without the package name)
PKG_MANAGERS: dict[str, tuple[str, list[str]]] = {
    "arch": ("arch", ["pacman", "-S", "--noconfirm"]),
    "artix": ("arch", ["pacman", "-S", "--noconfirm"]),
    "manjaro": ("arch", ["pacman", "-S", "--noconfirm"]),
    "endeavouros": ("arch", ["pacman", "-S", "--noconfirm"]),
    "debian": ("debian", ["apt-get", "install", "-y"]),
    "ubuntu": ("debian", ["apt-get", "install", "-y"]),
    "kali": ("debian", ["apt-get", "install", "-y"]),
    "parrot": ("debian", ["apt-get", "install", "-y"]),
    "void": ("void", ["xbps-install", "-y"]),
    "alpine": ("alpine", ["apk", "add"]),
    "gentoo": ("gentoo", ["emerge", "--noreplace"]),
}

INIT_PROBES = [
    ("systemd", "systemctl"),
    ("runit", "sv"),
    ("openrc", "rc-service"),
    ("s6", "s6-rc"),
]


@dataclass
class ToolResolution:
    requested: str
    available: bool
    tool_to_use: Optional[str]  # None if nothing usable was found
    source: str  # "already-available" | "alternative" | "installed" | "missing"
    message: str
    install_hint: Optional[str] = None


class DependencyManager:
    def __init__(self, config_path: Path = CONFIG_PATH):
        self.distro_id, self.distro_family = self._detect_distro()
        self.init_system = self._detect_init()
        self.auto_install = os.environ.get("PENTEST_MCP_AUTO_INSTALL", "0") == "1"
        self._config = self._load_config(config_path)

    # ---- environment detection ----

    @staticmethod
    def _detect_distro() -> tuple[str, Optional[str]]:
        distro_id = "unknown"
        id_like = ""
        try:
            with open("/etc/os-release") as f:
                for line in f:
                    line = line.strip()
                    if line.startswith("ID="):
                        distro_id = line.split("=", 1)[1].strip().strip('"')
                    elif line.startswith("ID_LIKE="):
                        id_like = line.split("=", 1)[1].strip().strip('"')
        except OSError:
            pass

        if distro_id in PKG_MANAGERS:
            return distro_id, PKG_MANAGERS[distro_id][0]

        for candidate in id_like.split():
            if candidate in PKG_MANAGERS:
                return distro_id, PKG_MANAGERS[candidate][0]

        return distro_id, None

    @staticmethod
    def _detect_init() -> str:
        for name, binary in INIT_PROBES:
            if shutil.which(binary):
                return name
        return "unknown"

    @staticmethod
    def _load_config(path: Path) -> dict:
        if not path.exists():
            logger.warning("tools_config.yml not found at %s; alternatives disabled", path)
            return {"tools": {}}
        with open(path) as f:
            return yaml.safe_load(f) or {"tools": {}}

    def environment_summary(self) -> dict:
        return {
            "distro_id": self.distro_id,
            "distro_family": self.distro_family or "unknown (no package-manager mapping)",
            "init_system": self.init_system,
            "auto_install": self.auto_install,
        }

    # ---- lookups ----

    def is_available(self, tool_name: str) -> bool:
        return shutil.which(tool_name) is not None

    def _package_name(self, tool_name: str) -> Optional[str]:
        entry = self._config.get("tools", {}).get(tool_name, {})
        packages = entry.get("package", {})
        return packages.get(self.distro_family) if self.distro_family else None

    def _alternatives(self, tool_name: str) -> list[str]:
        entry = self._config.get("tools", {}).get(tool_name, {})
        return entry.get("alternatives", [])

    def _pkg_manager_cmd(self) -> Optional[list[str]]:
        for _distro_id, (family, cmd_prefix) in PKG_MANAGERS.items():
            if family == self.distro_family:
                return list(cmd_prefix)
        return None

    def _install_hint(self, tool_name: str) -> Optional[str]:
        cmd_prefix = self._pkg_manager_cmd()
        if not cmd_prefix:
            return None
        pkg = self._package_name(tool_name) or tool_name
        sudo = "" if os.geteuid() == 0 else "sudo "
        return f"{sudo}{' '.join(cmd_prefix)} {pkg}"

    # ---- resolution ----

    def resolve(self, tool_name: str, attempt_install: Optional[bool] = None) -> ToolResolution:
        """Report (and, if opted in, try to fix) whether `tool_name` is usable.

        attempt_install overrides the PENTEST_MCP_AUTO_INSTALL env default for
        this single call — pass False explicitly for bulk status checks where
        you never want a side-effecting install attempt.
        """
        if self.is_available(tool_name):
            return ToolResolution(
                tool_name, True, tool_name, "already-available", f"{tool_name} is available."
            )

        install_hint = self._install_hint(tool_name)
        do_install = self.auto_install if attempt_install is None else attempt_install

        install_msg = ""
        if do_install:
            ok, install_msg = self._attempt_install(tool_name)
            if ok and self.is_available(tool_name):
                return ToolResolution(tool_name, True, tool_name, "installed", install_msg, install_hint)

        for alt in self._alternatives(tool_name):
            if self.is_available(alt):
                msg = f"{tool_name} not available"
                if install_msg:
                    msg += f" ({install_msg})"
                msg += f"; using alternative '{alt}'."
                return ToolResolution(tool_name, False, alt, "alternative", msg, install_hint)

        msg = f"{tool_name} is not available and no alternative was found on this system."
        if install_msg:
            msg = f"{install_msg} {msg}"
        if install_hint:
            msg += f" Install manually with: {install_hint}"
        return ToolResolution(tool_name, False, None, "missing", msg, install_hint)

    def _attempt_install(self, tool_name: str) -> tuple[bool, str]:
        """Non-interactive install attempt. Never prompts for a password."""
        cmd_prefix = self._pkg_manager_cmd()
        if not cmd_prefix:
            return False, "unknown package manager for this distro; cannot auto-install"

        pkg = self._package_name(tool_name) or tool_name
        cmd = list(cmd_prefix) + [pkg]
        if os.geteuid() != 0:
            cmd = ["sudo", "-n"] + cmd

        logger.info("attempting install: %s", " ".join(cmd))
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
        except subprocess.TimeoutExpired:
            return False, "install timed out after 180s"
        except FileNotFoundError as e:
            return False, f"package manager binary not found: {e}"

        if proc.returncode == 0:
            return True, f"installed '{pkg}' via {cmd[0]}"

        stderr = (proc.stderr or proc.stdout or "").strip()
        if cmd[:2] == ["sudo", "-n"] and (not stderr or "password" in stderr.lower()):
            return False, "sudo -n failed (no NOPASSWD rule) — install aborted, no interactive prompt attempted"
        return False, f"install failed (exit {proc.returncode}): {stderr[:500]}"

    def check_all(self, tool_names: list[str]) -> list[ToolResolution]:
        """Bulk, install-free status check — used by the dependency_status MCP tool."""
        return [self.resolve(name, attempt_install=False) for name in tool_names]
