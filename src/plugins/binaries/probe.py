import os
import hashlib
import logging
import stat
from pathlib import Path
from typing import List, Dict, Any, Literal, Optional
from dataclasses import dataclass, asdict

from elftools.elf.elffile import ELFFile

logger = logging.getLogger(__name__)
from core.base import BasePlugin

@dataclass
class BinaryAsset:
    path: str
    sha256: str
    permissions: str
    is_setuid: bool
    is_setgid: bool
    mitigations: Dict[str, Any]
    privilege_level: Literal["ROOT", "USER", "PRIVILEGE_RESTRICTED"]

class BinaryProbePlugin(BasePlugin):
    @property
    def name(self) -> str:
        return "binary_probe"

    @property
    def version(self) -> str:
        return "0.1.0"

    @property
    def plugin_type(self) -> str:
        return "SYSTEM_PROBE"

    def validate_config(self, config: Dict[str, Any]) -> bool:
        return "scan_paths" in config and isinstance(config["scan_paths"], list)

    def _calculate_sha256(self, path: Path) -> str:
        sha256_hash = hashlib.sha256()
        with open(path, "rb") as f:
            for byte_block in iter(lambda: f.read(4096), b""):
                sha256_hash.update(byte_block)
        return sha256_hash.hexdigest()

    def _analyze_elf(self, path: Path) -> Dict[str, Any]:
        mitigations = {"nx": False, "pie": False, "relro": "none"}
        
        with open(path, "rb") as f:
            elf = ELFFile(f)
            
            # PIE check: a position-independent executable is linked as
            # ET_DYN. pyelftools returns e_type as its symbolic name.
            # (Shared libraries are also ET_DYN; they are position
            # independent too, so reporting them as PIE is consistent.)
            if elf.header['e_type'] == 'ET_DYN':
                mitigations["pie"] = True
                
            # NX check: Look for GNU_STACK header
            for segment in elf.iter_segments():
                if segment['p_type'] == 'PT_GNU_STACK':
                    # If the stack is not executable, NX is active
                    if not (segment['p_flags'] & 1): # PF_X is 1
                        mitigations["nx"] = True
            
            # RELRO check: PT_GNU_RELRO makes .got read-only after relocation.
            has_relro = any(seg['p_type'] == 'PT_GNU_RELRO' for seg in elf.iter_segments())

            # Full RELRO = PT_GNU_RELRO + immediate binding, so the GOT is
            # also read-only. The linker records "-z now" in one of three
            # places: DT_BIND_NOW, DF_BIND_NOW in DT_FLAGS, or DF_1_NOW in
            # DT_FLAGS_1. pyelftools exposes d_tag as its symbolic name.
            bind_now = False
            dyn = elf.get_section_by_name('.dynamic')
            if dyn is not None:
                for tag in dyn.iter_tags():
                    if tag['d_tag'] == 'DT_BIND_NOW':
                        bind_now = True
                    elif tag['d_tag'] == 'DT_FLAGS' and tag['d_val'] & 0x8:      # DF_BIND_NOW
                        bind_now = True
                    elif tag['d_tag'] == 'DT_FLAGS_1' and tag['d_val'] & 0x1:    # DF_1_NOW
                        bind_now = True

            if has_relro:
                mitigations["relro"] = "full" if bind_now else "partial"
                            
        return mitigations

    def execute(self, config: Dict[str, Any]) -> List[Dict[str, Any]]:
        scan_paths = config.get("scan_paths", [])
        results = []

        for path_str in scan_paths:
            root_path = Path(path_str)
            if not root_path.exists():
                continue

            for file_path in root_path.rglob("*"):
                if not file_path.is_file():
                    continue
                
                try:
                    # Check if ELF
                    with open(file_path, "rb") as f:
                        if f.read(4) != b"\x7fELF":
                            continue

                    st = file_path.stat()
                    mode = st.st_mode
                    
                    asset = BinaryAsset(
                        path=str(file_path.absolute()),
                        sha256=self._calculate_sha256(file_path),
                        permissions=stat.filemode(mode),
                        is_setuid=bool(mode & stat.S_ISUID),
                        is_setgid=bool(mode & stat.S_ISGID),
                        mitigations=self._analyze_elf(file_path),
                        privilege_level="ROOT" if st.st_uid == 0 else "USER"
                    )
                    results.append(asdict(asset))
                    
                except PermissionError:
                    # Log and record as restricted
                    results.append({
                        "path": str(file_path.absolute()),
                        "privilege_level": "PRIVILEGE_RESTRICTED",
                        "error": "Permission Denied"
                    })
                except Exception as e:
                    # Do not drop the file silently: a parsing bug here used to
                    # hide every dynamically linked ELF from the scan.
                    logger.warning("Skipping %s: ELF analysis failed: %s", file_path, e)
                    continue

        return results
