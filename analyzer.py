from __future__ import annotations

import hashlib
import json
import re
import struct
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable


ASCII_RE = re.compile(rb"[ -~]{6,}")
FILE_HINT_RE = re.compile(
    rb"([A-Za-z0-9_./-]+\.(?:jpg|jpeg|png|gif|json|txt|log|csv|sqlite|db|pem|enc|bin|conf|rvmp|p1|p2))"
)

PATTERNS = {
    "device_ids": re.compile(rb"RV-[A-Z0-9-]{8,}"),
    "serials": re.compile(rb"SN[0-9A-Z]{8,}"),
    "wifi_psk": re.compile(rb'psk="([^"]+)"'),
    "ssid": re.compile(rb'ssid="([^"]+)"'),
    "urls": re.compile(rb"https?://[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]+"),
    "mqtt": re.compile(rb"mqtts?://[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]+"),
    "json_blob": re.compile(rb"\{[ -~]{20,300}\}"),
    "certificate": re.compile(rb"-----BEGIN CERTIFICATE-----"),
    "sqlite": re.compile(rb"SQLite format 3"),
    "core_dump": re.compile(rb"CORE-DUMP-LEAK\|[ -~]{20,260}"),
    "cloud_token": re.compile(rb'"cloud_token":"([A-Za-z0-9_-]{16,})"'),
}


ESP32_PARTITION_TYPES = {
    0x00: "app",
    0x01: "data",
}

ESP32_DATA_SUBTYPES = {
    0x00: "ota",
    0x01: "phy",
    0x02: "nvs",
    0x03: "coredump",
    0x04: "nvs_keys",
    0x05: "efuse",
    0x06: "undefined",
    0x80: "esphttpd",
    0x81: "fat",
    0x82: "spiffs/littlefs",
}

ESP32_APP_SUBTYPES = {
    0x00: "factory",
    0x10: "ota_0",
    0x11: "ota_1",
    0x12: "ota_2",
    0x13: "ota_3",
}


@dataclass
class Match:
    category: str
    offset: int
    value: str

    def as_dict(self) -> dict:
        return {"category": self.category, "offset": self.offset, "value": self.value}


class FlashAnalyzer:
    def analyze_file(self, file_path: str) -> dict:
        path = Path(file_path)
        data = path.read_bytes()

        strings = self._extract_ascii_strings(data)
        matches = self._scan_patterns(data)
        artifacts = self._find_artifacts(data)
        file_catalog = self._build_file_catalog(strings, artifacts)

        summary = {
            "path": str(path),
            "size": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
            "byte_frequency_top": self._top_bytes(data),
            "regions": self._non_ff_regions(data),
            "guesses": self._guess_image_type(data, strings),
        }

        esp32 = self._parse_esp32_partition_table(data)
        if esp32["found"]:
            summary["esp32"] = esp32

        preview = self._build_string_preview(strings)
        return {
            "summary": summary,
            "matches": [m.as_dict() for m in matches],
            "strings_preview": preview,
            "artifacts": artifacts,
            "file_catalog": file_catalog,
        }

    def _extract_ascii_strings(self, data: bytes) -> list[tuple[int, str]]:
        out: list[tuple[int, str]] = []
        for match in ASCII_RE.finditer(data):
            text = match.group().decode("ascii", errors="ignore")
            out.append((match.start(), text))
        return out

    def _build_string_preview(self, strings: list[tuple[int, str]]) -> list[dict]:
        preview = []
        for offset, value in strings[:300]:
            preview.append({"offset": offset, "value": value[:180]})
        return preview

    def _scan_patterns(self, data: bytes) -> list[Match]:
        results: list[Match] = []
        seen: set[tuple[str, int, str]] = set()

        for category, pattern in PATTERNS.items():
            for match in pattern.finditer(data):
                value = match.group(1) if match.lastindex else match.group(0)
                text = value.decode("utf-8", errors="ignore")
                key = (category, match.start(), text)
                if key in seen:
                    continue
                seen.add(key)
                results.append(Match(category, match.start(), text))

        results.sort(key=lambda item: item.offset)
        return results[:1000]

    def _top_bytes(self, data: bytes) -> list[dict]:
        counter = Counter(data)
        return [{"byte": value, "count": count} for value, count in counter.most_common(8)]

    def _non_ff_regions(self, data: bytes, block_size: int = 0x1000) -> list[dict]:
        regions = []
        in_region = False
        start = 0

        for offset in range(0, len(data), block_size):
            chunk = data[offset : offset + block_size]
            used = any(byte != 0xFF for byte in chunk)
            if used and not in_region:
                in_region = True
                start = offset
            elif not used and in_region:
                regions.append(self._region_entry(start, offset))
                in_region = False

        if in_region:
            regions.append(self._region_entry(start, len(data)))

        return regions

    def _region_entry(self, start: int, end: int) -> dict:
        return {
            "start": start,
            "end": end,
            "size": end - start,
        }

    def _guess_image_type(self, data: bytes, strings: list[tuple[int, str]]) -> list[str]:
        guesses: list[str] = []
        text_values = [value for _, value in strings]
        joined = "\n".join(text_values[:3000])

        if len(data) in {2**20, 2 * 2**20, 4 * 2**20, 8 * 2**20, 16 * 2**20}:
            guesses.append("Looks like a raw flash dump based on common NOR flash size.")
        if "esp-idf:" in joined or "bootloader_flash" in joined:
            guesses.append("ESP32 firmware image detected from bootloader and esp-idf strings.")
        if "littlefs/" in joined or "/littlefs" in joined:
            guesses.append("Contains LittleFS or SPIFFS-style application data.")
        if data.find(b"SQLite format 3") != -1:
            guesses.append("Contains at least one SQLite database.")
        if data.find(b"-----BEGIN CERTIFICATE-----") != -1:
            guesses.append("Contains embedded X.509 certificate material.")
        if data.find(b"CORE-DUMP-LEAK") != -1:
            guesses.append("Contains a plain-text core dump leak marker.")
        if not guesses:
            guesses.append("No strong platform signature found; inspect strings and high-entropy regions next.")
        return guesses

    def _find_artifacts(self, data: bytes) -> list[dict]:
        artifacts: list[dict] = []
        seen: set[tuple[str, int, int]] = set()

        def add_artifact(kind: str, start: int, end: int, note: str) -> None:
            if start < 0 or end <= start:
                return
            key = (kind, start, end)
            if key in seen:
                return
            seen.add(key)
            artifacts.append(
                {
                    "id": self._artifact_id(kind, start, end),
                    "kind": kind,
                    "start": start,
                    "end": end,
                    "size": end - start,
                    "name": self._artifact_name(kind, start, end),
                    "note": note,
                }
            )

        # JPEG scan
        pos = 0
        while True:
            start = data.find(b"\xFF\xD8\xFF", pos)
            if start == -1:
                break
            end_marker = data.find(b"\xFF\xD9", start + 3)
            if end_marker == -1:
                break
            end = end_marker + 2
            if 256 <= end - start <= 10 * 1024 * 1024:
                add_artifact("jpeg", start, end, "Recovered from JPEG SOI/EOI markers.")
            pos = start + 3

        # PEM certificate blocks
        pem_begin = b"-----BEGIN CERTIFICATE-----"
        pem_end = b"-----END CERTIFICATE-----"
        pos = 0
        while True:
            start = data.find(pem_begin, pos)
            if start == -1:
                break
            end_marker = data.find(pem_end, start)
            if end_marker == -1:
                break
            end = end_marker + len(pem_end)
            add_artifact("pem_certificate", start, end, "PEM certificate block.")
            pos = end

        # SQLite headers, carve to enclosing non-FF region.
        pos = 0
        sqlite_sig = b"SQLite format 3\x00"
        while True:
            start = data.find(sqlite_sig, pos)
            if start == -1:
                break
            end = self._region_end(data, start)
            add_artifact("sqlite", start, end, "SQLite database header inside populated region.")
            pos = start + len(sqlite_sig)

        # JSON blobs with useful size.
        for match in PATTERNS["json_blob"].finditer(data):
            start = match.start()
            end = match.end()
            if end - start >= 48:
                add_artifact("json_blob", start, end, "Printable JSON-like blob.")

        # Core dump leak markers.
        marker = b"CORE-DUMP-LEAK|"
        pos = 0
        while True:
            start = data.find(marker, pos)
            if start == -1:
                break
            line_end = data.find(b"\x00", start)
            if line_end == -1:
                line_end = min(len(data), start + 512)
            add_artifact("core_dump_leak", start, line_end, "Plain-text core dump leak marker.")
            pos = start + len(marker)

        artifacts.sort(key=lambda item: item["start"])
        return artifacts[:400]

    def _artifact_id(self, kind: str, start: int, end: int) -> str:
        return f"{kind}:{start}:{end}"

    def _artifact_name(self, kind: str, start: int, end: int) -> str:
        ext_map = {
            "jpeg": ".jpg",
            "pem_certificate": ".pem",
            "sqlite": ".sqlite",
            "json_blob": ".json",
            "core_dump_leak": ".txt",
        }
        ext = ext_map.get(kind, ".bin")
        return f"{kind}_{start:08X}{ext}"

    def _build_file_catalog(self, strings: list[tuple[int, str]], artifacts: list[dict]) -> list[dict]:
        catalog: list[dict] = []
        seen_exportable: set[str] = set()

        for artifact in artifacts:
            item_id = artifact["id"]
            seen_exportable.add(item_id)
            catalog.append(
                {
                    "id": item_id,
                    "name": artifact["name"],
                    "kind": artifact["kind"],
                    "offset": artifact["start"],
                    "end": artifact["end"],
                    "size": artifact["size"],
                    "source": "artifact",
                    "exportable": True,
                    "note": artifact["note"],
                }
            )

        for offset, value in strings:
            for match in FILE_HINT_RE.finditer(value.encode("ascii", errors="ignore")):
                name = match.group(1).decode("ascii", errors="ignore")
                catalog.append(
                    {
                        "id": f"ref:{offset}:{name}",
                        "name": name,
                        "kind": self._kind_from_name(name),
                        "offset": offset,
                        "end": None,
                        "size": None,
                        "source": "reference",
                        "exportable": False,
                        "note": "Detected as a filename or path reference in firmware strings.",
                    }
                )

        catalog.sort(key=lambda item: (item["offset"], item["name"]))
        return catalog[:1200]

    def _kind_from_name(self, name: str) -> str:
        suffix = Path(name).suffix.lower().lstrip(".")
        return suffix or "unknown"

    def _region_end(self, data: bytes, offset: int, block_size: int = 0x1000) -> int:
        region_start = offset - (offset % block_size)
        end = region_start
        while end < len(data):
            chunk = data[end : end + block_size]
            if not chunk or all(byte == 0xFF for byte in chunk):
                break
            end += block_size
        return min(end, len(data))

    def _parse_esp32_partition_table(self, data: bytes) -> dict:
        base = 0x8000
        entry_size = 32
        entries = []

        if len(data) < base + entry_size:
            return {"found": False, "entries": []}

        for offset in range(base, min(base + 0xC00, len(data)), entry_size):
            entry = data[offset : offset + entry_size]
            if len(entry) < entry_size:
                break
            magic = struct.unpack_from("<H", entry, 0)[0]
            if magic != 0x50AA:
                if entries:
                    break
                continue

            part_type = entry[2]
            subtype = entry[3]
            start = struct.unpack_from("<I", entry, 4)[0]
            size = struct.unpack_from("<I", entry, 8)[0]
            label = entry[12:28].split(b"\x00", 1)[0].decode("ascii", errors="ignore").strip()

            entries.append(
                {
                    "table_offset": offset,
                    "type": ESP32_PARTITION_TYPES.get(part_type, hex(part_type)),
                    "subtype": self._subtype_name(part_type, subtype),
                    "start": start,
                    "size": size,
                    "label": label or "(empty)",
                }
            )

        return {"found": bool(entries), "table_offset": base, "entries": entries}

    def _subtype_name(self, part_type: int, subtype: int) -> str:
        if part_type == 0x00:
            return ESP32_APP_SUBTYPES.get(subtype, hex(subtype))
        if part_type == 0x01:
            return ESP32_DATA_SUBTYPES.get(subtype, hex(subtype))
        return hex(subtype)


class AnalyzerApi:
    def __init__(self) -> None:
        self.analyzer = FlashAnalyzer()

    def analyze(self, file_path: str) -> dict:
        try:
            return {"ok": True, "data": self.analyzer.analyze_file(file_path)}
        except Exception as exc:  # pragma: no cover - UI surface
            return {"ok": False, "error": str(exc)}

    def example_targets(self) -> list[str]:
        candidates = [
            Path(r"E:\flash.bin"),
            Path.cwd() / "flash.bin",
        ]
        existing = [str(path) for path in candidates if path.exists()]
        return existing

    def export_report(self, file_path: str, output_path: str) -> dict:
        try:
            result = self.analyzer.analyze_file(file_path)
            Path(output_path).write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
            return {"ok": True, "output_path": output_path}
        except Exception as exc:  # pragma: no cover - UI surface
            return {"ok": False, "error": str(exc)}

    def read_hex(self, file_path: str, offset: int, length: int = 256) -> dict:
        try:
            path = Path(file_path)
            data = path.read_bytes()
            offset = max(0, min(int(offset), len(data)))
            length = max(16, min(int(length), 1024))
            chunk = data[offset : offset + length]
            lines = []
            for index in range(0, len(chunk), 16):
                row = chunk[index : index + 16]
                lines.append(
                    {
                        "offset": offset + index,
                        "hex": " ".join(f"{byte:02X}" for byte in row),
                        "ascii": "".join(chr(byte) if 32 <= byte <= 126 else "." for byte in row),
                    }
                )
            return {"ok": True, "data": {"offset": offset, "length": len(chunk), "lines": lines}}
        except Exception as exc:  # pragma: no cover - UI surface
            return {"ok": False, "error": str(exc)}

    def extract_artifacts(self, file_path: str, output_dir: str) -> dict:
        try:
            source_path = Path(file_path)
            output_path = Path(output_dir)
            output_path.mkdir(parents=True, exist_ok=True)
            data = source_path.read_bytes()
            artifacts = self.analyzer._find_artifacts(data)

            exported = []
            counters: dict[str, int] = {}

            for artifact in artifacts:
                kind = artifact["kind"]
                counters[kind] = counters.get(kind, 0) + 1
                name = f"{counters[kind]:03d}_{artifact['name']}"
                target = output_path / name
                target.write_bytes(data[artifact["start"] : artifact["end"]])
                exported.append(
                    {
                        "path": str(target),
                        "id": artifact["id"],
                        "name": artifact["name"],
                        "kind": kind,
                        "size": artifact["size"],
                    }
                )

            return {"ok": True, "exported": exported, "output_dir": str(output_path)}
        except Exception as exc:  # pragma: no cover - UI surface
            return {"ok": False, "error": str(exc)}

    def export_file_item(self, file_path: str, item_id: str, output_dir: str) -> dict:
        try:
            data = Path(file_path).read_bytes()
            output_path = Path(output_dir)
            output_path.mkdir(parents=True, exist_ok=True)
            artifacts = self.analyzer._find_artifacts(data)
            artifact = next((item for item in artifacts if item["id"] == item_id), None)
            if artifact is None:
                return {"ok": False, "error": "该文件项当前不可直接导出，或未找到对应字节范围。"}

            target = output_path / artifact["name"]
            target.write_bytes(data[artifact["start"] : artifact["end"]])
            return {
                "ok": True,
                "path": str(target),
                "name": artifact["name"],
                "size": artifact["size"],
            }
        except Exception as exc:  # pragma: no cover - UI surface
            return {"ok": False, "error": str(exc)}
