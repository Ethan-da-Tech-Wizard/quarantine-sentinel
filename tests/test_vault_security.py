"""Regression security tests for QuarantineVault symlink, traversal, receipt, and mode hardening."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import tempfile
import unittest
from pathlib import Path

from sentinel.vault import QuarantineVault


class TestVaultSecurityRegressions(unittest.TestCase):
    """Verify AppSec remediations in QuarantineVault."""

    def setUp(self) -> None:
        self.temp_dir = tempfile.mkdtemp()
        self.vault_dir = Path(self.temp_dir) / "vault"
        self.vault = QuarantineVault(vault_dir=self.vault_dir)

    def tearDown(self) -> None:
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_quarantine_rejects_symlink_without_touching_target(self) -> None:
        """Symlinks must be rejected before .resolve(), leaving target untouched."""
        target = Path(self.temp_dir) / "sensitive_target.pdf.exe"
        target_content = b"\x7fELF" + b"\x00" * 64
        target.write_bytes(target_content)
        os.chmod(target, 0o644)

        link = Path(self.temp_dir) / "malicious_link.pdf.exe"
        link.symlink_to(target)

        with self.assertRaisesRegex(ValueError, "symlink"):
            self.vault.quarantine(link, force=True)

        # Symlink target must be completely untouched (still exists, same bytes & mode)
        self.assertTrue(target.exists())
        self.assertEqual(target.read_bytes(), target_content)
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o644)
        self.assertTrue(link.is_symlink())
        self.assertEqual(self.vault.list_receipts(), [])

    def test_quarantine_rejects_broken_symlink(self) -> None:
        """Broken symlinks must also be rejected with ValueError."""
        link = Path(self.temp_dir) / "dangling.pdf.exe"
        link.symlink_to(Path(self.temp_dir) / "does_not_exist")

        with self.assertRaisesRegex(ValueError, "symlink"):
            self.vault.quarantine(link, force=True)

    def test_traversal_quarantine_id_rejected_in_get_receipt_and_restore(self) -> None:
        """Traversal quarantine_id values like '../outside' must raise ValueError."""
        # Plant a decoy receipt outside payloads_dir to prove traversal is blocked
        outside_dir = self.vault_dir / "outside"
        outside_dir.mkdir(parents=True, exist_ok=True)
        (outside_dir / "receipt.json").write_text("{}", encoding="utf-8")

        bad_ids = [
            "../outside",
            "../../etc/passwd",
            "Q-20261204-000000-abcdef01/../outside",
            ".",
            "..",
            "",
            "bad/id",
            "bad\\id",
        ]
        for bad_id in bad_ids:
            with self.subTest(quarantine_id=bad_id):
                with self.assertRaises(ValueError):
                    self.vault.get_receipt(bad_id)
                with self.assertRaises(ValueError):
                    self.vault.restore(bad_id)

    def test_tampered_receipt_rejected_on_restore(self) -> None:
        """Restore must refuse a receipt whose receipt_digest no longer matches."""
        suspect = Path(self.temp_dir) / "payload.pdf.exe"
        suspect.write_bytes(b"suspicious payload bytes")
        os.chmod(suspect, 0o644)

        receipt = self.vault.quarantine(suspect)
        item_dir = self.vault.payloads_dir / receipt.quarantine_id
        receipt_file = item_dir / "receipt.json"
        payload_file = item_dir / "payload.bin"

        # Tamper with receipt.json without updating receipt_digest
        os.chmod(receipt_file, 0o600)
        data = json.loads(receipt_file.read_text(encoding="utf-8"))
        data["original_filename"] = "../../escaped.sh"
        receipt_file.write_text(json.dumps(data, indent=2, sort_keys=True), encoding="utf-8")
        os.chmod(receipt_file, 0o400)

        restore_dir = Path(self.temp_dir) / "restore_target"
        restore_dir.mkdir()

        with self.assertRaisesRegex(ValueError, "integrity|Tampered"):
            self.vault.restore(receipt.quarantine_id, destination_path=restore_dir)

        # Payload must remain locked in the vault at 0o000
        self.assertTrue(payload_file.exists())
        self.assertEqual(stat.S_IMODE(payload_file.stat().st_mode), 0o000)

    def test_suid_sgid_and_world_write_bits_stripped_on_restore(self) -> None:
        """Restoring a file with SUID (0o4755), SGID (0o2755), or 0o777 strips unsafe bits to 0o755."""
        for dangerous_mode in (0o4755, 0o2755, 0o777):
            with self.subTest(mode=oct(dangerous_mode)):
                suspect = Path(self.temp_dir) / f"priv_{oct(dangerous_mode)}.pdf.exe"
                suspect.write_bytes(b"executable payload " + oct(dangerous_mode).encode())
                os.chmod(suspect, dangerous_mode)

                receipt = self.vault.quarantine(suspect)
                self.assertEqual(int(receipt.original_mode_octal, 8), dangerous_mode)

                dest_file = Path(self.temp_dir) / f"restored_{oct(dangerous_mode)}.bin"
                restored = self.vault.restore(receipt.quarantine_id, destination_path=dest_file)

                restored_mode = stat.S_IMODE(restored.stat().st_mode)
                self.assertEqual(restored_mode, 0o755)
                self.assertEqual(restored_mode & 0o7000, 0)
                self.assertEqual(restored_mode & 0o022, 0)

    def test_original_filename_sanitized_and_contained_in_dest_dir(self) -> None:
        """Even with a re-signed receipt, traversal in original_filename cannot escape dest_dir."""
        suspect = Path(self.temp_dir) / "innocent.pdf.exe"
        suspect.write_bytes(b"payload data for filename check")
        receipt = self.vault.quarantine(suspect)

        item_dir = self.vault.payloads_dir / receipt.quarantine_id
        receipt_file = item_dir / "receipt.json"

        # Simulate a receipt with traversal in original_filename and a valid digest
        os.chmod(receipt_file, 0o600)
        data = json.loads(receipt_file.read_text(encoding="utf-8"))
        data["original_filename"] = "../../escaped_name.bin"
        data_for_hash = {k: v for k, v in data.items() if k != "receipt_digest"}
        data["receipt_digest"] = hashlib.sha256(
            json.dumps(data_for_hash, sort_keys=True).encode("utf-8")
        ).hexdigest()
        receipt_file.write_text(json.dumps(data, indent=2, sort_keys=True), encoding="utf-8")
        os.chmod(receipt_file, 0o400)

        dest_dir = Path(self.temp_dir) / "contained_restore"
        dest_dir.mkdir()

        restored = self.vault.restore(receipt.quarantine_id, destination_path=dest_dir)
        self.assertEqual(restored.resolve(), (dest_dir / "escaped_name.bin").resolve())
        self.assertTrue(restored.resolve().is_relative_to(dest_dir.resolve()))

    def test_unsafe_dot_original_filename_rejected(self) -> None:
        """A receipt with '.' or '..' as original_filename must be rejected."""
        suspect = Path(self.temp_dir) / "dotcheck.pdf.exe"
        suspect.write_bytes(b"payload data for dot check")
        receipt = self.vault.quarantine(suspect)

        item_dir = self.vault.payloads_dir / receipt.quarantine_id
        receipt_file = item_dir / "receipt.json"

        os.chmod(receipt_file, 0o600)
        data = json.loads(receipt_file.read_text(encoding="utf-8"))
        data["original_filename"] = ".."
        data_for_hash = {k: v for k, v in data.items() if k != "receipt_digest"}
        data["receipt_digest"] = hashlib.sha256(
            json.dumps(data_for_hash, sort_keys=True).encode("utf-8")
        ).hexdigest()
        receipt_file.write_text(json.dumps(data, indent=2, sort_keys=True), encoding="utf-8")
        os.chmod(receipt_file, 0o400)

        dest_dir = Path(self.temp_dir) / "dot_restore"
        dest_dir.mkdir()

        with self.assertRaisesRegex(ValueError, "unsafe original filename"):
            self.vault.restore(receipt.quarantine_id, destination_path=dest_dir)


if __name__ == "__main__":
    unittest.main()
