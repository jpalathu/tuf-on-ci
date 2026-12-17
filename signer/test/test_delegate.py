"""Tests for tuf_on_ci_sign.delegate interactive rotation input."""

import os
import tempfile
import unittest
from unittest import mock

import click
from click.testing import CliRunner
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
)
from securesystemslib.signer import SSlibKey

from tuf_on_ci_sign._signer_repository import OfflineConfig
from tuf_on_ci_sign.delegate import _collect_online_key, _get_offline_input


class TestOfflineRotateInput(unittest.TestCase):
    def _invoke(
        self,
        config: OfflineConfig,
        active_signers: list[str] | None,
        user_input: str,
    ):
        result_box: dict[str, object] = {}

        @click.command()
        def cmd():
            new_cfg, online_key, rotate = _get_offline_input(
                "root", config, active_signers
            )
            result_box["config"] = new_cfg
            result_box["online_key"] = online_key
            result_box["rotate"] = rotate

        res = CliRunner().invoke(cmd, input=user_input)
        return res, result_box

    def test_rotate_hidden_without_active_signers(self):
        cfg = OfflineConfig(["@alice"], 1, 365, 60)
        res, box = self._invoke(cfg, None, "\n")
        self.assertEqual(res.exit_code, 0, res.output)
        self.assertNotIn("Rotate signer keys", res.output)
        self.assertEqual(box["rotate"], [])

    def test_rotate_all_by_default(self):
        cfg = OfflineConfig(["@alice", "@bob"], 2, 365, 60)
        res, box = self._invoke(cfg, ["@alice", "@bob"], "3\n\n\n")
        self.assertEqual(res.exit_code, 0, res.output)
        self.assertIn("3. Rotate signer keys: none", res.output)
        self.assertIn("3. Rotate signer keys: [@alice, @bob]", res.output)
        self.assertEqual(box["rotate"], ["@alice", "@bob"])

    def test_rotate_subset_and_clear_with_none(self):
        cfg = OfflineConfig(["@alice", "@bob"], 2, 365, 60)
        res, box = self._invoke(cfg, ["@alice", "@bob"], "3\nbob\n3\nnone\n\n")
        self.assertEqual(res.exit_code, 0, res.output)
        self.assertIn("3. Rotate signer keys: [@bob]", res.output)
        self.assertEqual(box["rotate"], [])

    def test_removing_signer_drops_from_rotate(self):
        cfg = OfflineConfig(["@alice", "@bob"], 2, 365, 60)
        res, box = self._invoke(cfg, ["@alice", "@bob"], "3\n\n1\n@alice\n\n")
        self.assertEqual(res.exit_code, 0, res.output)
        self.assertEqual(box["rotate"], ["@alice"])

    def test_rejects_signer_without_active_key(self):
        cfg = OfflineConfig(["@alice", "@invited"], 2, 365, 60)
        res, box = self._invoke(cfg, ["@alice"], "3\n@invited\n@alice\n\n")
        self.assertEqual(res.exit_code, 0, res.output)
        self.assertIn("@invited does not have a key to rotate", res.output)
        self.assertEqual(box["rotate"], ["@alice"])


class TestOnlineKeyFile(unittest.TestCase):
    def setUp(self):
        self.private_key = ec.generate_private_key(ec.SECP256R1())
        fd, self.path = tempfile.mkstemp(suffix=".pem")
        with os.fdopen(fd, "wb") as f:
            f.write(
                self.private_key.private_bytes(
                    Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()
                )
            )
        self.addCleanup(os.remove, self.path)

    def _invoke(self, user_input: str):
        result_box: dict[str, object] = {}

        @click.command()
        def cmd():
            result_box["key"] = _collect_online_key(mock.Mock())

        res = CliRunner().invoke(cmd, input=user_input)
        return res, result_box

    def test_key_file_default_name(self):
        res, box = self._invoke(f"5\n{self.path}\n\n")
        self.assertEqual(res.exit_code, 0, res.output)
        key = box["key"]
        expected = SSlibKey.from_crypto(self.private_key.public_key())
        self.assertEqual(key.keytype, "ecdsa")
        self.assertEqual(key.scheme, "ecdsa-sha2-nistp256")
        self.assertEqual(key.keyval, expected.keyval)
        self.assertEqual(
            key.unrecognized_fields["x-tuf-on-ci-online-uri"], "file2:online.key"
        )

    def test_key_file_custom_name(self):
        res, box = self._invoke(f"5\n{self.path}\nci-online.key\n")
        self.assertEqual(res.exit_code, 0, res.output)
        self.assertEqual(
            box["key"].unrecognized_fields["x-tuf-on-ci-online-uri"],
            "file2:ci-online.key",
        )

    def test_key_file_unreadable(self):
        res, _ = self._invoke("5\n/nonexistent/online.pem\n\n")
        self.assertNotEqual(res.exit_code, 0)
        self.assertIn("Failed to read key file", res.output)


if __name__ == "__main__":
    unittest.main()
