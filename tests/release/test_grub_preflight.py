#!/usr/bin/env python3
"""Isolated unit contracts for BIOS GRUB preflight; never touches real boot disks."""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import pathlib
import shutil
import tempfile
import unittest
from unittest import mock

SOURCE = pathlib.Path(__file__).resolve().parents[2] / "roles/system_update/files/grub_preflight.py"
SPEC = importlib.util.spec_from_file_location("grub_preflight", SOURCE)
assert SPEC is not None and SPEC.loader is not None
grub = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(grub)


class GrubPreflightPolicyTests(unittest.TestCase):
    def test_uefi_is_untouched_even_if_grub_pc_is_installed(self):
        result = grub.decision(uefi=True, grub_pc_installed=True)
        self.assertEqual(result["action"], "skip")

    def test_hosts_without_grub_pc_are_skipped(self):
        result = grub.decision(uefi=False, grub_pc_installed=False)
        self.assertEqual(result["action"], "skip")

    def test_valid_existing_device_is_untouched(self):
        result = grub.decision(
            uefi=False, grub_pc_installed=True, current="/dev/sda",
            valid_current=True, empty=False,
        )
        self.assertEqual(result["action"], "keep")

    def test_valid_existing_device_with_skip_answer_is_corrected(self):
        result = grub.decision(
            uefi=False, grub_pc_installed=True, current="/dev/sda",
            valid_current=True, empty=True,
        )
        self.assertEqual(result["action"], "preseed")
        self.assertEqual(result["device"], "/dev/sda")

    def test_stale_virtio_device_is_replaced_only_with_unambiguous_disk(self):
        result = grub.decision(
            uefi=False, grub_pc_installed=True, current="/dev/vda",
            candidate="/dev/disk/by-id/scsi-ci-test", disk_count=1,
            partition_table="gpt", bios_boot_partition=True,
        )
        self.assertEqual(result["action"], "preseed")
        self.assertEqual(result["device"], "/dev/disk/by-id/scsi-ci-test")

    def test_bios_gpt_without_bios_boot_partition_blocks(self):
        result = grub.decision(
            uefi=False, grub_pc_installed=True, candidate="/dev/sda",
            disk_count=1, partition_table="gpt", bios_boot_partition=False,
        )
        self.assertEqual(result["action"], "block")

    def test_multiple_disks_block_when_old_target_is_invalid(self):
        result = grub.decision(
            uefi=False, grub_pc_installed=True, candidate="/dev/sda",
            disk_count=2, partition_table="gpt", bios_boot_partition=True,
        )
        self.assertEqual(result["action"], "block")

    def test_missing_boot_parent_blocks(self):
        result = grub.decision(uefi=False, grub_pc_installed=True, disk_count=1)
        self.assertEqual(result["action"], "block")

    def test_unrecognized_partition_table_blocks(self):
        result = grub.decision(
            uefi=False, grub_pc_installed=True, candidate="/dev/sda",
            disk_count=1, partition_table="unknown",
        )
        self.assertEqual(result["action"], "block")

    def test_single_mbr_disk_can_be_selected_without_bios_boot_partition(self):
        result = grub.decision(
            uefi=False, grub_pc_installed=True, candidate="/dev/sda",
            disk_count=1, partition_table="dos",
        )
        self.assertEqual(result["action"], "preseed")

    def test_runtime_reads_debconf_without_writing_to_disk(self):
        fake_path = mock.Mock()
        fake_path.is_dir.return_value = False
        with (
            mock.patch.object(grub, "Path", return_value=fake_path),
            mock.patch.object(grub, "run", return_value="install ok installed"),
            mock.patch.object(grub, "read_debconf", side_effect=["/dev/vda", "true"]),
            mock.patch.object(grub, "is_whole_disk", return_value=False),
            mock.patch.object(grub, "discover_candidate", return_value={
                "candidate": "/dev/sda",
                "disk_count": 1,
                "partition_table": "gpt",
                "bios_boot_partition": True,
            }),
            contextlib.redirect_stdout(io.StringIO()) as output,
        ):
            self.assertEqual(grub.main(), 0)
        result = json.loads(output.getvalue())
        self.assertEqual(result["action"], "preseed")
        self.assertEqual(result["device"], "/dev/sda")

    def test_grub_absent_is_not_a_fatal_error(self):
        fake_path = mock.Mock()
        fake_path.is_dir.return_value = False
        with (
            mock.patch.object(grub, "Path", return_value=fake_path),
            mock.patch.object(
                grub, "run", side_effect=grub.subprocess.CalledProcessError(1, "dpkg-query")
            ),
            contextlib.redirect_stdout(io.StringIO()) as output,
        ):
            self.assertEqual(grub.main(), 0)
        self.assertEqual(json.loads(output.getvalue())["action"], "skip")

class DebconfWriteVerificationTests(unittest.TestCase):
    def test_readback_requires_all_three_exact_values_before_apt(self):
        import yaml
        from jinja2 import Environment

        tasks = yaml.safe_load(
            (SOURCE.parents[1] / "tasks/debian.yml").read_text(encoding="utf-8")
        )
        names = [task["name"] for task in tasks]
        write = names.index("Correct verified BIOS GRUB debconf target")
        verify = names.index("Verify corrected BIOS GRUB debconf settings before APT changes")
        apt = names.index("Update APT package cache")
        self.assertLess(write, verify)
        self.assertLess(verify, apt)
        self.assertEqual(tasks[write]["when"], tasks[verify]["when"])
        self.assertIn("not ansible_check_mode", tasks[verify]["when"])
        self.assertFalse(tasks[verify]["changed_when"])
        template = Environment().from_string("{{ " + tasks[verify]["failed_when"] + " }}")
        good = ["0 /dev/sda", "0 /dev/sda", "0 false"]
        for code, lines, failed in (
            (0, good, False),
            (10, good, True),
            (0, ["0 /dev/sda", "10 missing", "0 false"], True),
            (0, ["0 /dev/sdb", "0 /dev/sda", "0 false"], True),
            (0, ["0 /dev/sda", "0 /dev/sda", "0 true"], True),
            (0, [], True),
        ):
            with self.subTest(code=code, lines=lines):
                actual = template.render(
                    system_update_grub_preflight={"device": "/dev/sda"},
                    system_update_grub_debconf_verify={"rc": code, "stdout_lines": lines},
                )
                self.assertEqual(actual, str(failed))


class DebconfMissingQuestionTests(unittest.TestCase):
    def read_response(self, code, stdout, stderr=""):
        question = "grub-pc/install_devices"
        result = grub.subprocess.CompletedProcess(
            ["debconf-communicate", "grub-pc"], code, stdout, stderr
        )
        with mock.patch.object(grub.subprocess, "run", return_value=result) as command:
            value = grub.read_debconf(question)
        self.assertEqual(command.call_args.kwargs["input"], f"GET {question}\n")
        self.assertEqual(command.call_args.kwargs["env"]["LC_ALL"], "C")
        return value

    def test_confirmed_missing_question_is_distinct_from_empty_value(self):
        self.assertIsNone(self.read_response(10, "10 grub-pc/install_devices doesn't exist\n"))
        self.assertEqual(self.read_response(0, "0 \n"), "")
        self.assertEqual(self.read_response(0, "0 /dev/sda\n"), "/dev/sda")

    def test_other_errors_remain_fatal(self):
        for code, response in (
            (10, "10 another/question doesn't exist\n"),
            (10, "10 other error\n"),
            (1, ""),
            (0, "broken response\n"),
            (0, "01 invalid\n"),
            (0, "0 /dev/sda\n10 error\n"),
        ):
            with self.subTest(code=code, response=response), self.assertRaises(ValueError):
                self.read_response(code, response)

    def runtime(self, answers, candidate=None, valid_existing=False):
        fake_path = mock.Mock()
        fake_path.is_dir.return_value = False
        with (
            mock.patch.object(grub, "Path", return_value=fake_path),
            mock.patch.object(grub, "run", return_value="install ok installed"),
            mock.patch.object(grub, "read_debconf", side_effect=answers),
            mock.patch.object(grub, "is_whole_disk", return_value=valid_existing),
            mock.patch.object(grub, "discover_candidate", return_value=candidate or {}),
            contextlib.redirect_stdout(io.StringIO()) as output,
        ):
            self.assertEqual(grub.main(), 0)
        return json.loads(output.getvalue())

    def test_missing_install_devices_and_skip_answer_select_verified_disk(self):
        safe_disk = {
            "candidate": "/dev/sda",
            "disk_count": 1,
            "partition_table": "gpt",
            "bios_boot_partition": True,
        }
        for answers in ([None, "false"], [None, None]):
            with self.subTest(answers=answers):
                result = self.runtime(answers, safe_disk)
                self.assertEqual(result["action"], "preseed")
                self.assertEqual(result["device"], "/dev/sda")

    def test_missing_skip_answer_repairs_existing_valid_selection(self):
        result = self.runtime(["/dev/sda", None], valid_existing=True)
        self.assertEqual(result["action"], "preseed")
        self.assertEqual(result["device"], "/dev/sda")
        # A second preflight after the verified write must not propose a change.
        result = self.runtime(["/dev/sda", "false"], valid_existing=True)
        self.assertEqual(result["action"], "keep")

    def test_missing_questions_never_bypass_ambiguous_boot_disk(self):
        for candidate in (
            {},
            {"candidate": "/dev/sda", "disk_count": 2, "partition_table": "dos"},
            {"candidate": "/dev/sda", "disk_count": 1, "partition_table": "gpt"},
        ):
            with self.subTest(candidate=candidate):
                result = self.runtime([None, None], candidate)
                self.assertEqual(result["action"], "block")

    def test_unexpected_debconf_failure_blocks(self):
        result = self.runtime([ValueError("debconf GET failed (exit 10): other error")])
        self.assertEqual(result["action"], "block")
        self.assertIn("other error", result["reason"])

    @unittest.skipUnless(
        shutil.which("debconf-communicate") and shutil.which("debconf-set-selections"),
        "Debconf command line utilities are unavailable",
    )
    def test_real_debconf_absent_questions_can_be_preseeded_and_read_back(self):
        # Use a private, disposable database; never write the system Debconf DB.
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            config = root / "debconf.conf"
            config.write_text(
                "Config: config\nTemplates: templates\n\n"
                f"Name: config\nDriver: File\nFilename: {root / 'config.dat'}\n\n"
                f"Name: templates\nDriver: File\nFilename: {root / 'templates.dat'}\n",
                encoding="utf-8",
            )
            with mock.patch.dict(grub.os.environ, {
                "DEBCONF_SYSTEMRC": str(config),
                "DEBIAN_FRONTEND": "noninteractive",
                "LC_ALL": "C",
            }):
                questions = ("install_devices", "install_devices_disks_changed",
                             "install_devices_empty")
                for question in questions:
                    self.assertIsNone(grub.read_debconf(f"grub-pc/{question}"))
                grub.run(
                    "debconf-set-selections",
                    input_text=(
                        "grub-pc grub-pc/install_devices multiselect /dev/sda\n"
                        "grub-pc grub-pc/install_devices_disks_changed multiselect /dev/sda\n"
                        "grub-pc grub-pc/install_devices_empty boolean false\n"
                    ),
                )
                self.assertEqual(
                    [grub.read_debconf(f"grub-pc/{question}") for question in questions],
                    ["/dev/sda", "/dev/sda", "false"],
                )


if __name__ == "__main__":
    unittest.main()
